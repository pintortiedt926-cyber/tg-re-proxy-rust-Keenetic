//! Wire-level TLS, RFC 6455 WebSocket, SOCKS5 relay (IPv4 + IPv6), bridge
//! re-encryption, and `BoundServer` lifecycle/load tests using synthetic data.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use aes::Aes256;
use ctr::cipher::{KeyIvInit, StreamCipher};
use rcgen::{CertificateParams, DnType, KeyPair, SanType};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
use tokio::sync::watch;
use tokio_rustls::TlsAcceptor;

use tg_re_proxy_rs::bridge::bridge_ws_reencrypt;
use tg_re_proxy_rs::config::{ProxyConfig, SocksEndpoint};
use tg_re_proxy_rs::protocol::crypto::{build_crypto_ctx, generate_relay_init, try_handshake};
use tg_re_proxy_rs::protocol::splitter::MsgSplitter;
use tg_re_proxy_rs::protocol::Protocol;
use tg_re_proxy_rs::server::BoundServer;
use tg_re_proxy_rs::transport::pool::CfWorkerPool;
use tg_re_proxy_rs::transport::socks::relay_via_socks;
use tg_re_proxy_rs::transport::tls::TlsContext;
use tg_re_proxy_rs::transport::ws::{
    compute_accept_key, encode_frame_into, xor_mask_in_place, RawWebSocket, WsError, OP_BINARY,
    OP_CLOSE, OP_CONT, OP_PING, OP_PONG,
};
use tg_re_proxy_rs::transport::DialOptions;

type AesCtr = ctr::Ctr128BE<Aes256>;

fn generate_test_cert(sans: Vec<SanType>) -> (String, TlsAcceptor, tempfile_guard::TempFile) {
    let key = KeyPair::generate().expect("generate key");
    let mut params = CertificateParams::default();
    params
        .distinguished_name
        .push(DnType::CommonName, "localhost");
    params.subject_alt_names = sans;
    let cert = params.self_signed(&key).expect("self-sign cert");
    let cert_pem = cert.pem();
    let key_pem = key.serialize_pem();

    let cert_file = tempfile_guard::TempFile::write("tg-ws-cert", cert_pem.as_bytes());

    let certs: Vec<_> = rustls_pemfile::certs(&mut cert_pem.as_bytes())
        .collect::<Result<_, _>>()
        .unwrap();
    let priv_key = rustls_pemfile::private_key(&mut key_pem.as_bytes())
        .unwrap()
        .unwrap();

    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut server_cfg = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(certs, priv_key)
        .unwrap();
    server_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    (cert_pem, TlsAcceptor::from(Arc::new(server_cfg)), cert_file)
}

mod tempfile_guard {
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicU64, Ordering};

    static SEQ: AtomicU64 = AtomicU64::new(1);

    pub struct TempFile(PathBuf);

    impl TempFile {
        pub fn write(prefix: &str, data: &[u8]) -> Self {
            let id = SEQ.fetch_add(1, Ordering::Relaxed);
            let p = std::env::temp_dir().join(format!("{prefix}-{}-{id}.pem", std::process::id()));
            std::fs::write(&p, data).expect("write temp file");
            Self(p)
        }

        pub fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TempFile {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
        }
    }
}

async fn read_ws_frame_server<R: tokio::io::AsyncRead + Unpin>(r: &mut R) -> (u8, Vec<u8>) {
    let mut hdr = [0u8; 2];
    r.read_exact(&mut hdr).await.unwrap();
    let op = hdr[0] & 0x0f;
    let masked = (hdr[1] & 0x80) != 0;
    let short = hdr[1] & 0x7f;
    let len = match short {
        0..=125 => usize::from(short),
        126 => usize::from(r.read_u16().await.unwrap()),
        _ => r.read_u64().await.unwrap() as usize,
    };
    let mut mask = [0u8; 4];
    if masked {
        r.read_exact(&mut mask).await.unwrap();
    }
    let mut body = vec![0u8; len];
    r.read_exact(&mut body).await.unwrap();
    if masked {
        xor_mask_in_place(&mut body, mask);
    }
    (op, body)
}

async fn server_upgrade<S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin>(
    stream: S,
    bad_accept: bool,
) -> (BufReader<S>, String, String) {
    let mut r = BufReader::new(stream);
    let mut first = String::new();
    r.read_line(&mut first).await.unwrap();
    let mut host = String::new();
    let mut key = String::new();
    loop {
        let mut line = String::new();
        r.read_line(&mut line).await.unwrap();
        if line == "\r\n" || line == "\n" || line.is_empty() {
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            match k.trim().to_ascii_lowercase().as_str() {
                "host" => host = v.trim().to_owned(),
                "sec-websocket-key" => key = v.trim().to_owned(),
                _ => {}
            }
        }
    }
    let accept = if bad_accept {
        "invalid-accept".to_owned()
    } else {
        compute_accept_key(&key)
    };
    let resp = format!(
        "HTTP/1.1 101 Switching Protocols\r\n\
         Upgrade: websocket\r\n\
         Connection: Upgrade\r\n\
         Sec-WebSocket-Accept: {accept}\r\n\
         Sec-WebSocket-Protocol: binary\r\n\
         \r\n"
    );
    r.get_mut().write_all(resp.as_bytes()).await.unwrap();
    r.get_mut().flush().await.unwrap();
    (r, first, host)
}

#[tokio::test]
async fn tls_ws_verifies_cert_hostname_accept_and_frames() {
    let (_pem, acceptor, cert_file) = generate_test_cert(vec![
        SanType::IpAddress(IpAddr::V4(Ipv4Addr::LOCALHOST)),
        SanType::DnsName("kws2.web.telegram.org".try_into().unwrap()),
    ]);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let target = format!("127.0.0.1:{port}");

    let srv = tokio::spawn(async move {
        // 1) Untrusted default CA attempt (fails TLS handshake)
        if let Ok((s, _)) = listener.accept().await {
            let _ = acceptor.accept(s).await;
        }
        // 2) Wrong hostname attempt (fails TLS handshake)
        if let Ok((s, _)) = listener.accept().await {
            let _ = acceptor.accept(s).await;
        }
        // 3) Bad Sec-WebSocket-Accept
        let (s, _) = listener.accept().await.unwrap();
        let tls = acceptor.accept(s).await.unwrap();
        let _ = server_upgrade(tls, true).await;

        // 4) Valid connection: verifies Host=kws2.web.telegram.org, PING->PONG, continuation frames, CLOSE
        let (s, _) = listener.accept().await.unwrap();
        let tls = acceptor.accept(s).await.unwrap();
        let (mut r, req_line, host) = server_upgrade(tls, false).await;
        assert!(req_line.starts_with("GET /apiws HTTP/1.1"));
        assert_eq!(host, "kws2.web.telegram.org");

        // Expect binary frame from client
        let (op, body) = read_ws_frame_server(&mut r).await;
        assert_eq!(op, OP_BINARY);
        assert_eq!(body, b"ping-data");

        // Send PING and expect matching PONG
        let mut frame = Vec::new();
        encode_frame_into(&mut frame, OP_PING, b"ka", None);
        // Followed by fragmented binary message ("hello " + "world")
        frame.push(OP_BINARY); // FIN=0
        frame.push(6);
        frame.extend_from_slice(b"hello ");
        frame.push(0x80 | OP_CONT); // FIN=1
        frame.push(5);
        frame.extend_from_slice(b"world");
        r.get_mut().write_all(&frame).await.unwrap();
        r.get_mut().flush().await.unwrap();

        let (op_pong, pong_body) = read_ws_frame_server(&mut r).await;
        assert_eq!(op_pong, OP_PONG);
        assert_eq!(pong_body, b"ka");

        // Send CLOSE with code 1000
        let mut close_frame = Vec::new();
        encode_frame_into(&mut close_frame, OP_CLOSE, &1000u16.to_be_bytes(), None);
        r.get_mut().write_all(&close_frame).await.unwrap();
        r.get_mut().flush().await.unwrap();
        let (op_close, close_code) = read_ws_frame_server(&mut r).await;
        assert_eq!(op_close, OP_CLOSE);
        assert_eq!(close_code, 1000u16.to_be_bytes());
    });

    let dial = DialOptions {
        connect_timeout: Duration::from_secs(3),
        buffer_size: 64 * 1024,
        so_mark: None,
    };

    // 1) Default roots reject self-signed certificate
    let default_tls = TlsContext::new(None).unwrap();
    assert!(RawWebSocket::connect(
        &target,
        "kws2.web.telegram.org",
        "/apiws",
        true,
        &default_tls,
        dial
    )
    .await
    .is_err());

    // 2) Custom CA rejects mismatched hostname
    let custom_tls = TlsContext::new(Some(cert_file.path())).unwrap();
    assert!(RawWebSocket::connect(
        &target,
        "wrong.web.telegram.org",
        "/apiws",
        true,
        &custom_tls,
        dial
    )
    .await
    .is_err());

    // 3) Bad Sec-WebSocket-Accept rejected
    assert!(RawWebSocket::connect(
        &target,
        "kws2.web.telegram.org",
        "/apiws",
        true,
        &custom_tls,
        dial
    )
    .await
    .is_err());

    // 4) Valid connect to IP using SNI/Host kws2.web.telegram.org
    let mut ws = RawWebSocket::connect(
        &target,
        "kws2.web.telegram.org",
        "/apiws",
        true,
        &custom_tls,
        dial,
    )
    .await
    .expect("valid TLS+WS connect");
    ws.send(b"ping-data").await.unwrap();
    let msg = ws.recv().await.unwrap().expect("reassembled message");
    assert_eq!(msg, b"hello world");
    assert_eq!(ws.recv().await.unwrap(), None);

    srv.await.unwrap();
}

#[tokio::test]
async fn ws_redirect_and_worker_429_cooldown() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let (mut s, _) = listener.accept().await.unwrap();
        let mut buf = [0u8; 512];
        let _ = s.read(&mut buf).await;
        let _ = s
            .write_all(b"HTTP/1.1 302 Found\r\nLocation: https://other.example/apiws\r\n\r\n")
            .await;
        let (mut s2, _) = listener.accept().await.unwrap();
        let _ = s2.read(&mut buf).await;
        let _ = s2
            .write_all(b"HTTP/1.1 429 Too Many Requests\r\n\r\n")
            .await;
    });

    let tls = TlsContext::new(None).unwrap();
    let dial = DialOptions {
        connect_timeout: Duration::from_secs(3),
        buffer_size: 32 * 1024,
        so_mark: None,
    };
    let target = addr.to_string();
    let err = RawWebSocket::connect(&target, "example.org", "/apiws", false, &tls, dial)
        .await
        .err()
        .expect("redirect error");
    assert!(err.is_redirect());
    assert_eq!(err.status_code(), Some(302));

    let err429: WsError =
        RawWebSocket::connect(&target, "example.org", "/apiws", false, &tls, dial)
            .await
            .err()
            .expect("429 error");
    assert_eq!(err429.status_code(), Some(429));

    let pool = CfWorkerPool::new(Arc::new(ProxyConfig::default()), tls);
    let domains = vec![
        "w1.example".into(),
        "w2.example".into(),
        "w1.example".into(),
    ];
    pool.report_failure("w1.example", &err429);
    assert_eq!(pool.available_domains(&domains), vec!["w2.example"]);
}

#[tokio::test]
async fn bridge_ws_reencrypt_transfers_large_payload_and_preserves_dc203() {
    let (mut client_end, proxy_client_end) = tokio::io::duplex(256 * 1024);
    let (proxy_ws_end, mut gw_ws_end) = tokio::io::duplex(256 * 1024);

    let clt_hs = generate_relay_init(Protocol::Intermediate, -203);
    let parsed = try_handshake(&clt_hs).unwrap();
    let relay_init = generate_relay_init(parsed.protocol, -203);
    assert_eq!(try_handshake(&relay_init).unwrap().raw_dc_idx, -203);
    let ctx = build_crypto_ctx(&parsed.prekey_iv, &relay_init);

    let mut ws = RawWebSocket::from_upgraded(proxy_ws_end);
    ws.send(&relay_init).await.unwrap();

    let bridge_task = tokio::spawn(async move {
        bridge_ws_reencrypt(
            proxy_client_end,
            ws,
            ctx,
            Some(MsgSplitter::new(Protocol::Intermediate)),
            Duration::from_secs(5),
        )
        .await;
    });

    // Gateway receives relay_init first and verifies DC203 media index intact.
    let (op0, got_init) = read_ws_frame_server(&mut gw_ws_end).await;
    assert_eq!(op0, OP_BINARY);
    let got_parsed = try_handshake(&got_init).unwrap();
    assert_eq!(got_parsed.dc_id, 203);
    assert!(got_parsed.is_media);

    // Prepare 1 MiB intermediate packet from client (64 KiB * 16).
    let payload: Vec<u8> = (0..(1024 * 1024)).map(|i| (i * 17 + 3) as u8).collect();
    let mut framed = (payload.len() as u32).to_le_bytes().to_vec();
    framed.extend_from_slice(&payload);

    let mut clt_up = AesCtr::new(clt_hs[8..40].into(), clt_hs[40..56].into());
    clt_up.apply_keystream(&mut [0u8; 64]);
    let mut wire_up = framed.clone();
    clt_up.apply_keystream(&mut wire_up);

    let writer_task = tokio::spawn(async move {
        client_end.write_all(&wire_up).await.unwrap();
        client_end.flush().await.unwrap();
        let mut reply_buf = vec![0u8; 20];
        client_end.read_exact(&mut reply_buf).await.unwrap();
        client_end.shutdown().await.unwrap();
        reply_buf
    });

    let (op1, gw_packet) = read_ws_frame_server(&mut gw_ws_end).await;
    assert_eq!(op1, OP_BINARY);
    let mut gw_dec = AesCtr::new(relay_init[8..40].into(), relay_init[40..56].into());
    gw_dec.apply_keystream(&mut [0u8; 64]);
    let mut plain_up = gw_packet;
    gw_dec.apply_keystream(&mut plain_up);
    assert_eq!(plain_up, framed);

    // Gateway replies with 20 bytes encrypted using reversed relay key/iv
    let mut gw_rev = [0u8; 48];
    gw_rev.copy_from_slice(&relay_init[8..56]);
    gw_rev.reverse();
    let mut gw_enc = AesCtr::new(gw_rev[..32].into(), gw_rev[32..].into());
    let reply_plain = b"ok-from-dc203-gw!!!!";
    let mut reply_wire = reply_plain.to_vec();
    gw_enc.apply_keystream(&mut reply_wire);
    let mut down_frame = Vec::new();
    encode_frame_into(&mut down_frame, OP_BINARY, &reply_wire, None);
    gw_ws_end.write_all(&down_frame).await.unwrap();
    gw_ws_end.flush().await.unwrap();

    let mut clt_got = writer_task.await.unwrap();
    let mut clt_rev = parsed.prekey_iv;
    clt_rev.reverse();
    let mut clt_dn = AesCtr::new(clt_rev[..32].into(), clt_rev[32..].into());
    clt_dn.apply_keystream(&mut clt_got);
    assert_eq!(&clt_got, reply_plain);

    bridge_task.await.unwrap();
}

#[tokio::test]
async fn socks5_relay_supports_ipv4_and_ipv6_and_forwards_first_data() {
    for target in [
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(149, 154, 167, 99)), 443),
        SocketAddr::new(
            IpAddr::V6("2001:67c:4e8::10".parse::<Ipv6Addr>().unwrap()),
            443,
        ),
    ] {
        let mock_socks = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let socks_port = mock_socks.local_addr().unwrap().port();
        let expected_atyp = if target.is_ipv4() { 1u8 } else { 4u8 };

        let srv = tokio::spawn(async move {
            let (mut s, _) = mock_socks.accept().await.unwrap();
            let mut m = [0u8; 3];
            s.read_exact(&mut m).await.unwrap();
            assert_eq!(m, [5, 1, 0]);
            s.write_all(&[5, 0]).await.unwrap();

            let mut head = [0u8; 4];
            s.read_exact(&mut head).await.unwrap();
            assert_eq!(&head[..3], &[5, 1, 0]);
            assert_eq!(head[3], expected_atyp);
            let addr_len = if expected_atyp == 1 { 4 } else { 16 };
            let mut addr_port = vec![0u8; addr_len + 2];
            s.read_exact(&mut addr_port).await.unwrap();
            let port = u16::from_be_bytes([addr_port[addr_len], addr_port[addr_len + 1]]);
            assert_eq!(port, 443);

            s.write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 0])
                .await
                .unwrap();
            let mut data = [0u8; 11];
            s.read_exact(&mut data).await.unwrap();
            assert_eq!(&data, b"CLIENTHELLO");
            s.write_all(b"SERVERHELLO").await.unwrap();
            let _ = s.shutdown().await;
        });

        let (mut local_client, proxy_side) = tokio::io::duplex(4096);
        let endpoint = SocksEndpoint {
            host: "127.0.0.1".into(),
            port: socks_port,
        };
        let dial = DialOptions {
            connect_timeout: Duration::from_secs(3),
            buffer_size: 16 * 1024,
            so_mark: None,
        };
        let relay = tokio::spawn(async move {
            relay_via_socks(
                proxy_side,
                &endpoint,
                target,
                b"CLIENT",
                dial,
                Duration::from_secs(3),
            )
            .await
        });
        local_client.write_all(b"HELLO").await.unwrap();
        let mut resp = [0u8; 11];
        local_client.read_exact(&mut resp).await.unwrap();
        assert_eq!(&resp, b"SERVERHELLO");
        drop(local_client);

        assert!(relay.await.unwrap());
        srv.await.unwrap();
    }
}

#[tokio::test]
async fn bound_server_ready_file_lifecycle_and_unrecognized_close() {
    let ready_path =
        std::env::temp_dir().join(format!("tg-re-proxy-ready-{}.flag", std::process::id()));
    let _ = std::fs::remove_file(&ready_path);

    let cfg = ProxyConfig {
        host: IpAddr::V4(Ipv4Addr::LOCALHOST),
        port: 0,
        pool_size: 0,
        direct_ws_on_demand: false,
        tcp_fallback: false,
        max_connections: 8,
        handshake_timeout: Duration::from_secs(2),
        ready_file: Some(ready_path.clone()),
        ..ProxyConfig::default()
    };
    let server = BoundServer::bind(Arc::new(cfg)).unwrap();
    let listen_addr = server.local_addrs()[0];

    let (stop_tx, stop_rx) = watch::channel(false);
    let serve_task = tokio::spawn(async move { server.serve(stop_rx).await.unwrap() });

    for _ in 0..50 {
        if ready_path.is_file() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(ready_path.is_file(), "ready file must exist once bound");

    // Unrecognized 64-byte non-MTProto stream is closed immediately when SOCKS disabled.
    let mut s = tokio::net::TcpStream::connect(listen_addr).await.unwrap();
    s.write_all(&[0x16u8; 64]).await.unwrap();
    let mut b = [0u8; 1];
    let n = s.read(&mut b).await.unwrap();
    assert_eq!(n, 0, "unrecognized stream must close with EOF");

    // Parallel garbage clients stay bounded and close cleanly without hanging.
    let mut handles = Vec::new();
    for _ in 0..16 {
        handles.push(tokio::spawn(async move {
            if let Ok(mut c) = tokio::net::TcpStream::connect(listen_addr).await {
                let _ = c.write_all(&[0x33u8; 64]).await;
                let mut tmp = [0u8; 1];
                let _ = c.read(&mut tmp).await;
            }
        }));
    }
    for h in handles {
        h.await.unwrap();
    }

    stop_tx.send(true).unwrap();
    serve_task.await.unwrap();
    assert!(
        !ready_path.exists(),
        "ready file must be removed on clean stop"
    );
}
