//! Wire-level TLS + ALPN `h2` tests and deterministic `ReplayTracker` suite,
//! porting the critical regressions from upstream `test_h2_transport.py` and `test_cf_h2.py`.

use std::net::{IpAddr, Ipv4Addr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
use h2::{Reason, RecvStream};
use http::{HeaderValue, Method, Response, StatusCode};
use rcgen::{CertificateParams, DnType, KeyPair, SanType};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::mpsc;
use tokio_rustls::TlsAcceptor;

use tg_re_proxy_rs::balancer::DomainBalancer;
use tg_re_proxy_rs::protocol::Protocol;
use tg_re_proxy_rs::transport::cf_h2::{
    bridge_h2, CfH2Error, CfH2Pool, H2Limits, HttpChannel, HttpLane,
};
use tg_re_proxy_rs::transport::cf_h2_replay::{
    ReplayTiming, ReplayTracker, MAX_CHANNEL_REPLAYS, REPLAY_HISTORY_BYTES, REPLAY_MAX_ATTEMPTS,
};
use tg_re_proxy_rs::transport::h2_client::H2Timeouts;
use tg_re_proxy_rs::transport::tls::TlsContext;
use tg_re_proxy_rs::transport::DialOptions;

struct IdentityCipher;
impl ctr::cipher::StreamCipher for IdentityCipher {
    fn try_apply_keystream_inout(
        &mut self,
        _buf: ctr::cipher::inout::InOutBuf<'_, '_, u8>,
    ) -> Result<(), ctr::cipher::StreamCipherError> {
        Ok(())
    }
}

struct IncomingReq {
    method: Method,
    body: Bytes,
    respond: h2::server::SendResponse<Bytes>,
}

struct MockH2Server {
    authority: String,
    cert_path: std::path::PathBuf,
    req_rx: mpsc::UnboundedReceiver<IncomingReq>,
    conn_count: Arc<AtomicUsize>,
    goaway_tx: mpsc::UnboundedSender<()>,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for MockH2Server {
    fn drop(&mut self) {
        self.task.abort();
        let _ = std::fs::remove_file(&self.cert_path);
    }
}

async fn start_mock_h2(alpn: &[u8], max_concurrent_streams: u32) -> MockH2Server {
    let key = KeyPair::generate().unwrap();
    let mut params = CertificateParams::default();
    params
        .distinguished_name
        .push(DnType::CommonName, "localhost");
    params.subject_alt_names = vec![SanType::IpAddress(IpAddr::V4(Ipv4Addr::LOCALHOST))];
    let cert = params.self_signed(&key).unwrap();
    let cert_pem = cert.pem();
    let key_pem = key.serialize_pem();

    static SEQ: AtomicUsize = AtomicUsize::new(1);
    let cert_path = std::env::temp_dir().join(format!(
        "tg-h2-cert-{}-{}.pem",
        std::process::id(),
        SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::write(&cert_path, cert_pem.as_bytes()).unwrap();

    let certs: Vec<_> = rustls_pemfile::certs(&mut cert_pem.as_bytes())
        .collect::<Result<_, _>>()
        .unwrap();
    let priv_key = rustls_pemfile::private_key(&mut key_pem.as_bytes())
        .unwrap()
        .unwrap();
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut scfg = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(certs, priv_key)
        .unwrap();
    scfg.alpn_protocols = vec![alpn.to_vec()];
    let acceptor = TlsAcceptor::from(Arc::new(scfg));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let (req_tx, req_rx) = mpsc::unbounded_channel();
    let (goaway_tx, mut goaway_rx) = mpsc::unbounded_channel();
    let conn_count = Arc::new(AtomicUsize::new(0));
    let cc = Arc::clone(&conn_count);

    let task = tokio::spawn(async move {
        let mut active_conns: Vec<tokio::sync::oneshot::Sender<()>> = Vec::new();
        loop {
            tokio::select! {
                Some(()) = goaway_rx.recv() => {
                    for tx in active_conns.drain(..) {
                        let _ = tx.send(());
                    }
                }
                accepted = listener.accept() => {
                    let Ok((tcp, _)) = accepted else { break };
                    let acc = acceptor.clone();
                    let tx = req_tx.clone();
                    let cc_inner = Arc::clone(&cc);
                    let (ga_tx, mut ga_rx) = tokio::sync::oneshot::channel();
                    active_conns.push(ga_tx);
                    tokio::spawn(async move {
                        let Ok(tls) = acc.accept(tcp).await else { return };
                        let mut b = h2::server::Builder::new();
                        b.max_concurrent_streams(max_concurrent_streams);
                        let Ok(mut h2conn) = b.handshake(tls).await else { return };
                        cc_inner.fetch_add(1, Ordering::SeqCst);
                        loop {
                            tokio::select! {
                                _ = &mut ga_rx => {
                                    h2conn.graceful_shutdown();
                                    let _ = h2conn.accept().await;
                                    break;
                                }
                                item = h2conn.accept() => {
                                    let Some(Ok((req, respond))) = item else { break };
                                    let method = req.method().clone();
                                    let mut recv: RecvStream = req.into_body();
                                    let tx_req = tx.clone();
                                    tokio::spawn(async move {
                                        let mut body = Vec::new();
                                        while let Some(Ok(chunk)) = recv.data().await {
                                            let len = chunk.len();
                                            body.extend_from_slice(&chunk);
                                            let _ = recv.flow_control().release_capacity(len);
                                        }
                                        let _ = tx_req.send(IncomingReq {
                                            method,
                                            body: Bytes::from(body),
                                            respond,
                                        });
                                    });
                                }
                            }
                        }
                    });
                }
            }
        }
    });

    MockH2Server {
        authority: format!("127.0.0.1:{port}"),
        cert_path,
        req_rx,
        conn_count,
        goaway_tx,
        task,
    }
}

fn respond_bytes(
    mut req: IncomingReq,
    status: u16,
    content_type: &'static str,
    body: Bytes,
    declared_len: Option<usize>,
) {
    let mut b = Response::builder()
        .status(StatusCode::from_u16(status).unwrap())
        .header("content-type", HeaderValue::from_static(content_type));
    if let Some(len) = declared_len {
        b = b.header("content-length", len.to_string());
    }
    let resp = b.body(()).unwrap();
    if body.is_empty() {
        let _ = req.respond.send_response(resp, true);
    } else if let Ok(mut send) = req.respond.send_response(resp, false) {
        tokio::spawn(async move {
            let mut rem = body;
            while !rem.is_empty() {
                let want = rem.len().min(16384);
                send.reserve_capacity(want);
                let Some(Ok(cap)) = std::future::poll_fn(|cx| send.poll_capacity(cx)).await else {
                    break;
                };
                if cap == 0 {
                    continue;
                }
                let take = cap.min(rem.len());
                let chunk = rem.split_to(take);
                if send.send_data(chunk, rem.is_empty()).is_err() {
                    break;
                }
            }
        });
    }
}

fn test_dial() -> DialOptions {
    DialOptions {
        connect_timeout: Duration::from_secs(2),
        buffer_size: 64 * 1024,
        so_mark: None,
    }
}

fn test_limits(read_timeout: Duration) -> H2Limits {
    H2Limits {
        timeouts: H2Timeouts {
            connect: Duration::from_secs(2),
            pool: Duration::from_secs(3),
            write: Duration::from_secs(3),
            read: read_timeout,
        },
        ..H2Limits::default()
    }
}

#[tokio::test]
async fn h2_preflight_multiplex_large_transfer_and_untrusted_cert() {
    let mut srv = start_mock_h2(b"h2", 64).await;

    // 1. Untrusted default TLS rejects self-signed cert
    let untrusted_lane = HttpLane::new(
        srv.authority.clone(),
        TlsContext::new(None).unwrap(),
        test_dial(),
        test_limits(Duration::from_secs(2)),
    );
    assert!(untrusted_lane.preflight().await.is_err());

    // 2. HEAD /api -> 501 succeeds preflight and shares TLS connection with POSTs
    let tls = TlsContext::new(Some(&srv.cert_path)).unwrap();
    let lane = HttpLane::new(
        srv.authority.clone(),
        tls,
        test_dial(),
        test_limits(Duration::from_secs(2)),
    );
    let pf_lane = Arc::clone(&lane);
    let pf = tokio::spawn(async move { pf_lane.preflight().await });
    let r0 = srv.req_rx.recv().await.unwrap();
    assert_eq!(r0.method, Method::HEAD);
    respond_bytes(r0, 501, "application/octet-stream", Bytes::new(), Some(0));
    pf.await.unwrap().expect("HEAD 501 allowed");

    // 3. Fast response overtakes unrelated slow long-polls on single TLS connection
    let l1 = Arc::clone(&lane);
    let slow1 = tokio::spawn(async move { l1.post(Bytes::from(vec![b'1'; 40]), 1, None).await });
    let l2 = Arc::clone(&lane);
    let slow2 = tokio::spawn(async move { l2.post(Bytes::from(vec![b'2'; 40]), 2, None).await });
    let req1 = srv.req_rx.recv().await.unwrap();
    let req2 = srv.req_rx.recv().await.unwrap();

    let l3 = Arc::clone(&lane);
    let fast = tokio::spawn(async move { l3.post(Bytes::from(vec![b'3'; 40]), 3, None).await });
    let req3 = srv.req_rx.recv().await.unwrap();
    respond_bytes(
        req3,
        200,
        "application/octet-stream",
        Bytes::from(vec![b'r'; 40]),
        Some(40),
    );
    assert_eq!(fast.await.unwrap().unwrap(), Bytes::from(vec![b'r'; 40]));
    assert!(!slow1.is_finished());
    assert!(!slow2.is_finished());
    respond_bytes(
        req1,
        200,
        "application/octet-stream",
        Bytes::from(vec![b'a'; 40]),
        Some(40),
    );
    respond_bytes(
        req2,
        200,
        "application/octet-stream",
        Bytes::from(vec![b'b'; 40]),
        Some(40),
    );
    let _ = slow1.await.unwrap().unwrap();
    let _ = slow2.await.unwrap().unwrap();

    // 4. Large 256 KiB upload + download crosses HTTP/2 flow-control windows
    let big = Bytes::from(vec![0x5au8; 256 * 1024]);
    let lb = Arc::clone(&lane);
    let big_c = big.clone();
    let big_task = tokio::spawn(async move { lb.post(big_c, 4, None).await });
    let req_big = srv.req_rx.recv().await.unwrap();
    assert_eq!(req_big.body, big);
    respond_bytes(
        req_big,
        200,
        "application/octet-stream",
        big.clone(),
        Some(big.len()),
    );
    assert_eq!(big_task.await.unwrap().unwrap(), big);

    assert_eq!(srv.conn_count.load(Ordering::SeqCst), 1);
    lane.close().await;
}

#[tokio::test]
async fn h2_rejects_http1_alpn_and_skips_dc203() {
    let srv = start_mock_h2(b"http/1.1", 16).await;
    let tls = TlsContext::new(Some(&srv.cert_path)).unwrap();
    let lane = HttpLane::new(
        srv.authority.clone(),
        tls.clone(),
        test_dial(),
        test_limits(Duration::from_secs(2)),
    );
    assert!(lane.preflight().await.is_err());

    let bal = Arc::new(DomainBalancer::with_domains(vec!["example.invalid".into()]));
    let pool = CfH2Pool::new(bal, tls, test_dial(), test_limits(Duration::from_secs(1)));
    assert!(pool.open(203).await.unwrap().is_none());
    pool.close().await;
    assert!(matches!(pool.open(2).await, Err(CfH2Error::Closed)));
}

#[tokio::test]
async fn h2_404_and_binary_negative_code_do_not_cool_down_lane() {
    let mut srv = start_mock_h2(b"h2", 32).await;
    let tls = TlsContext::new(Some(&srv.cert_path)).unwrap();
    let lane = HttpLane::new(
        srv.authority.clone(),
        tls,
        test_dial(),
        test_limits(Duration::from_secs(2)),
    );

    // Native bridge receives -404 frame while sibling channel stays healthy
    let bad_ch = HttpChannel::new(Arc::clone(&lane), 1);
    let good_ch = HttpChannel::new(Arc::clone(&lane), 2);
    let (mut client_io, proxy_io) = tokio::io::duplex(4096);
    let (pr, pw) = tokio::io::split(proxy_io);
    let bridge = tokio::spawn(bridge_h2(
        pr,
        pw,
        Arc::clone(&bad_ch),
        IdentityCipher,
        IdentityCipher,
        Protocol::Intermediate,
    ));

    let mut frame = 40u32.to_le_bytes().to_vec();
    frame.extend_from_slice(&[b'k'; 40]);
    client_io.write_all(&frame).await.unwrap();
    let bad_req = srv.req_rx.recv().await.unwrap();

    good_ch
        .send(Bytes::from(vec![b'h'; 40]), false)
        .await
        .unwrap();
    let good_req = srv.req_rx.recv().await.unwrap();

    respond_bytes(
        bad_req,
        404,
        "text/html",
        Bytes::from_static(b"<html>404</html>"),
        Some(16),
    );
    bridge.await.unwrap();

    let mut got = [0u8; 8];
    client_io.read_exact(&mut got).await.unwrap();
    assert_eq!(&got[..4], &4u32.to_le_bytes());
    assert_eq!(&got[4..8], &(-404i32).to_le_bytes());
    assert!(!lane.is_cooled_down(Instant::now()));

    respond_bytes(
        good_req,
        200,
        "application/octet-stream",
        Bytes::from(vec![b'g'; 40]),
        Some(40),
    );
    assert_eq!(
        good_ch.receive().await.unwrap(),
        Bytes::from(vec![b'g'; 40])
    );

    // Binary 4-byte negative payload on HTTP 200 also terminal without cooldown
    let bin_ch = HttpChannel::new(Arc::clone(&lane), 3);
    bin_ch
        .send(Bytes::from(vec![b'z'; 40]), false)
        .await
        .unwrap();
    let bin_req = srv.req_rx.recv().await.unwrap();
    respond_bytes(
        bin_req,
        200,
        "application/octet-stream",
        Bytes::copy_from_slice(&(-404i32).to_le_bytes()),
        Some(4),
    );
    assert!(matches!(
        bin_ch.receive().await,
        Err(CfH2Error::TransportCode(-404))
    ));
    assert!(!lane.is_cooled_down(Instant::now()));
    assert_eq!(lane.reply_buffer_bytes(), 0);
    lane.close().await;
}

#[tokio::test]
async fn h2_partial_reset_goaway_and_last_stream_timeout_reconnect() {
    let mut srv = start_mock_h2(b"h2", 2).await;
    let tls = TlsContext::new(Some(&srv.cert_path)).unwrap();
    let mut limits = test_limits(Duration::from_millis(180));
    limits.max_lane_reply_bytes = 128;
    let lane = HttpLane::new(srv.authority.clone(), tls, test_dial(), limits);

    // 1. Peer RST_STREAM during partial body emits ZERO bytes to native client & frees reply buffer
    let ch = HttpChannel::new(Arc::clone(&lane), 1);
    let (mut client_io, proxy_io) = tokio::io::duplex(4096);
    let (pr, pw) = tokio::io::split(proxy_io);
    let bridge = tokio::spawn(bridge_h2(
        pr,
        pw,
        Arc::clone(&ch),
        IdentityCipher,
        IdentityCipher,
        Protocol::Intermediate,
    ));
    let mut frame = 40u32.to_le_bytes().to_vec();
    frame.extend_from_slice(&[b'p'; 40]);
    client_io.write_all(&frame).await.unwrap();
    let mut req = srv.req_rx.recv().await.unwrap();
    let resp = Response::builder()
        .status(200)
        .header("content-length", "40")
        .body(())
        .unwrap();
    let mut send = req.respond.send_response(resp, false).unwrap();
    send.send_data(Bytes::from(vec![b'x'; 20]), false).unwrap();
    tokio::time::sleep(Duration::from_millis(20)).await;
    send.send_reset(Reason::INTERNAL_ERROR);
    bridge.await.unwrap();
    let mut out = Vec::new();
    client_io.read_to_end(&mut out).await.unwrap();
    assert!(
        out.is_empty(),
        "partial HTTP response must never leak to native client"
    );
    assert_eq!(lane.reply_buffer_bytes(), 0);

    // 2. Last stream read timeout tears down connection and next request reconnects
    let l1 = Arc::clone(&lane);
    let stalled = tokio::spawn(async move { l1.post(Bytes::from(vec![b't'; 40]), 10, None).await });
    let _held = srv.req_rx.recv().await.unwrap();
    assert!(stalled.await.unwrap().is_err());

    let l2 = Arc::clone(&lane);
    let recovered =
        tokio::spawn(async move { l2.post(Bytes::from(vec![b'o'; 40]), 11, None).await });
    let r_rec = srv.req_rx.recv().await.unwrap();
    respond_bytes(
        r_rec,
        200,
        "application/octet-stream",
        Bytes::from(vec![b'k'; 40]),
        Some(40),
    );
    assert_eq!(
        recovered.await.unwrap().unwrap(),
        Bytes::from(vec![b'k'; 40])
    );
    assert_eq!(srv.conn_count.load(Ordering::SeqCst), 2);

    // 3. GOAWAY disconnects cleanly and subsequent request reconnects
    let l3 = Arc::clone(&lane);
    let ga_req = tokio::spawn(async move { l3.post(Bytes::from(vec![b'g'; 40]), 12, None).await });
    let _held_ga = srv.req_rx.recv().await.unwrap();
    let _ = srv.goaway_tx.send(());
    assert!(ga_req.await.unwrap().is_err());

    // 4. Reply buffer bound enforced without domain cooldown
    let lb = Arc::clone(&lane);
    let big_rsp = tokio::spawn(async move { lb.post(Bytes::from(vec![b'b'; 40]), 13, None).await });
    let r_big = srv.req_rx.recv().await.unwrap();
    respond_bytes(
        r_big,
        200,
        "application/octet-stream",
        Bytes::from(vec![b'9'; 256]),
        Some(256),
    );
    assert!(matches!(
        big_rsp.await.unwrap(),
        Err(CfH2Error::ReplyBufferFull(_))
    ));
    assert_eq!(lane.reply_buffer_bytes(), 0);

    lane.close().await;
}

#[test]
fn replay_tracker_enforces_safety_and_budget_invariants() {
    let timing = ReplayTiming {
        idle: Duration::from_secs(1),
        request: Duration::from_secs(3),
        check: Duration::from_millis(250),
        max_age: Duration::from_secs(30),
        slot: Duration::from_secs(30),
        retry: Duration::from_secs(2),
    };
    let t0 = Instant::now();
    let mut tr = ReplayTracker::new(timing, t0);

    // 1. Plaintext MTProto handshake (auth_key_id == 0) is NEVER stored/replayed or rotated
    let plain = Bytes::from(vec![0u8; 40]);
    tr.start_original(1, &plain, t0);
    tr.mark_upload_complete(1, t0);
    assert!(tr
        .next_recovery_action(t0 + Duration::from_secs(5), false)
        .is_none());
    assert!(tr
        .pick_capacity_victim(t0 + Duration::from_secs(5))
        .is_none());
    tr.finish_request(1);

    // 2. Oversized packet (>64 KiB) is NEVER stored/replayed or rotated
    let mut big = vec![0x11u8; REPLAY_HISTORY_BYTES + 4];
    big[0] = 0xaa;
    let big_b = Bytes::from(big);
    tr.start_original(2, &big_b, t0);
    tr.mark_upload_complete(2, t0);
    assert!(tr
        .next_recovery_action(t0 + Duration::from_secs(5), false)
        .is_none());
    assert!(tr
        .pick_capacity_victim(t0 + Duration::from_secs(5))
        .is_none());
    tr.finish_request(2);

    // 3. Deadline starts ONLY after mark_upload_complete (unsent upload never duplicated!)
    let enc = Bytes::from_static(b"key12345encrypted-packet-body!!!");
    tr.start_original(3, &enc, t0);
    assert!(tr
        .next_recovery_action(t0 + Duration::from_secs(10), false)
        .is_none());
    assert!(tr
        .pick_capacity_victim(t0 + Duration::from_secs(10))
        .is_none());

    let t_sent = t0 + Duration::from_secs(1);
    tr.mark_upload_complete(3, t_sent);
    assert!(tr
        .next_recovery_action(t_sent + Duration::from_secs(2), false)
        .is_none());
    let act = tr
        .next_recovery_action(t_sent + Duration::from_secs(3), false)
        .expect("overdue replay due");
    assert_eq!(act.body, enc);
    assert_eq!(act.cancel_first, None);

    // 4. Native backpressure & active response download pause recovery
    assert!(tr
        .next_recovery_action(t_sent + Duration::from_secs(3), true)
        .is_none());
    tr.mark_response_started(3, t_sent + Duration::from_secs(3));
    assert!(tr
        .next_recovery_action(t_sent + Duration::from_secs(4), false)
        .is_none());
    assert!(tr
        .pick_capacity_victim(t_sent + Duration::from_secs(4))
        .is_none());

    // 5. Distinct reply refreshes attempt budget; duplicate reply does NOT
    tr.finish_request(3);
    let mut t_cur = t_sent + Duration::from_secs(5);
    for attempt in 0..REPLAY_MAX_ATTEMPTS {
        let rid = 100 + u64::from(attempt);
        assert!(tr.start_replay(rid, &enc, t_cur, false));
        tr.finish_request(rid);
        t_cur += Duration::from_secs(3);
    }
    assert!(
        tr.next_recovery_action(t_cur, false).is_none(),
        "budget exhausted"
    );

    // Record new distinct reply -> refreshes budget
    tr.start_original(200, &enc, t_cur);
    let rep1 = [0x42u8; 32];
    tr.record_reply(200, &rep1, t_cur);
    tr.finish_request(200);
    t_cur += Duration::from_secs(3);
    assert!(tr.start_replay(201, &enc, t_cur, false));
    // Duplicate reply prefix must NOT reset attempts back to 0
    tr.record_reply(201, &rep1, t_cur);
    tr.finish_request(201);
    t_cur += Duration::from_secs(3);
    assert!(tr.start_replay(202, &enc, t_cur, false));
    tr.finish_request(202);
    t_cur += Duration::from_secs(3);
    assert!(tr.start_replay(203, &enc, t_cur, false));
    tr.finish_request(203);
    t_cur += Duration::from_secs(3);
    assert!(
        !tr.start_replay(204, &enc, t_cur, false),
        "duplicate reply must not refresh budget"
    );

    // 6. Expiry after REPLAY_MAX_AGE blocks replay
    let t_exp = t0 + Duration::from_secs(35);
    assert!(tr.next_recovery_action(t_exp, false).is_none());

    // 7. Switching auth_key_id flushes prior history; capacity victim prefers overdue replays
    let mut tr2 = ReplayTracker::new(timing, t0);
    let p_a = Bytes::from_static(b"keyAAAAAbody-one-padding-bytes!!");
    let p_b = Bytes::from_static(b"keyAAAAAbody-two-padding-bytes!!");
    let p_c = Bytes::from_static(b"keyAAAAAbody-three-padding-byte!");
    tr2.start_original(1, &p_a, t0);
    tr2.mark_upload_complete(1, t0);
    tr2.start_original(2, &p_b, t0);
    tr2.mark_upload_complete(2, t0);
    tr2.start_original(3, &p_c, t0);
    tr2.mark_upload_complete(3, t0);
    let t_due = t0 + Duration::from_secs(4);
    assert!(tr2.start_replay(10, &p_a, t_due, false));
    tr2.mark_upload_complete(10, t_due);
    assert!(tr2.start_replay(11, &p_b, t_due, false));
    tr2.mark_upload_complete(11, t_due);
    assert_eq!(MAX_CHANNEL_REPLAYS, 2);
    // 3rd concurrent replay blocked until slot timeout
    assert!(tr2
        .next_recovery_action(t_due + Duration::from_secs(1), false)
        .is_none());
    // Capacity victim selects replay (10 or 11) before original (1)
    let victim = tr2
        .pick_capacity_victim(t_due + Duration::from_secs(4))
        .unwrap();
    assert!(victim == 10 || victim == 11);

    let new_key = Bytes::from_static(b"keyBBBBBnew-session-body-bytes!!");
    tr2.start_original(20, &new_key, t_due);
    tr2.finish_request(20);
    assert!(!tr2.start_replay(21, &p_c, t_due + Duration::from_secs(5), false));
}
