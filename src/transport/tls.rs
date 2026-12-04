//! Strict verified TLS client connectors with pluggable backend support.
//!
//! - Default feature `tls-rustls`: pure-Rust `rustls` + `ring` with bundled
//!   Mozilla CA roots (`webpki-roots`) plus optional PEM CA bundle override.
//! - Feature `tls-native` (and `vendored-tls`): OpenSSL via `native-tls` for
//!   Tier-3 targets such as 32-bit MIPS where `ring` is unavailable.
//!
//! Certificate chain and hostname verification are **always** enabled; SNI
//! fronting with disabled hostname checks is intentionally prohibited.

use std::io;
use std::path::Path;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;
use tokio::time::timeout;

#[cfg(not(any(feature = "tls-rustls", feature = "tls-native")))]
compile_error!("Enable either feature `tls-rustls` (default) or `tls-native`.");

#[cfg(all(feature = "tls-rustls", feature = "tls-native"))]
compile_error!("Features `tls-rustls` and `tls-native` are mutually exclusive; pass --no-default-features --features tls-native.");

/// Entware default system CA bundle path installed by `opkg install ca-bundle`.
pub const ENTWARE_CA_BUNDLE: &str = "/opt/etc/ssl/certs/ca-certificates.crt";

/// Unified encrypted or plaintext client stream used by WebSocket & HTTP/2.
pub enum MaybeTlsStream {
    /// Unencrypted TCP stream (only permitted for explicit `TG_RE_PROXY_NO_SECURE=1` CF hops).
    Plain(TcpStream),
    /// Strictly verified TLS stream (`rustls` backend).
    #[cfg(feature = "tls-rustls")]
    Rustls(Box<tokio_rustls::client::TlsStream<TcpStream>>),
    /// Strictly verified TLS stream (`native-tls` / OpenSSL backend).
    #[cfg(feature = "tls-native")]
    Native(Box<tokio_native_tls::TlsStream<TcpStream>>),
}

impl MaybeTlsStream {
    /// Returns the negotiated ALPN protocol identifier (e.g. `b"h2"`), if any.
    #[must_use]
    pub fn negotiated_alpn(&self) -> Option<Vec<u8>> {
        match self {
            Self::Plain(_) => None,
            #[cfg(feature = "tls-rustls")]
            Self::Rustls(s) => s.get_ref().1.alpn_protocol().map(<[u8]>::to_vec),
            #[cfg(feature = "tls-native")]
            Self::Native(s) => s.get_ref().negotiated_alpn().ok().flatten(),
        }
    }
}

impl AsyncRead for MaybeTlsStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_read(cx, buf),
            #[cfg(feature = "tls-rustls")]
            Self::Rustls(s) => Pin::new(s.as_mut()).poll_read(cx, buf),
            #[cfg(feature = "tls-native")]
            Self::Native(s) => Pin::new(s.as_mut()).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for MaybeTlsStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_write(cx, buf),
            #[cfg(feature = "tls-rustls")]
            Self::Rustls(s) => Pin::new(s.as_mut()).poll_write(cx, buf),
            #[cfg(feature = "tls-native")]
            Self::Native(s) => Pin::new(s.as_mut()).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_flush(cx),
            #[cfg(feature = "tls-rustls")]
            Self::Rustls(s) => Pin::new(s.as_mut()).poll_flush(cx),
            #[cfg(feature = "tls-native")]
            Self::Native(s) => Pin::new(s.as_mut()).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_shutdown(cx),
            #[cfg(feature = "tls-rustls")]
            Self::Rustls(s) => Pin::new(s.as_mut()).poll_shutdown(cx),
            #[cfg(feature = "tls-native")]
            Self::Native(s) => Pin::new(s.as_mut()).poll_shutdown(cx),
        }
    }
}

/// Reusable, immutable TLS connector bundle carrying separate HTTP/1.1 (WebSocket)
/// and ALPN `h2` (CF HTTP/2) client configurations.
#[derive(Clone)]
pub struct TlsContext {
    #[cfg(feature = "tls-rustls")]
    ws: tokio_rustls::TlsConnector,
    #[cfg(feature = "tls-rustls")]
    h2: tokio_rustls::TlsConnector,
    #[cfg(feature = "tls-native")]
    ws: tokio_native_tls::TlsConnector,
    #[cfg(feature = "tls-native")]
    h2: tokio_native_tls::TlsConnector,
}

impl TlsContext {
    /// Builds verified TLS contexts for WebSocket and HTTP/2.
    ///
    /// When `ca_file` is `Some`, loads **only** certificates from that file (matching
    /// strict custom-CA isolation in tests and private deployments). When `None`,
    /// loads Entware's CA bundle if present alongside bundled Mozilla roots (`rustls`)
    /// or OpenSSL's default verified store (`native-tls`).
    pub fn new(ca_file: Option<&Path>) -> io::Result<Self> {
        build_tls_context(ca_file)
    }

    /// Performs a verified TLS handshake for HTTP/1.1 WebSocket using `server_name`
    /// for both SNI and certificate hostname verification.
    pub async fn connect_ws(
        &self,
        stream: TcpStream,
        server_name: &str,
        handshake_timeout: Duration,
    ) -> io::Result<MaybeTlsStream> {
        let name = server_name.trim_start_matches('[').trim_end_matches(']');
        #[cfg(feature = "tls-rustls")]
        {
            let sni = rustls_pki_types::ServerName::try_from(name.to_owned()).map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidInput, "invalid TLS server name")
            })?;
            let tls = timeout(handshake_timeout, self.ws.connect(sni, stream))
                .await
                .map_err(|_| {
                    io::Error::new(io::ErrorKind::TimedOut, "TLS handshake timed out")
                })??;
            Ok(MaybeTlsStream::Rustls(Box::new(tls)))
        }
        #[cfg(feature = "tls-native")]
        {
            let tls = timeout(handshake_timeout, self.ws.connect(name, stream))
                .await
                .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "TLS handshake timed out"))?
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
            Ok(MaybeTlsStream::Native(Box::new(tls)))
        }
    }

    /// Performs a verified TLS handshake enforcing ALPN `h2`.
    pub async fn connect_h2(
        &self,
        stream: TcpStream,
        server_name: &str,
        handshake_timeout: Duration,
    ) -> io::Result<MaybeTlsStream> {
        let name = server_name.trim_start_matches('[').trim_end_matches(']');
        let tls_stream = {
            #[cfg(feature = "tls-rustls")]
            {
                let sni =
                    rustls_pki_types::ServerName::try_from(name.to_owned()).map_err(|_| {
                        io::Error::new(io::ErrorKind::InvalidInput, "invalid TLS server name")
                    })?;
                let tls = timeout(handshake_timeout, self.h2.connect(sni, stream))
                    .await
                    .map_err(|_| {
                        io::Error::new(io::ErrorKind::TimedOut, "H2 TLS handshake timed out")
                    })??;
                MaybeTlsStream::Rustls(Box::new(tls))
            }
            #[cfg(feature = "tls-native")]
            {
                let tls = timeout(handshake_timeout, self.h2.connect(name, stream))
                    .await
                    .map_err(|_| {
                        io::Error::new(io::ErrorKind::TimedOut, "H2 TLS handshake timed out")
                    })?
                    .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
                MaybeTlsStream::Native(Box::new(tls))
            }
        };

        if tls_stream.negotiated_alpn().as_deref() != Some(b"h2") {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "CF origin did not negotiate h2",
            ));
        }
        Ok(tls_stream)
    }
}

#[cfg(feature = "tls-rustls")]
fn build_tls_context(ca_file: Option<&Path>) -> io::Result<TlsContext> {
    use std::fs::File;
    use std::io::BufReader;
    use std::sync::Arc;

    let mut roots = rustls::RootCertStore::empty();
    if let Some(path) = ca_file {
        let mut reader = BufReader::new(File::open(path)?);
        let certs: Vec<_> = rustls_pemfile::certs(&mut reader).collect::<Result<_, _>>()?;
        if certs.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "CA bundle contains no valid PEM certificates",
            ));
        }
        let (added, _) = roots.add_parsable_certificates(certs);
        if added == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "failed to load any certificate from CA bundle",
            ));
        }
    } else {
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        let entware = Path::new(ENTWARE_CA_BUNDLE);
        if entware.is_file() {
            if let Ok(file) = File::open(entware) {
                let mut reader = BufReader::new(file);
                let certs: Vec<_> = rustls_pemfile::certs(&mut reader)
                    .filter_map(Result::ok)
                    .collect();
                let _ = roots.add_parsable_certificates(certs);
            }
        }
    }

    // `ring` is used intentionally instead of `aws-lc-rs` to keep static musl
    // cross-compilation for router targets (aarch64/armv7/armv5te) lightweight
    // without requiring CMake/NASM.
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let roots = Arc::new(roots);

    let mut ws_cfg = rustls::ClientConfig::builder_with_provider(Arc::clone(&provider))
        .with_safe_default_protocol_versions()
        .map_err(io::Error::other)?
        .with_root_certificates(Arc::clone(&roots))
        .with_no_client_auth();
    ws_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];

    let mut h2_cfg = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(io::Error::other)?
        .with_root_certificates(roots)
        .with_no_client_auth();
    h2_cfg.alpn_protocols = vec![b"h2".to_vec()];

    Ok(TlsContext {
        ws: tokio_rustls::TlsConnector::from(Arc::new(ws_cfg)),
        h2: tokio_rustls::TlsConnector::from(Arc::new(h2_cfg)),
    })
}

#[cfg(feature = "tls-native")]
fn build_tls_context(ca_file: Option<&Path>) -> io::Result<TlsContext> {
    let build = |alpn: &[&str]| -> io::Result<tokio_native_tls::TlsConnector> {
        let mut builder = native_tls::TlsConnector::builder();
        builder.request_alpns(alpn);
        // Always disable OpenSSL's compile-time default CA paths so static
        // MIPS32 binaries do not fail startup when /etc/ssl or SSL_CERT_FILE
        // is missing on KeeneticOS; instead load explicit --ca-file or bundled
        // Mozilla root CAs + Entware's ca-bundle (exact parity with rustls).
        builder.disable_built_in_roots(true);
        let mut added = 0usize;
        if let Some(path) = ca_file {
            let pem = std::fs::read(path)?;
            let blocks = split_pem_certs(&pem);
            if blocks.is_empty() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "CA bundle contains no valid PEM certificates",
                ));
            }
            for block in blocks {
                let cert = native_tls::Certificate::from_pem(&block)
                    .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
                builder.add_root_certificate(cert);
                added += 1;
            }
        } else {
            for der in webpki_root_certs::TLS_SERVER_ROOT_CERTS {
                if let Ok(cert) = native_tls::Certificate::from_der(der.as_ref()) {
                    builder.add_root_certificate(cert);
                    added += 1;
                }
            }
            let entware = Path::new(ENTWARE_CA_BUNDLE);
            if entware.is_file() {
                if let Ok(pem) = std::fs::read(entware) {
                    for block in split_pem_certs(&pem) {
                        if let Ok(cert) = native_tls::Certificate::from_pem(&block) {
                            builder.add_root_certificate(cert);
                            added += 1;
                        }
                    }
                }
            }
        }
        if added == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "failed to load any root CA certificate",
            ));
        }
        let connector = builder.build().map_err(io::Error::other)?;
        Ok(tokio_native_tls::TlsConnector::from(connector))
    };

    Ok(TlsContext {
        ws: build(&["http/1.1"])?,
        h2: build(&["h2"])?,
    })
}

#[cfg(feature = "tls-native")]
fn split_pem_certs(pem: &[u8]) -> Vec<Vec<u8>> {
    let text = String::from_utf8_lossy(pem);
    let begin = "-----BEGIN CERTIFICATE-----";
    let end = "-----END CERTIFICATE-----";
    let mut out = Vec::new();
    let mut rest = text.as_ref();
    while let Some(start) = rest.find(begin) {
        rest = &rest[start..];
        let Some(stop) = rest.find(end) else {
            break;
        };
        let block_end = stop + end.len();
        out.push(rest.as_bytes()[..block_end].to_vec());
        rest = &rest[block_end..];
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_tls_context_loads_bundled_roots() {
        let ctx = TlsContext::new(None);
        assert!(ctx.is_ok(), "default TLS context failed: {:?}", ctx.err());
    }
}
