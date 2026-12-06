//! TLS listener with a connection cap and conservative HTTP/1.1 settings.

use std::convert::Infallible;
use std::future::Future;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Request, Response};
use hyper_util::rt::{TokioIo, TokioTimer};
use rustls_pki_types::{pem::PemObject, CertificateDer, PrivateKeyDer};
use tokio::net::TcpListener;
use tokio::sync::Semaphore;
use tokio_rustls::TlsAcceptor;

use crate::app::Shared;
use crate::util::{err, RespBody, Result};
use crate::{info, warn};

pub fn tls_config(cert_path: &str, key_path: &str) -> Result<Arc<rustls::ServerConfig>> {
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(cert_path)
        .map_err(|e| err(format!("{cert_path}: {e}")))?
        .collect::<std::result::Result<_, _>>()
        .map_err(|e| err(format!("{cert_path}: {e}")))?;
    if certs.is_empty() {
        return Err(err(format!("{cert_path}: no certificates")));
    }
    let key =
        PrivateKeyDer::from_pem_file(key_path).map_err(|e| err(format!("{key_path}: {e}")))?;
    let mut cfg = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(certs, key)?;
    // HTTP/1.1 only: required for SPDY/WebSocket upgrades and keeps memory low.
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(Arc::new(cfg))
}

pub async fn serve<F, Fut>(
    name: &'static str,
    addr: SocketAddr,
    tls: Arc<rustls::ServerConfig>,
    max_connections: usize,
    shared: Arc<Shared>,
    handler: F,
) -> Result<()>
where
    F: Fn(Arc<Shared>, Request<Incoming>) -> Fut + Copy + Send + 'static,
    Fut: Future<Output = Response<RespBody>> + Send + 'static,
{
    let listener = TcpListener::bind(addr)
        .await
        .map_err(|e| err(format!("{name} bind {addr}: {e}")))?;
    let acceptor = TlsAcceptor::from(tls);
    let limit = Arc::new(Semaphore::new(max_connections));
    info!("{name} listening on {addr}");
    loop {
        let permit = limit
            .clone()
            .acquire_owned()
            .await
            .expect("semaphore never closed");
        let (tcp, _peer) = match listener.accept().await {
            Ok(c) => c,
            Err(e) => {
                warn!("{name} accept: {e}");
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            }
        };
        let _ = tcp.set_nodelay(true);
        let acceptor = acceptor.clone();
        let shared = shared.clone();
        tokio::spawn(async move {
            let _permit = permit;
            let tls =
                match tokio::time::timeout(Duration::from_secs(10), acceptor.accept(tcp)).await {
                    Ok(Ok(s)) => s,
                    _ => return,
                };
            let svc = service_fn(move |req| {
                let shared = shared.clone();
                async move { Ok::<_, Infallible>(handler(shared, req).await) }
            });
            let conn = http1::Builder::new()
                .timer(TokioTimer::new())
                .header_read_timeout(Duration::from_secs(30))
                .max_buf_size(16 * 1024)
                .serve_connection(TokioIo::new(tls), svc)
                .with_upgrades();
            let _ = conn.await;
        });
    }
}
