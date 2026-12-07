//! TLS listener with a connection cap and conservative HTTP/1.1 settings.

use std::collections::HashMap;
use std::convert::Infallible;
use std::future::Future;
use std::hash::Hash;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::{Arc, Mutex, Weak};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Request, Response};
use hyper_util::rt::{TokioIo, TokioTimer};
use rustls_pki_types::{pem::PemObject, CertificateDer, PrivateKeyDer};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::{TcpListener, TcpSocket};
use tokio::sync::Semaphore;
use tokio::time::Sleep;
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

const TLS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);
/// Covers both the first request head and keep-alive idle time (hyper
/// restarts it whenever it waits for a new request).
const HEADER_READ_TIMEOUT: Duration = Duration::from_secs(15);
/// A peer that stops reading for this long (pipelining without reading,
/// a stuck exec client) loses its connection and its slot.
const WRITE_STALL_TIMEOUT: Duration = Duration::from_secs(60);

/// Ciphertext waiting for a slow reader, per connection (rustls: 64 KiB).
const TLS_SEND_BUFFER: usize = 16 * 1024;

/// The kernel's buffers count towards the pod's memory limit, and it would let
/// them grow to megabytes for a slow reader. Linux doubles this value; that is
/// still good for 4 MB/s to someone 50 ms away.
const SOCKET_SEND_BUFFER: u32 = 128 * 1024;
/// Of that, what may wait without being sent: little for someone who doesn't
/// read, while a fast connection can have the whole buffer in flight.
#[cfg(target_os = "linux")]
const SOCKET_UNSENT: u32 = 16 * 1024;

/// How much each client address, or user, has open. The guard decrements on
/// drop.
pub struct Counts<K>(Mutex<HashMap<K, usize>>);

pub struct Slot<K: Hash + Eq>(Arc<Counts<K>>, K);

impl<K> Default for Counts<K> {
    fn default() -> Self {
        Counts(Default::default())
    }
}

impl<K: Hash + Eq + Clone> Counts<K> {
    pub fn acquire(self: &Arc<Self>, key: &K, max: usize) -> Option<Slot<K>> {
        let mut m = self.0.lock().unwrap_or_else(|p| p.into_inner());
        if m.get(key).copied().unwrap_or(0) >= max {
            return None;
        }
        *m.entry(key.clone()).or_insert(0) += 1;
        Some(Slot(self.clone(), key.clone()))
    }
}

/// What a response costs at most while its reader is slow: buffers of both
/// TLS connections and of the sockets. Measured: 310 KB.
const SLOW_READER: u64 = 320 << 10;
/// How long a new request may take until the kernel's numbers include it.
const NEW: Duration = Duration::from_secs(5);

#[derive(Debug, PartialEq, Clone, Copy)]
pub enum Room {
    Plenty,
    Little,
    None,
}

/// Is the pod close to the memory limit of its cgroup (v2)? What has only
/// just begun counts with all it may come to need, or a burst would be let in
/// before any of it shows.
#[derive(Default)]
pub struct Memory(Mutex<Usage>);

#[derive(Default)]
struct Usage {
    /// Limit and use, looked up at most every 50 ms; `None` without a limit.
    last: Option<(Instant, Option<(u64, u64)>)>,
    new: Vec<(Instant, Weak<()>)>,
}

impl Memory {
    pub fn room(&self) -> Room {
        let mut u = self.0.lock().unwrap_or_else(|p| p.into_inner());
        let usage = match u.last {
            Some((at, usage)) if at.elapsed() < Duration::from_millis(50) => usage,
            _ => {
                let read = |f| std::fs::read_to_string(format!("/sys/fs/cgroup/memory.{f}")).ok();
                let now = || usage(&read("max")?, &read("current")?, &read("stat")?);
                let now = now();
                u.last = Some((Instant::now(), now));
                now
            }
        };
        u.new
            .retain(|(at, open)| open.strong_count() > 0 && at.elapsed() < NEW);
        usage.map_or(Room::Plenty, |(max, used)| {
            room(max, used + u.new.len() as u64 * SLOW_READER)
        })
    }

    /// To be kept for as long as the request is open.
    pub fn begin(&self) -> Arc<()> {
        let open = Arc::new(());
        let mut u = self.0.lock().unwrap_or_else(|p| p.into_inner());
        u.new.push((Instant::now(), Arc::downgrade(&open)));
        open
    }
}

fn room(max: u64, used: u64) -> Room {
    match used * 100 / max.max(1) {
        0..=60 => Room::Plenty,
        61..=80 => Room::Little,
        _ => Room::None,
    }
}

/// Limit and use without the page cache, which the kernel takes back.
fn usage(max: &str, current: &str, stat: &str) -> Option<(u64, u64)> {
    let number = |s: &str| s.trim().parse::<u64>().ok();
    let cache = stat.lines().find_map(|l| number(l.strip_prefix("file ")?));
    Some((
        number(max)?,
        number(current)?.saturating_sub(cache.unwrap_or(0)),
    ))
}

impl<K: Hash + Eq> Drop for Slot<K> {
    fn drop(&mut self) {
        let mut m = (self.0).0.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(n) = m.get_mut(&self.1) {
            *n -= 1;
            if *n == 0 {
                m.remove(&self.1);
            }
        }
    }
}

/// Fails writes that make no progress for `limit`. Idle connections (no
/// pending write) are unaffected, so quiet watches and exec sessions live on.
pub struct StallGuard<T> {
    io: T,
    limit: Duration,
    stalled: Option<Pin<Box<Sleep>>>,
}

impl<T> StallGuard<T> {
    pub fn new(io: T, limit: Duration) -> Self {
        StallGuard {
            io,
            limit,
            stalled: None,
        }
    }

    fn on_pending(&mut self, cx: &mut Context<'_>) -> Poll<io::Error> {
        let limit = self.limit;
        let t = self
            .stalled
            .get_or_insert_with(|| Box::pin(tokio::time::sleep(limit)));
        match t.as_mut().poll(cx) {
            Poll::Ready(()) => Poll::Ready(io::Error::new(
                io::ErrorKind::TimedOut,
                "peer stopped reading",
            )),
            Poll::Pending => Poll::Pending,
        }
    }
}

impl<T: AsyncRead + Unpin> AsyncRead for StallGuard<T> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().io).poll_read(cx, buf)
    }
}

impl<T: AsyncWrite + Unpin> AsyncWrite for StallGuard<T> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        match Pin::new(&mut this.io).poll_write(cx, buf) {
            Poll::Pending => this.on_pending(cx).map(Err),
            r => {
                this.stalled = None;
                r
            }
        }
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        match Pin::new(&mut this.io).poll_write_vectored(cx, bufs) {
            Poll::Pending => this.on_pending(cx).map(Err),
            r => {
                this.stalled = None;
                r
            }
        }
    }

    fn is_write_vectored(&self) -> bool {
        self.io.is_write_vectored()
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        match Pin::new(&mut this.io).poll_flush(cx) {
            Poll::Pending => this.on_pending(cx).map(Err),
            r => {
                this.stalled = None;
                r
            }
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().io).poll_shutdown(cx)
    }
}

fn listen(addr: SocketAddr) -> io::Result<TcpListener> {
    let s = match addr {
        SocketAddr::V4(_) => TcpSocket::new_v4()?,
        SocketAddr::V6(_) => TcpSocket::new_v6()?,
    };
    s.set_reuseaddr(true)?;
    // Accepted connections inherit it.
    s.set_send_buffer_size(SOCKET_SEND_BUFFER)?;
    s.bind(addr)?;
    s.listen(1024)
}

#[allow(clippy::too_many_arguments)]
pub async fn serve<F, Fut>(
    name: &'static str,
    addr: SocketAddr,
    tls: Arc<rustls::ServerConfig>,
    max_connections: usize,
    max_per_ip: usize,
    shared: Arc<Shared>,
    handler: F,
) -> Result<()>
where
    F: Fn(Arc<Shared>, Request<Incoming>, IpAddr) -> Fut + Copy + Send + 'static,
    Fut: Future<Output = Response<RespBody>> + Send + 'static,
{
    let listener = listen(addr).map_err(|e| err(format!("{name} bind {addr}: {e}")))?;
    let acceptor = TlsAcceptor::from(tls);
    let limit = Arc::new(Semaphore::new(max_connections));
    let per_ip = Arc::new(Counts::default());
    info!("{name} listening on {addr}");
    loop {
        let permit = limit
            .clone()
            .acquire_owned()
            .await
            .expect("semaphore never closed");
        let (tcp, peer) = match listener.accept().await {
            Ok(c) => c,
            Err(e) => {
                warn!("{name} accept: {e}");
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            }
        };
        let ip_slot = if max_per_ip > 0 {
            match per_ip.acquire(&peer.ip(), max_per_ip) {
                Some(s) => Some(s),
                None => continue, // drops the socket; permit returns
            }
        } else {
            None
        };
        let _ = tcp.set_nodelay(true);
        #[cfg(target_os = "linux")]
        let _ = socket2::SockRef::from(&tcp).set_tcp_notsent_lowat(SOCKET_UNSENT);
        let acceptor = acceptor.clone();
        let shared = shared.clone();
        tokio::spawn(async move {
            let _permit = permit;
            let _ip_slot = ip_slot;
            let mut tls =
                match tokio::time::timeout(TLS_HANDSHAKE_TIMEOUT, acceptor.accept(tcp)).await {
                    Ok(Ok(s)) => s,
                    _ => return,
                };
            tls.get_mut().1.set_buffer_limit(Some(TLS_SEND_BUFFER));
            let svc = service_fn(move |req| {
                let shared = shared.clone();
                async move { Ok::<_, Infallible>(handler(shared, req, peer.ip()).await) }
            });
            let conn = http1::Builder::new()
                .timer(TokioTimer::new())
                .header_read_timeout(HEADER_READ_TIMEOUT)
                .max_buf_size(16 * 1024)
                .serve_connection(TokioIo::new(StallGuard::new(tls, WRITE_STALL_TIMEOUT)), svc)
                .with_upgrades();
            let _ = conn.await;
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn slots_are_counted_per_key() {
        let c = Arc::new(Counts::default());
        let a = [c.acquire(&"a", 2), c.acquire(&"a", 2)];
        assert!(a.iter().all(Option::is_some));
        assert!(c.acquire(&"a", 2).is_none() && c.acquire(&"b", 2).is_some());
        drop(a);
        assert!(c.acquire(&"a", 1).is_some() && c.acquire(&"a", 0).is_none());
        assert!(c.0.lock().unwrap().is_empty());
    }

    #[test]
    fn memory_is_counted_without_the_page_cache() {
        let stat = "anon 50\nfile 40\nfile_mapped 9\n";
        assert_eq!(usage("100\n", "90\n", stat), Some((100, 50)));
        assert_eq!(usage("max\n", "90\n", "file 0\n"), None);
        assert_eq!(room(100, 60), Room::Plenty);
        assert_eq!(room(100, 61), Room::Little);
        assert_eq!(room(100, 81), Room::None);
    }

    #[test]
    fn a_burst_is_counted_before_it_uses_memory() {
        let m = Memory::default();
        let limit = Some((32 << 20, 2 << 20));
        let look = |m: &Memory| {
            m.0.lock().unwrap().last = Some((Instant::now(), limit));
            m.room()
        };
        let mut open: Vec<_> = (0..50).map(|_| m.begin()).collect();
        assert_eq!(look(&m), Room::Plenty);
        open.extend((0..50).map(|_| m.begin()));
        assert_eq!(look(&m), Room::None);
        // Finished requests no longer count.
        drop(open);
        assert_eq!(look(&m), Room::Plenty);
        assert!(m.0.lock().unwrap().new.is_empty());
    }
}
