//! Audit log: one JSON object per line on stdout (diagnostics go to stderr).
//!
//! A proxied request reserves its place in the log *before* it is
//! forwarded, so nothing reaches the apiserver unrecorded: if the log can't
//! be written, requests wait and then fail. The line is written when the
//! response head arrives, or when the request is abandoned. Lines are
//! written by a separate thread, because a blocked stdout would otherwise
//! stop the single-threaded runtime.

use std::collections::VecDeque;
use std::io::Write;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use hyper::{Method, StatusCode};
use serde_json::{json, Value};
use tokio::sync::{mpsc, oneshot};

use crate::access::AccessRequest;
use crate::util::{rfc3339, unix_now};

/// More than the default number of proxy connections, each of which has at
/// most one request in flight.
const QUEUE: usize = 1024;
const WAIT: Duration = Duration::from_secs(5);
/// Lines kept in memory for the dashboard.
const RECENT: usize = 200;
const MAX_FIELD: usize = 512;

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Level {
    /// Access decisions, SCIM changes and revocations only.
    Off,
    /// Also proxied requests that can change something or open a stream.
    Write,
    /// Every proxied request.
    All,
}

enum Msg {
    Line(String),
    Flush(oneshot::Sender<()>),
}

type Recent = Arc<Mutex<VecDeque<String>>>;

pub struct Audit {
    level: Level,
    tx: mpsc::Sender<Msg>,
    recent: Recent,
}

impl Audit {
    pub fn new(level: Level) -> Self {
        Self::with_writer(level, std::io::stdout())
    }

    fn with_writer(level: Level, mut out: impl Write + Send + 'static) -> Self {
        let (tx, mut rx) = mpsc::channel(QUEUE);
        let recent = Recent::default();
        let ring = recent.clone();
        let run = move || {
            let mut batch = Vec::new();
            while let Some(first) = rx.blocking_recv() {
                let (mut msg, mut flushed) = (Some(first), Vec::new());
                batch.clear();
                while let Some(m) = msg {
                    match m {
                        Msg::Line(l) => {
                            batch.extend_from_slice(l.as_bytes());
                            let mut r = ring.lock().unwrap_or_else(|p| p.into_inner());
                            if r.len() == RECENT {
                                r.pop_front();
                            }
                            r.push_back(l);
                        }
                        Msg::Flush(done) => flushed.push(done),
                    }
                    msg = if batch.len() < 64 * 1024 {
                        rx.try_recv().ok()
                    } else {
                        None
                    };
                }
                if let Err(e) = out.write_all(&batch).and_then(|()| out.flush()) {
                    // From here on requests are refused instead of going
                    // unrecorded. Closed before anyone waiting for a flush
                    // is let go, so they can't slip in another request.
                    rx.close();
                    crate::error!("audit log: {e}");
                    return;
                }
                for f in flushed {
                    let _ = f.send(());
                }
            }
        };
        std::thread::Builder::new()
            .name("audit".into())
            .stack_size(64 * 1024)
            .spawn(run)
            .expect("spawn audit thread");
        Audit { level, tx, recent }
    }

    /// Write an event, waiting for room. `false` if it could not be queued.
    pub async fn record(&self, event: &Value) -> bool {
        match self.reserve().await {
            Some(p) => {
                p.send(Msg::Line(format!("{event}\n")));
                true
            }
            None => false,
        }
    }

    async fn reserve(&self) -> Option<mpsc::Permit<'_, Msg>> {
        tokio::time::timeout(WAIT, self.tx.reserve())
            .await
            .ok()?
            .ok()
    }

    /// Start the record of one proxied request. `None` means the log is
    /// unavailable and the request must not be forwarded.
    pub async fn begin(&self, req: RequestInfo) -> Option<RequestAudit<'_>> {
        let wanted = match self.level {
            Level::Off => false,
            Level::Write => req.upgrade || !matches!(req.method, Method::GET | Method::HEAD),
            Level::All => true,
        };
        let permit = match wanted {
            true => Some(self.reserve().await?),
            false => None,
        };
        Some(RequestAudit {
            permit,
            req,
            started: Instant::now(),
            outcome: Err("aborted"),
        })
    }

    /// The end of a proxied exec/attach/port-forward stream.
    pub async fn stream_end(
        &self,
        user: &str,
        cluster: &str,
        path: &str,
        started: Instant,
        revoked: bool,
    ) {
        if self.level == Level::Off {
            return;
        }
        self.record(&json!({
            "time": rfc3339(unix_now()), "event": "stream_end", "user": user,
            "cluster": cluster, "path": clip(path),
            "ms": started.elapsed().as_millis() as u64,
            "reason": if revoked { "revoked" } else { "closed" },
        }))
        .await;
    }

    /// Latest lines of this replica, newest first.
    pub fn recent(&self) -> Vec<Value> {
        let r = self.recent.lock().unwrap_or_else(|p| p.into_inner());
        r.iter()
            .rev()
            .filter_map(|l| serde_json::from_str(l).ok())
            .collect()
    }

    /// Wait until everything queued so far is written (on shutdown).
    pub async fn flush(&self) {
        let (tx, rx) = oneshot::channel();
        if let Some(p) = self.reserve().await {
            p.send(Msg::Flush(tx));
            let _ = tokio::time::timeout(WAIT, rx).await;
        }
    }
}

pub struct RequestInfo {
    pub user: Arc<str>,
    pub cluster: Arc<str>,
    /// Approved requests in force for the user.
    pub grants: Vec<String>,
    pub ip: IpAddr,
    pub method: Method,
    pub uri: hyper::Uri,
    pub upgrade: bool,
    pub agent: Option<hyper::header::HeaderValue>,
    /// The id this request has in the apiserver's own audit log.
    pub audit_id: String,
}

/// Writes its line when dropped, so a client that disconnects while the
/// apiserver is working still leaves a record.
pub struct RequestAudit<'a> {
    permit: Option<mpsc::Permit<'a, Msg>>,
    req: RequestInfo,
    started: Instant,
    outcome: Result<StatusCode, &'static str>,
}

impl RequestAudit<'_> {
    pub fn finish(mut self, outcome: Result<StatusCode, &'static str>) {
        self.outcome = outcome;
    }
}

impl Drop for RequestAudit<'_> {
    fn drop(&mut self) {
        let Some(p) = self.permit.take() else { return };
        let r = &self.req;
        // The query is left out: `exec` puts the command line there, secrets
        // included. `audit_id` finds it in the apiserver's own audit log.
        let mut v = json!({
            "time": rfc3339(unix_now()), "event": "api", "user": &*r.user, "ip": r.ip.to_string(),
            "cluster": &*r.cluster,
            "method": r.method.as_str(), "path": clip(r.uri.path()), "audit_id": r.audit_id,
            "ms": self.started.elapsed().as_millis() as u64,
        });
        match self.outcome {
            Ok(s) => v["status"] = json!(s.as_u16()),
            Err(e) => v["error"] = json!(e),
        }
        if !r.grants.is_empty() {
            v["grants"] = json!(r.grants);
        }
        if let Some(a) = r.agent.as_ref().and_then(|a| a.to_str().ok()) {
            v["agent"] = json!(clip(a));
        }
        p.send(Msg::Line(format!("{v}\n")));
    }
}

fn clip(s: &str) -> &str {
    &s[..s.floor_char_boundary(MAX_FIELD)]
}

pub fn access_event(r: &AccessRequest) -> Value {
    let now = unix_now();
    let mut v = r.to_json(now);
    v["time"] = json!(rfc3339(now));
    v["event"] = json!("access");
    v
}

/// A valid token of a user who isn't (or is no longer) allowed in.
pub fn denied_event(user: &str, ip: IpAddr, method: &Method, path: &str) -> Value {
    json!({
        "time": rfc3339(unix_now()), "event": "denied", "user": clip(user), "ip": ip.to_string(),
        "method": method.as_str(), "path": clip(path), "status": 403,
    })
}

/// A finished dashboard login.
pub fn login_event(user: &str, ip: IpAddr) -> Value {
    json!({
        "time": rfc3339(unix_now()), "event": "login", "user": clip(user), "ip": ip.to_string(),
    })
}

pub fn scim_event(ip: IpAddr, method: &Method, path: &str, status: StatusCode) -> Value {
    json!({
        "time": rfc3339(unix_now()), "event": "scim", "ip": ip.to_string(),
        "method": method.as_str(), "path": clip(path), "status": status.as_u16(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Clone, Default)]
    struct Sink(Arc<Mutex<Vec<u8>>>);
    impl Write for Sink {
        fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(b);
            Ok(b.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    struct Broken;
    impl Write for Broken {
        fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
            Err(std::io::ErrorKind::BrokenPipe.into())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    fn info(method: Method, upgrade: bool) -> RequestInfo {
        RequestInfo {
            audit_id: "id-1".into(),
            user: "a@x.com".into(),
            cluster: "dev".into(),
            grants: vec!["r1".into()],
            ip: [10, 0, 0, 1].into(),
            method,
            uri: "/api/v1/pods/p/exec?command=secret".parse().unwrap(),
            upgrade,
            agent: None,
        }
    }

    fn lines(s: &Sink) -> Vec<Value> {
        let b = s.0.lock().unwrap().clone();
        b.split(|&c| c == b'\n')
            .filter(|l| !l.is_empty())
            .map(|l| serde_json::from_slice(l).unwrap())
            .collect()
    }

    #[tokio::test(flavor = "current_thread")]
    async fn finished_and_abandoned_requests_are_recorded() {
        let s = Sink::default();
        let a = Audit::with_writer(Level::All, s.clone());
        let r = a.begin(info(Method::GET, false)).await.unwrap();
        r.finish(Ok(StatusCode::OK));
        drop(a.begin(info(Method::DELETE, false)).await.unwrap());
        a.flush().await;
        let l = lines(&s);
        assert_eq!(
            (&l[0]["status"], &l[0]["audit_id"]),
            (&json!(200), &json!("id-1"))
        );
        assert_eq!(l[0]["path"], "/api/v1/pods/p/exec");
        assert_eq!(l[0]["grants"], json!(["r1"]));
        assert_eq!(l[1]["error"], "aborted");
        assert!(!String::from_utf8_lossy(&s.0.lock().unwrap()).contains("secret"));
        assert_eq!(a.recent()[0]["method"], "DELETE");
    }

    #[tokio::test(flavor = "current_thread")]
    async fn write_level_keeps_changes_and_streams() {
        let s = Sink::default();
        let a = Audit::with_writer(Level::Write, s.clone());
        for (m, up) in [
            (Method::GET, false),
            (Method::GET, true),
            (Method::POST, false),
        ] {
            drop(a.begin(info(m, up)).await.unwrap());
        }
        a.flush().await;
        assert_eq!(lines(&s).len(), 2);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn a_dead_log_refuses_requests() {
        let a = Audit::with_writer(Level::All, Broken);
        a.record(&json!({})).await;
        a.flush().await;
        assert!(a.begin(info(Method::GET, false)).await.is_none());
    }
}
