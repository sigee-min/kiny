//! Kubernetes impersonation reverse proxy.

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use bytes::Bytes;
use http_body_util::BodyExt;
use hyper::body::{Body, Frame, Incoming, SizeHint};
use hyper::header::{self, HeaderMap, HeaderName, HeaderValue};
use hyper::http::uri::{Authority, PathAndQuery, Scheme};
use hyper::{Request, Response, StatusCode, Uri, Version};
use hyper_util::rt::TokioIo;
use serde_json::json;
use tokio_util::sync::{CancellationToken, WaitForCancellationFutureOwned};

use crate::access::{eligible, Cluster};
use crate::app::Shared;
use crate::audit::RequestInfo;
use crate::clusters::Target;
use crate::oidc::bearer_token;
use crate::server::{Room, Slot};
use crate::state::{SessionTracker, StateSnapshot, Str, UserAccess};
use std::sync::atomic::AtomicU64;

use crate::util::{json_response, log_gate, BoxError, RespBody};
use crate::{info, warn};

/// Headers that apply to a single hop and must not be forwarded.
const HOP_BY_HOP: [&str; 8] = [
    "connection",
    "keep-alive",
    "proxy-connection",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailer",
    "transfer-encoding",
];

fn k8s_status(code: StatusCode, reason: &str, message: &str) -> Response<RespBody> {
    let v = json!({
        "kind": "Status",
        "apiVersion": "v1",
        "metadata": {},
        "status": "Failure",
        "message": message,
        "reason": reason,
        "code": code.as_u16(),
    });
    json_response(code, "application/json", &v)
}

pub use crate::state::reserved;

fn unauthorized(message: &str) -> Response<RespBody> {
    let mut r = k8s_status(StatusCode::UNAUTHORIZED, "Unauthorized", message);
    // Make unauthenticated clients pay for a new TLS handshake instead of
    // parking on a keep-alive slot.
    r.headers_mut()
        .insert(header::CONNECTION, HeaderValue::from_static("close"));
    r
}

fn not_ready() -> Response<RespBody> {
    k8s_status(
        StatusCode::SERVICE_UNAVAILABLE,
        "ServiceUnavailable",
        "proxy is not ready",
    )
}

fn forbidden(user: &str) -> Response<RespBody> {
    k8s_status(
        StatusCode::FORBIDDEN,
        "Forbidden",
        &format!("user {user:?} is not provisioned or is deactivated"),
    )
}

/// Remove everything a client could use to influence identity upstream,
/// plus hop-by-hop headers. `Upgrade`/`Connection: Upgrade` survive only for
/// upgrade requests.
pub fn sanitize_request_headers(h: &mut HeaderMap, upgrade: bool) {
    // Headers nominated via `Connection: foo, bar` are hop-by-hop too.
    let nominated: Vec<HeaderName> = h
        .get_all(header::CONNECTION)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|s| s.split(','))
        .filter_map(|t| HeaderName::from_bytes(t.trim().as_bytes()).ok())
        .filter(|n| !(upgrade && *n == header::UPGRADE))
        .collect();
    for n in nominated {
        h.remove(n);
    }
    // HeaderName is always lowercase, so this is a case-insensitive match.
    let spoofable: Vec<HeaderName> = h
        .keys()
        .filter(|k| k.as_str().starts_with("impersonate-"))
        .cloned()
        .collect();
    for n in spoofable {
        h.remove(n);
    }
    h.remove(header::AUTHORIZATION);
    h.remove(header::HOST);
    let ours = |v: &HeaderValue| {
        let mut at = v.as_bytes().windows(crate::portal::SESSION.len());
        at.any(|w| w == crate::portal::SESSION.as_bytes())
    };
    if h.get_all(header::COOKIE).iter().any(ours) {
        h.remove(header::COOKIE);
    }
    for n in HOP_BY_HOP {
        h.remove(n);
    }
    if upgrade {
        h.insert(header::CONNECTION, HeaderValue::from_static("Upgrade"));
    } else {
        h.remove(header::UPGRADE);
    }
}

fn strip_hop_by_hop(h: &mut HeaderMap) {
    let nominated: Vec<HeaderName> = h
        .get_all(header::CONNECTION)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|s| s.split(','))
        .filter_map(|t| HeaderName::from_bytes(t.trim().as_bytes()).ok())
        .collect();
    for n in nominated {
        h.remove(n);
    }
    for n in HOP_BY_HOP {
        h.remove(n);
    }
}

const IMPERSONATE_USER: HeaderName = HeaderName::from_static("impersonate-user");
const IMPERSONATE_GROUP: HeaderName = HeaderName::from_static("impersonate-group");
const AUDIT_ID: HeaderName = HeaderName::from_static("audit-id");

/// Inject the ServiceAccount credential and the user's pre-rendered
/// impersonation headers (reference-count bumps, no formatting).
pub fn inject_identity(
    h: &mut HeaderMap,
    access: &UserAccess,
    granted: Vec<HeaderValue>,
    auth: HeaderValue,
) -> Result<(), &'static str> {
    let user = access
        .user_header
        .clone()
        .ok_or("userName is reserved or not a valid header value")?;
    h.reserve(2 + access.group_headers.len() + granted.len());
    h.insert(header::AUTHORIZATION, auth);
    h.insert(IMPERSONATE_USER, user);
    for g in access.group_headers.iter() {
        h.append(IMPERSONATE_GROUP, g.clone());
    }
    for g in granted {
        h.append(IMPERSONATE_GROUP, g);
    }
    Ok(())
}

/// Look the user up, take their session token, then look again: a
/// revocation racing with this request either fails the second check or
/// cancels the token (the snapshot is swapped before tokens are cancelled).
///
/// The snapshot returned is the one that was checked last; everything about
/// the request must be derived from it.
pub fn authorize(
    load: impl Fn() -> Arc<StateSnapshot>,
    sessions: &SessionTracker,
    user_name: &str,
    cluster: &Cluster,
    key: &Str,
) -> Option<(Arc<StateSnapshot>, Arc<UserAccess>, CancellationToken)> {
    let check = || {
        let snap = load();
        let a = snap.lookup(user_name).filter(|a| a.active)?.clone();
        snap.may_enter(&a.user_id, cluster).then_some((snap, a))
    };
    let (_, first) = check()?;
    let cancel = sessions.session_token(&first.user_id, key);
    let (snap, access) = check()?;
    (access.user_id == first.user_id).then_some((snap, access, cancel))
}

/// `/clusters/<name>/...` goes to that cluster, anything else to the one
/// kiny runs in. Returns its index and how much of the path to drop.
fn route(targets: &[Target], path: &str) -> Option<(usize, usize)> {
    let Some(rest) = path.strip_prefix("/clusters/") else {
        return Some((targets.iter().position(Target::is_local)?, 0));
    };
    let name = rest.split('/').next().unwrap_or_default();
    let i = targets.iter().position(|t| *t.name == *name)?;
    Some((i, "/clusters/".len() + name.len()))
}

/// Clients follow redirects with their token, so one must not lead to
/// another host, or make a user act in another cluster. Returns the location
/// as seen from outside if it is a plain path in the same cluster, which is
/// reached at `cluster` (empty for the local one).
fn redirect_within(cluster: &str, location: &HeaderValue) -> Option<HeaderValue> {
    let to = location.to_str().ok()?;
    let path = to.split(['?', '#']).next()?;
    let plain = |s: &str| !matches!(&*s.to_ascii_lowercase().replace("%2e", "."), "." | "..");
    let elsewhere = !path.starts_with('/')
        || path.starts_with("//")
        || to.contains(|c: char| c == '\\' || c.is_ascii_whitespace())
        || !path.split('/').all(plain)
        || cluster.is_empty() && (path.starts_with("/clusters/") || crate::portal::owns(path));
    (!elsewhere).then(|| HeaderValue::from_str(&format!("{cluster}{to}")).ok())?
}

/// For a "forbidden" from the apiserver: which command would help. Only
/// roles this user may ask for, in that cluster, and doesn't have.
fn hint(shared: &Shared, user_id: &str, cluster: &str) -> Option<String> {
    let (snap, policy) = (shared.snapshot.load(), &shared.identity.policy);
    let held = |role: &str| {
        let ids: Vec<_> = snap.grants_in(user_id, cluster).collect();
        let mut all = snap.raw.access.requests.iter();
        all.any(|r| r.role == role && ids.iter().any(|g| g.request_id == r.id))
    };
    let roles: Vec<&str> = policy
        .roles
        .iter()
        .filter(|(n, r)| {
            policy.clusters_of(r).any(|c| c == cluster)
                && eligible(&snap.raw, r, user_id, false)
                && !held(n)
        })
        .map(|(n, _)| n.as_str())
        .take(4)
        .collect();
    (!roles.is_empty()).then(|| {
        let (first, all) = (roles[0], roles.join(", "));
        format!(
            "\nTo get temporary access (roles: {all}), run:\n  \
             kinyctl request {first} --cluster {cluster} --reason \"...\""
        )
    })
}

const MAX_STATUS: usize = 16 * 1024;

/// The last length-delimited field `number` of a protobuf message.
fn proto_field(mut b: &[u8], number: u64) -> Option<&[u8]> {
    fn varint(b: &mut &[u8]) -> Option<u64> {
        let mut v = 0;
        for shift in (0..64).step_by(7) {
            let (&byte, rest) = b.split_first()?;
            *b = rest;
            v |= u64::from(byte & 0x7f) << shift;
            if byte < 0x80 {
                return Some(v);
            }
        }
        None
    }
    let mut found = None;
    while !b.is_empty() {
        let key = varint(&mut b)?;
        match key & 7 {
            0 => {
                varint(&mut b)?;
            }
            2 => {
                let len = usize::try_from(varint(&mut b)?).ok()?;
                let (value, rest) = b.split_at_checked(len)?;
                b = rest;
                if key >> 3 == number {
                    found = Some(value);
                }
            }
            _ => return None,
        }
    }
    found
}

fn put_proto(out: &mut Vec<u8>, number: u8, value: &[u8]) {
    out.push(number << 3 | 2);
    let mut n = value.len();
    while n >= 0x80 {
        out.push(n as u8 | 0x80);
        n >>= 7;
    }
    out.push(n as u8);
    out.extend_from_slice(value);
}

/// A `Status` with the hint after its message, as JSON or as the protobuf
/// that kubectl asks for: "k8s\0", then `Unknown{typeMeta = 1, raw = 2}`.
fn with_hint(body: &[u8], hint: &str) -> Option<Vec<u8>> {
    let Some(unknown) = body.strip_prefix(b"k8s\0") else {
        let mut v: serde_json::Value = serde_json::from_slice(body).ok()?;
        if v["kind"] != "Status" {
            return None;
        }
        v["message"] = json!(format!("{}{hint}", v["message"].as_str()?));
        return serde_json::to_vec(&v).ok();
    };
    let meta = proto_field(unknown, 1)?;
    if proto_field(meta, 2)? != b"Status" {
        return None;
    }
    let mut status = proto_field(unknown, 2)?.to_vec();
    let message = [proto_field(&status, 3)?, hint.as_bytes()].concat();
    // Of a repeated scalar field, the last one counts.
    put_proto(&mut status, 3, &message);
    let mut out = b"k8s\0".to_vec();
    put_proto(&mut out, 1, meta);
    put_proto(&mut out, 2, &status);
    Some(out)
}

/// Append the hint to a small `Status`; anything else passes as it is.
async fn explain(resp: Response<Incoming>, hint: String) -> Response<RespBody> {
    let (mut parts, body) = resp.into_parts();
    let bytes = match body.collect().await {
        Ok(b) => b.to_bytes(),
        Err(_) => {
            return k8s_status(
                StatusCode::BAD_GATEWAY,
                "BadGateway",
                "apiserver response cut off",
            )
        }
    };
    let out = with_hint(&bytes, &hint).map_or(bytes, Bytes::from);
    strip_hop_by_hop(&mut parts.headers);
    parts
        .headers
        .insert(header::CONTENT_LENGTH, out.len().into());
    Response::from_parts(parts, crate::util::full(out))
}

fn explainable(resp: &Response<Incoming>) -> bool {
    let h = resp.headers();
    let len = h
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok()?.parse().ok());
    resp.status() == StatusCode::FORBIDDEN
        && len.is_some_and(|n: usize| n <= MAX_STATUS)
        && !h.contains_key(header::CONTENT_ENCODING)
        && h.get(header::CONTENT_TYPE).is_some_and(|v| {
            let v = v.as_bytes();
            v.starts_with(b"application/json")
                || v.starts_with(b"application/vnd.kubernetes.protobuf")
        })
}

/// Upstream apiserver address, parsed once.
pub struct Upstream {
    scheme: Scheme,
    authority: Authority,
    /// Path prefix of its address, if any (e.g. behind a gateway).
    prefix: Option<String>,
}

impl Upstream {
    pub fn parse(base: &str) -> Result<Self, String> {
        let u: Uri = base.parse().map_err(|e| format!("{base}: {e}"))?;
        let (Some(scheme), Some(authority)) = (u.scheme().cloned(), u.authority().cloned()) else {
            return Err(format!("{base}: scheme and host required"));
        };
        let path = u.path().trim_end_matches('/');
        Ok(Upstream {
            scheme,
            authority,
            prefix: (!path.is_empty()).then(|| path.to_owned()),
        })
    }

    /// Path and query on the apiserver, without the first `skip` bytes.
    /// Only origin-form targets (`/...`) are accepted.
    pub fn uri(&self, pq: &PathAndQuery, skip: usize) -> Option<Uri> {
        let mut rest = pq.as_str().get(skip..)?;
        if rest.is_empty() {
            rest = "/";
        }
        if !rest.starts_with('/') {
            return None;
        }
        let pq = match &self.prefix {
            None if skip == 0 => pq.clone(),
            None => PathAndQuery::try_from(rest).ok()?,
            // A gateway may serve several clusters side by side: never let
            // a path climb out of this one's prefix.
            Some(_) if climbs(rest) => return None,
            Some(p) => PathAndQuery::try_from(format!("{p}{rest}")).ok()?,
        };
        Uri::builder()
            .scheme(self.scheme.clone())
            .authority(self.authority.clone())
            .path_and_query(pq)
            .build()
            .ok()
    }
}

/// Has a `.` or `..` segment, however it is written.
fn climbs(path_and_query: &str) -> bool {
    let path = path_and_query.split('?').next().unwrap_or_default();
    // Decoded twice: a gateway in between may decode once more.
    let path = crate::util::percent_decode(&crate::util::percent_decode(path));
    path.split(['/', '\\']).any(|s| s == "." || s == "..")
}

/// The apiserver gives up on ordinary requests after 60 s and starts
/// answering watches at once. One that hangs must not collect connections
/// the other clusters need.
const FIRST_BYTE: std::time::Duration = std::time::Duration::from_secs(120);

const FEW: usize = 8;
/// Counts a request, for its user and for the memory it needs.
type Open = (Slot<Str>, Arc<()>);

pub async fn handle(
    shared: Arc<Shared>,
    mut req: Request<Incoming>,
    ip: std::net::IpAddr,
) -> Response<RespBody> {
    if crate::portal::owns(req.uri().path()) {
        return crate::portal::handle(shared, req, ip).await;
    }
    // 1. Authenticate.
    if !shared.ready() {
        return not_ready();
    }
    let verified = match bearer_token(req.headers()) {
        None => return unauthorized("bearer token required"),
        Some(token) => shared.oidc.verify(token).await,
    };
    let username = match verified {
        Ok(u) => u,
        Err(e) => {
            static LAST: AtomicU64 = AtomicU64::new(0);
            static DROPPED: AtomicU64 = AtomicU64::new(0);
            if let Some(n) = log_gate(&LAST, &DROPPED) {
                warn!("rejected token: {e} ({n} more rejections not logged)");
            }
            return unauthorized("invalid token");
        }
    };
    // The state may have become unreadable while the token was checked.
    if !shared.ready() {
        return not_ready();
    }
    if reserved(&username) {
        return k8s_status(StatusCode::FORBIDDEN, "Forbidden", "reserved username");
    }

    // 2. Authorise against the in-memory snapshot.
    shared.expire_grants();
    let path = req.uri().path();
    let routed = route(&shared.targets, path);
    let authorized = routed.and_then(|(i, _)| {
        authorize(
            || shared.snapshot.load_full(),
            &shared.sessions,
            &username,
            &shared.identity.policy.clusters[i],
            &shared.targets[i].name,
        )
    });
    let (Some((i, skip)), Some((snap, access, cancel))) = (routed, authorized) else {
        // The token is genuine, so this is worth recording: someone who left,
        // or was never provisioned, is still trying.
        let event = crate::audit::denied_event(&username, ip, req.method(), path);
        shared.audit.record(&event).await;
        // Known users learn that it is about the cluster, though not whether
        // one of that name exists.
        let known = |a: &Arc<UserAccess>| a.active;
        if shared.snapshot.load().lookup(&username).is_some_and(known) {
            return k8s_status(
                StatusCode::FORBIDDEN,
                "Forbidden",
                "no such cluster, or you have no access to it (see `kinyctl clusters`)",
            );
        }
        return forbidden(&username);
    };
    // Each slow reader costs memory. Once it gets scarce, only those who have
    // little open get more, and nobody does when it has nearly run out.
    let limit = shared.cfg.max_requests_per_user;
    let (max, why) = match shared.memory.room() {
        Room::Plenty => (limit, "you have too many requests open"),
        Room::Little => (limit.min(FEW), "you have too many requests open"),
        Room::None => (0, "kiny is short of memory"),
    };
    let Some(slot) = shared.open.acquire(&access.user_id, max) else {
        let mut r = k8s_status(StatusCode::TOO_MANY_REQUESTS, "TooManyRequests", why);
        // client-go waits this long and tries again.
        let wait = HeaderValue::from_static("1");
        r.headers_mut().insert(header::RETRY_AFTER, wait);
        return r;
    };
    let slot = (slot, shared.memory.begin());
    let target = &shared.targets[i];
    let Some((http, auth)) = target.connect() else {
        return k8s_status(
            StatusCode::BAD_GATEWAY,
            "BadGateway",
            &format!("kiny has no credentials for cluster {}", target.name),
        );
    };

    // 3+4. Strip client identity headers, inject impersonation headers.
    let upgrade = req.headers().contains_key(header::UPGRADE);
    let client_upgrade = upgrade.then(|| hyper::upgrade::on(&mut req));
    let (mut parts, body) = req.into_parts();
    sanitize_request_headers(&mut parts.headers, upgrade);
    let granted = snap.granted_groups(&access, &target.name);
    if let Err(e) = inject_identity(&mut parts.headers, &access, granted, auth) {
        return k8s_status(StatusCode::FORBIDDEN, "Forbidden", e);
    }
    let pq = parts.uri.path_and_query();
    parts.uri = match pq.and_then(|p| target.upstream.uri(p, skip)) {
        Some(u) => u,
        None => return k8s_status(StatusCode::BAD_REQUEST, "BadRequest", "invalid request URI"),
    };
    parts.version = Version::HTTP_11;
    // The apiserver uses this id in its own audit log. Ours replaces any the
    // client sent, and is known even for `exec`, whose 101 response has none.
    let audit_id = crate::util::new_uuid();
    if let Ok(v) = HeaderValue::from_str(&audit_id) {
        parts.headers.insert(AUDIT_ID, v);
    }
    // Both are reference-counted: kept only for log lines.
    let (method, uri) = (parts.method.clone(), parts.uri.clone());
    let upstream_req = Request::from_parts(parts, body.boxed_unsync());

    // 5. Secure a place in the audit log, or don't forward.
    let info = RequestInfo {
        user: access.user_name.clone(),
        cluster: target.name.clone(),
        grants: snap
            .grants_in(&access.user_id, &target.name)
            .map(|g| g.request_id.clone())
            .collect(),
        ip,
        method: method.clone(),
        uri: uri.clone(),
        upgrade,
        audit_id,
        agent: upstream_req.headers().get(header::USER_AGENT).cloned(),
    };
    // Not kept for the length of a stream: it can be megabytes.
    drop(snap);
    let Some(audit) = shared.audit.begin(info).await else {
        return k8s_status(
            StatusCode::SERVICE_UNAVAILABLE,
            "ServiceUnavailable",
            "audit log unavailable",
        );
    };
    // Access may have been reduced while waiting for the log.
    if cancel.is_cancelled() {
        audit.finish(Err("revoked"));
        return forbidden(&username);
    }

    // 6. Forward (streaming both ways).
    let mut resp = tokio::select! {
        r = tokio::time::timeout(FIRST_BYTE, http.request(upstream_req)) => match r {
            Ok(Ok(r)) => r,
            Err(_) => {
                warn!("cluster {}: {method} {}: no answer", target.name, uri.path());
                audit.finish(Err("apiserver timeout"));
                return k8s_status(StatusCode::GATEWAY_TIMEOUT, "Timeout", &format!("cluster {} does not answer", target.name));
            }
            Ok(Err(e)) => {
                warn!("cluster {}: {method} {}: {e}", target.name, uri.path());
                audit.finish(Err("apiserver unreachable"));
                return k8s_status(StatusCode::BAD_GATEWAY, "BadGateway", &format!("cluster {} is unreachable", target.name));
            }
        },
        _ = cancel.cancelled() => {
            audit.finish(Err("revoked"));
            return forbidden(&username);
        }
    };
    audit.finish(Ok(resp.status()));

    if let Some(client_upgrade) = client_upgrade {
        if resp.status() == StatusCode::SWITCHING_PROTOCOLS {
            let upstream_upgrade = hyper::upgrade::on(&mut resp);
            let mut out = Response::builder().status(StatusCode::SWITCHING_PROTOCOLS);
            if let Some(h) = out.headers_mut() {
                *h = std::mem::take(resp.headers_mut());
            }
            tokio::spawn(pipe_upgraded(
                shared.clone(),
                client_upgrade,
                upstream_upgrade,
                cancel,
                access,
                target.name.clone(),
                uri,
                slot,
            ));
            return out.body(crate::util::empty()).expect("valid response");
        }
    }

    if resp.status().is_redirection() {
        if let Some(to) = resp.headers().get(header::LOCATION) {
            let at = match skip {
                0 => String::new(),
                _ => format!("/clusters/{}", target.name),
            };
            let Some(to) = redirect_within(&at, to) else {
                warn!("cluster {}: redirect elsewhere refused", target.name);
                return k8s_status(
                    StatusCode::BAD_GATEWAY,
                    "BadGateway",
                    &format!("cluster {} tried to redirect you elsewhere", target.name),
                );
            };
            resp.headers_mut().insert(header::LOCATION, to);
        }
    }
    if method != hyper::Method::HEAD && explainable(&resp) {
        if let Some(h) = hint(&shared, &access.user_id, &target.name) {
            return tokio::select! {
                r = explain(resp, h) => r,
                _ = cancel.cancelled() => forbidden(&username),
            };
        }
    }
    let (mut parts, body) = resp.into_parts();
    strip_hop_by_hop(&mut parts.headers);
    let mut body = CancellableBody::new(body, cancel);
    body.slot = Some(slot);
    Response::from_parts(parts, BodyExt::boxed_unsync(body))
}

#[allow(clippy::too_many_arguments)]
async fn pipe_upgraded(
    shared: Arc<Shared>,
    client: hyper::upgrade::OnUpgrade,
    upstream: hyper::upgrade::OnUpgrade,
    cancel: CancellationToken,
    access: Arc<UserAccess>,
    cluster: Str,
    uri: Uri,
    _slot: Open,
) {
    let (user, path) = (&access.user_name, uri.path());
    let started = std::time::Instant::now();
    let (c, u) = tokio::join!(client, upstream);
    let (c, u) = match (c, u) {
        (Ok(c), Ok(u)) => (c, u),
        (Err(e), _) | (_, Err(e)) => {
            warn!("upgrade failed for {path}: {e}");
            return;
        }
    };
    let mut c = TokioIo::new(c);
    let mut u = TokioIo::new(u);
    let revoked = tokio::select! {
        r = tokio::io::copy_bidirectional(&mut c, &mut u) => {
            if let Err(e) = r {
                info!("stream {path} for {user} ended: {e}");
            }
            false
        }
        _ = cancel.cancelled() => {
            info!("terminated live stream {path} for revoked user {user}");
            true
        }
    };
    // Close the client and upstream connections before logging can wait.
    drop((c, u));
    let audit = &shared.audit;
    audit
        .stream_end(user, &cluster, path, started, revoked)
        .await;
}

/// Response body wrapper that aborts the stream once the user's session
/// token is cancelled (e.g. `kubectl get -w`, `kubectl logs -f`).
pub struct CancellableBody<B> {
    inner: B,
    cancelled: Pin<Box<WaitForCancellationFutureOwned>>,
    done: bool,
    /// Counts towards the user's open requests until the body is gone.
    slot: Option<Open>,
}

impl<B> CancellableBody<B> {
    pub fn new(inner: B, token: CancellationToken) -> Self {
        CancellableBody {
            inner,
            cancelled: Box::pin(token.cancelled_owned()),
            done: false,
            slot: None,
        }
    }
}

impl<B> Body for CancellableBody<B>
where
    B: Body<Data = Bytes> + Unpin,
    B::Error: Into<BoxError>,
{
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
        let this = self.get_mut();
        if this.done {
            return Poll::Ready(None);
        }
        if this.cancelled.as_mut().poll(cx).is_ready() {
            this.done = true;
            return Poll::Ready(Some(Err("session revoked".into())));
        }
        match Pin::new(&mut this.inner).poll_frame(cx) {
            Poll::Ready(None) => {
                this.done = true;
                Poll::Ready(None)
            }
            other => other.map(|o| o.map(|r| r.map_err(Into::into))),
        }
    }

    fn is_end_stream(&self) -> bool {
        self.done || self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use http_body_util::BodyExt;

    #[test]
    fn redirects_stay_in_their_cluster() {
        let to = |at: &str, l: &str| {
            let v = redirect_within(at, &HeaderValue::from_str(l).unwrap());
            v.map(|v| v.to_str().unwrap().to_owned())
        };
        let evil = "/clusters/evil";
        assert_eq!(
            to(evil, "/a/proxy/?x=/../").unwrap(),
            "/clusters/evil/a/proxy/?x=/../"
        );
        assert_eq!(
            to(evil, "/clusters/main/api").unwrap(),
            "/clusters/evil/clusters/main/api"
        );
        assert_eq!(to("", "/a/proxy/").unwrap(), "/a/proxy/");
        for l in [
            "https://evil.example/",
            "//evil.example/",
            "/\\evil.example/",
            "relative",
            "",
            "?x",
            "/../main/api",
            "/a/../../main",
            "/%2e%2E/main",
            "/.%2e/main",
            "/a/..",
            "/..?x",
            "/..#x",
        ] {
            assert_eq!(to(evil, l), None, "{l}");
            assert_eq!(to("", l), None, "{l}");
        }
        assert_eq!(to("", "/clusters/main/api"), None);
        assert_eq!(to("", "/kiny/auth/login"), None);
    }

    #[test]
    fn our_cookie_goes_to_no_cluster() {
        for (cookie, kept) in [("a=1; __Host-kiny=x", false), ("a=1", true)] {
            let mut h = HeaderMap::new();
            h.insert(header::COOKIE, cookie.parse().unwrap());
            sanitize_request_headers(&mut h, false);
            assert_eq!(h.contains_key(header::COOKIE), kept);
        }
    }

    #[test]
    fn hint_is_added_to_json_and_protobuf() {
        let j = with_hint(br#"{"kind":"Status","message":"no","code":403}"#, "!").unwrap();
        let j: serde_json::Value = serde_json::from_slice(&j).unwrap();
        assert_eq!((&j["message"], &j["code"]), (&json!("no!"), &json!(403)));
        assert!(with_hint(br#"{"kind":"Pod","message":"no"}"#, "!").is_none());

        let encode = |kind: &[u8]| {
            let (mut meta, mut status, mut out) = (vec![], vec![], b"k8s\0".to_vec());
            put_proto(&mut meta, 1, b"v1");
            put_proto(&mut meta, 2, kind);
            put_proto(&mut status, 1, b"");
            put_proto(&mut status, 2, b"Failure");
            put_proto(&mut status, 3, &[b'm'; 200]);
            status.extend([6 << 3, 0x93, 0x03]); // code = 403
            put_proto(&mut out, 1, &meta);
            put_proto(&mut out, 2, &status);
            put_proto(&mut out, 3, b"");
            out
        };
        let status = encode(b"Status");
        let out = with_hint(&status, "!").unwrap();
        let raw = proto_field(&out[4..], 2).unwrap();
        assert_eq!(proto_field(raw, 2).unwrap(), b"Failure");
        let message = proto_field(raw, 3).unwrap();
        assert_eq!((message.len(), message[200]), (201, b'!'));
        assert!(with_hint(&encode(b"Pod"), "!").is_none());
        // Cut off anywhere, it is never a panic.
        for n in 0..status.len() {
            let _ = with_hint(&status[..n], "!");
        }
    }

    #[test]
    fn spoofed_headers_are_replaced() {
        let mut h = HeaderMap::new();
        h.insert("Impersonate-Group", "system:masters".parse().unwrap());
        h.append("IMPERSONATE-GROUP", "evil".parse().unwrap());
        h.insert("impersonate-user", "admin".parse().unwrap());
        h.insert("Impersonate-Extra-scopes", "x".parse().unwrap());
        h.insert("impersonate-uid", "0".parse().unwrap());
        h.insert(header::AUTHORIZATION, "Bearer user-jwt".parse().unwrap());
        h.insert(header::CONNECTION, "keep-alive, x-secret".parse().unwrap());
        h.insert("x-secret", "1".parse().unwrap());
        h.insert(header::ACCEPT, "application/json".parse().unwrap());
        sanitize_request_headers(&mut h, false);
        assert!(h.keys().all(|k| !k.as_str().starts_with("impersonate-")));
        assert!(h.get(header::AUTHORIZATION).is_none());
        assert!(h.get("x-secret").is_none());
        assert!(h.get(header::CONNECTION).is_none());
        assert_eq!(h.get(header::ACCEPT).unwrap(), "application/json");

        let sa = HeaderValue::from_static("Bearer sa-token");
        let access = access_for(
            "alice@x.com",
            &["dev", "system:masters", "SYSTEM:Masters", "ops"],
            "",
            true,
        );
        inject_identity(&mut h, &access, vec![], sa.clone()).unwrap();
        assert_eq!(h.get(header::AUTHORIZATION).unwrap(), "Bearer sa-token");
        assert_eq!(h.get("impersonate-user").unwrap(), "alice@x.com");
        assert_eq!(groups(&h), vec!["dev", "ops", "system:authenticated"]);

        let mut h = HeaderMap::new();
        let admin = access_for("System:Admin", &[], "", false);
        assert!(inject_identity(&mut h, &admin, vec![], sa.clone()).is_err());
        let utf8 = access_for("jürgen@x.com", &["équipe"], "", false);
        inject_identity(&mut h, &utf8, vec![], sa.clone()).unwrap();
        assert_eq!(
            h.get("impersonate-user").unwrap().as_bytes(),
            "jürgen@x.com".as_bytes()
        );
        assert_eq!(
            h.get("impersonate-group").unwrap().as_bytes(),
            "équipe".as_bytes()
        );

        let mut h = HeaderMap::new();
        let kubeadm = access_for("a@x.com", &["kubeadm:cluster-admins", "dev"], "", false);
        inject_identity(&mut h, &kubeadm, vec![], sa.clone()).unwrap();
        assert_eq!(groups(&h), vec!["dev"]);
        let mut h = HeaderMap::new();
        let kubeadm = access_for("a@x.com", &["kubeadm:cluster-admins", "dev"], "idp:", false);
        inject_identity(&mut h, &kubeadm, vec![], sa).unwrap();
        assert_eq!(groups(&h), vec!["idp:dev", "idp:kubeadm:cluster-admins"]);
    }

    fn groups(h: &HeaderMap) -> Vec<&str> {
        h.get_all("impersonate-group")
            .iter()
            .map(|v| v.to_str().unwrap())
            .collect()
    }

    /// Render one user through a real snapshot build.
    fn access_for(
        name: &str,
        group_names: &[&str],
        prefix: &str,
        system_authenticated: bool,
    ) -> Arc<UserAccess> {
        use crate::state::{Group, IdentityCfg, ScimStore, StateSnapshot, Str, User};
        let mut s = ScimStore::default();
        s.users.insert(
            "u1".into(),
            Arc::new(User {
                id: "u1".into(),
                external_id: None,
                user_name: name.into(),
                active: true,
                display_name: None,
                name: None,
                emails: None,
            }),
        );
        for (i, g) in group_names.iter().enumerate() {
            let id: Str = format!("g{i}").into();
            s.groups.insert(
                id.clone(),
                Arc::new(Group {
                    id,
                    display_name: (*g).into(),
                    external_id: None,
                    members: [Str::from("u1")].into(),
                }),
            );
        }
        let id = IdentityCfg {
            group_prefix: prefix.into(),
            system_authenticated,
            ..Default::default()
        };
        let snap = StateSnapshot::build(s, "1".into(), &id);
        snap.lookup(name).cloned().expect("user present")
    }

    #[test]
    fn authorize_rechecks_after_taking_the_token() {
        let sessions = SessionTracker::default();
        let a = access_for("a@x.com", &[], "", false);
        let calls = std::cell::Cell::new(0);
        let policy = crate::access::Policy::parse(b"{}").unwrap();
        let (c, key) = (&policy.clusters[0], Str::from("local"));
        let with = |present: bool| {
            let mut s = StateSnapshot::default();
            if present {
                s.by_login.insert("a@x.com".into(), a.clone());
            }
            Arc::new(s)
        };
        // Deleted between the two lookups: denied.
        let load = || {
            calls.set(calls.get() + 1);
            with(calls.get() == 1)
        };
        assert!(authorize(load, &sessions, "a@x.com", c, &key).is_none());
        assert!(authorize(|| with(true), &sessions, "a@x.com", c, &key).is_some());
        let closed = Cluster {
            groups: vec!["ops".into()],
            ..c.clone()
        };
        assert!(authorize(|| with(true), &sessions, "a@x.com", &closed, &key).is_none());
    }

    #[test]
    fn upstream_uri_keeps_path_and_query() {
        let up = Upstream::parse("https://10.96.0.1:443").unwrap();
        let uri = |up: &Upstream, s: &str, skip| {
            let u = up.uri(&s.parse::<PathAndQuery>().unwrap(), skip);
            u.map(|u| u.to_string())
        };
        let base = "https://10.96.0.1:443";
        let get = |s: &str, skip| uri(&up, s, skip).unwrap();
        assert_eq!(get("/api?limit=5", 0), format!("{base}/api?limit=5"));
        let skip = "/clusters/dev".len();
        assert_eq!(
            get("/clusters/dev/api?a=1", skip),
            format!("{base}/api?a=1")
        );
        assert_eq!(get("/clusters/dev", skip), format!("{base}/"));
        assert!(uri(&up, "/clusters/dev?x", skip).is_none());
        assert!(uri(&up, "*", 0).is_none());
        let gw = Upstream::parse("https://gw.example/k8s/").unwrap();
        let u = uri(&gw, "/version", 0);
        assert_eq!(u.as_deref(), Some("https://gw.example/k8s/version"));
        for p in [
            "/../x",
            "/a/%2e%2E/x",
            "/a/%252e%252e/x",
            "/a/..%2fx",
            "/.",
            "/a/..\\x",
        ] {
            assert!(uri(&gw, p, 0).is_none(), "{p}");
        }
        assert!(uri(&gw, "/a..b/c?x=../y", 0).is_some());
    }

    #[test]
    fn response_hop_by_hop_is_stripped() {
        let mut h = HeaderMap::new();
        h.insert(header::CONNECTION, "close, x-hop".parse().unwrap());
        h.insert("x-hop", "1".parse().unwrap());
        h.insert(header::TRANSFER_ENCODING, "chunked".parse().unwrap());
        h.insert(header::CONTENT_TYPE, "application/json".parse().unwrap());
        strip_hop_by_hop(&mut h);
        assert_eq!(h.len(), 1);
    }

    #[test]
    fn upgrade_headers_survive_for_upgrades() {
        let mut h = HeaderMap::new();
        h.insert(header::CONNECTION, "Upgrade".parse().unwrap());
        h.insert(header::UPGRADE, "SPDY/3.1".parse().unwrap());
        h.insert(
            "x-stream-protocol-version",
            "v4.channel.k8s.io".parse().unwrap(),
        );
        sanitize_request_headers(&mut h, true);
        assert_eq!(h.get(header::UPGRADE).unwrap(), "SPDY/3.1");
        assert_eq!(h.get(header::CONNECTION).unwrap(), "Upgrade");
        assert!(h.get("x-stream-protocol-version").is_some());
    }

    /// Minimal channel-backed body for tests.
    struct ChanBody(tokio::sync::mpsc::Receiver<Bytes>);
    impl Body for ChanBody {
        type Data = Bytes;
        type Error = std::convert::Infallible;
        fn poll_frame(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
        ) -> Poll<Option<Result<Frame<Bytes>, Self::Error>>> {
            self.0.poll_recv(cx).map(|o| o.map(|b| Ok(Frame::data(b))))
        }
    }

    #[tokio::test(flavor = "current_thread")]
    async fn body_aborts_on_cancel() {
        let (tx, rx) = tokio::sync::mpsc::channel(4);
        let token = CancellationToken::new();
        let mut body = CancellableBody::new(ChanBody(rx), token.clone());
        tx.send(Bytes::from_static(b"a")).await.unwrap();
        assert!(body.frame().await.unwrap().is_ok());
        token.cancel();
        assert!(body.frame().await.unwrap().is_err());
        assert!(body.frame().await.is_none());
    }
}
