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

use crate::app::Shared;
use crate::oidc::bearer_token;
use crate::state::{SessionTracker, UserAccess};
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

/// Inject the ServiceAccount credential and the user's pre-rendered
/// impersonation headers (reference-count bumps, no formatting).
pub fn inject_identity(
    h: &mut HeaderMap,
    access: &UserAccess,
    auth: HeaderValue,
) -> Result<(), &'static str> {
    let user = access
        .user_header
        .clone()
        .ok_or("userName is reserved or not a valid header value")?;
    h.reserve(2 + access.group_headers.len());
    h.insert(header::AUTHORIZATION, auth);
    h.insert(IMPERSONATE_USER, user);
    for g in access.group_headers.iter() {
        h.append(IMPERSONATE_GROUP, g.clone());
    }
    Ok(())
}

/// Look the user up, take their session token, then look again: a
/// revocation racing with this request either fails the second check or
/// cancels the token (the snapshot is swapped before tokens are cancelled).
pub fn authorize(
    lookup: impl Fn() -> Option<Arc<UserAccess>>,
    sessions: &SessionTracker,
) -> Option<(Arc<UserAccess>, CancellationToken)> {
    let first = lookup().filter(|a| a.active)?;
    let cancel = sessions.session_token(&first.user_id);
    let access = lookup().filter(|a| a.active && a.user_id == first.user_id)?;
    Some((access, cancel))
}

/// Upstream apiserver address, parsed once.
pub struct Upstream {
    scheme: Scheme,
    authority: Authority,
    /// Path prefix of K8S_API_URL, if any (e.g. behind a gateway).
    prefix: Option<String>,
}

impl Upstream {
    pub fn parse(base: &str) -> Result<Self, String> {
        let u: Uri = base
            .parse()
            .map_err(|e| format!("K8S_API_URL {base}: {e}"))?;
        let (Some(scheme), Some(authority)) = (u.scheme().cloned(), u.authority().cloned()) else {
            return Err(format!("K8S_API_URL {base}: scheme and host required"));
        };
        let path = u.path().trim_end_matches('/');
        Ok(Upstream {
            scheme,
            authority,
            prefix: (!path.is_empty()).then(|| path.to_owned()),
        })
    }

    /// Same path and query on the apiserver. Only origin-form targets
    /// (`/...`) are accepted.
    pub fn uri(&self, uri: &Uri) -> Option<Uri> {
        let pq = uri.path_and_query()?;
        if !pq.as_str().starts_with('/') {
            return None;
        }
        let pq = match &self.prefix {
            None => pq.clone(),
            Some(p) => PathAndQuery::try_from(format!("{p}{pq}")).ok()?,
        };
        Uri::builder()
            .scheme(self.scheme.clone())
            .authority(self.authority.clone())
            .path_and_query(pq)
            .build()
            .ok()
    }
}

pub async fn handle(shared: Arc<Shared>, mut req: Request<Incoming>) -> Response<RespBody> {
    // 1. Authenticate.
    if !shared.ready() {
        return k8s_status(
            StatusCode::SERVICE_UNAVAILABLE,
            "ServiceUnavailable",
            "proxy is not ready",
        );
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
    if reserved(&username) {
        return k8s_status(StatusCode::FORBIDDEN, "Forbidden", "reserved username");
    }

    // 2. Authorise against the in-memory snapshot.
    let Some((access, cancel)) = authorize(
        || shared.snapshot.load().lookup(&username).cloned(),
        &shared.sessions,
    ) else {
        return forbidden(&username);
    };

    // 3+4. Strip client identity headers, inject impersonation headers.
    let upgrade = req.headers().contains_key(header::UPGRADE);
    let client_upgrade = upgrade.then(|| hyper::upgrade::on(&mut req));
    let (mut parts, body) = req.into_parts();
    sanitize_request_headers(&mut parts.headers, upgrade);
    if let Err(e) = inject_identity(&mut parts.headers, &access, shared.kube.auth_header()) {
        return k8s_status(StatusCode::FORBIDDEN, "Forbidden", e);
    }
    parts.uri = match shared.upstream.uri(&parts.uri) {
        Some(u) => u,
        None => return k8s_status(StatusCode::BAD_REQUEST, "BadRequest", "invalid request URI"),
    };
    parts.version = Version::HTTP_11;
    // Both are reference-counted: kept only for log lines.
    let (method, uri) = (parts.method.clone(), parts.uri.clone());
    let upstream_req = Request::from_parts(parts, body.boxed_unsync());

    // 5. Forward (streaming both ways).
    let mut resp = tokio::select! {
        r = shared.kube.http.request(upstream_req) => match r {
            Ok(r) => r,
            Err(e) => {
                warn!("upstream {method} {}: {e}", uri.path());
                return k8s_status(StatusCode::BAD_GATEWAY, "BadGateway", "kube-apiserver unreachable");
            }
        },
        _ = cancel.cancelled() => return forbidden(&username),
    };

    if let Some(client_upgrade) = client_upgrade {
        if resp.status() == StatusCode::SWITCHING_PROTOCOLS {
            let upstream_upgrade = hyper::upgrade::on(&mut resp);
            let mut out = Response::builder().status(StatusCode::SWITCHING_PROTOCOLS);
            if let Some(h) = out.headers_mut() {
                *h = std::mem::take(resp.headers_mut());
            }
            tokio::spawn(pipe_upgraded(
                client_upgrade,
                upstream_upgrade,
                cancel,
                access,
                uri,
            ));
            return out.body(crate::util::empty()).expect("valid response");
        }
    }

    let (mut parts, body) = resp.into_parts();
    strip_hop_by_hop(&mut parts.headers);
    let body = CancellableBody::new(body, cancel);
    Response::from_parts(parts, BodyExt::boxed_unsync(body))
}

async fn pipe_upgraded(
    client: hyper::upgrade::OnUpgrade,
    upstream: hyper::upgrade::OnUpgrade,
    cancel: CancellationToken,
    access: Arc<UserAccess>,
    uri: Uri,
) {
    let (user, path) = (&access.user_name, uri.path());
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
    tokio::select! {
        r = tokio::io::copy_bidirectional(&mut c, &mut u) => {
            if let Err(e) = r {
                info!("stream {path} for {user} ended: {e}");
            }
        }
        _ = cancel.cancelled() => {
            info!("terminated live stream {path} for revoked user {user}");
        }
    }
    // Dropping both halves closes the client and upstream connections.
}

/// Response body wrapper that aborts the stream once the user's session
/// token is cancelled (e.g. `kubectl get -w`, `kubectl logs -f`).
pub struct CancellableBody<B> {
    inner: B,
    cancelled: Pin<Box<WaitForCancellationFutureOwned>>,
    done: bool,
}

impl<B> CancellableBody<B> {
    pub fn new(inner: B, token: CancellationToken) -> Self {
        CancellableBody {
            inner,
            cancelled: Box::pin(token.cancelled_owned()),
            done: false,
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
        inject_identity(&mut h, &access, sa.clone()).unwrap();
        assert_eq!(h.get(header::AUTHORIZATION).unwrap(), "Bearer sa-token");
        assert_eq!(h.get("impersonate-user").unwrap(), "alice@x.com");
        assert_eq!(groups(&h), vec!["dev", "ops", "system:authenticated"]);

        let mut h = HeaderMap::new();
        let admin = access_for("System:Admin", &[], "", false);
        assert!(inject_identity(&mut h, &admin, sa.clone()).is_err());
        let utf8 = access_for("jürgen@x.com", &["équipe"], "", false);
        inject_identity(&mut h, &utf8, sa.clone()).unwrap();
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
        inject_identity(&mut h, &kubeadm, sa.clone()).unwrap();
        assert_eq!(groups(&h), vec!["dev"]);
        let mut h = HeaderMap::new();
        let kubeadm = access_for("a@x.com", &["kubeadm:cluster-admins", "dev"], "idp:", false);
        inject_identity(&mut h, &kubeadm, sa).unwrap();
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
        };
        let snap = StateSnapshot::build(s, "1".into(), &id);
        snap.lookup(name).cloned().expect("user present")
    }

    #[test]
    fn authorize_rechecks_after_taking_the_token() {
        let sessions = SessionTracker::default();
        let a = access_for("a@x.com", &[], "", false);
        let calls = std::cell::Cell::new(0);
        // Deleted between the two lookups: denied.
        let r = authorize(
            || {
                calls.set(calls.get() + 1);
                (calls.get() == 1).then(|| a.clone())
            },
            &sessions,
        );
        assert!(r.is_none());
        assert!(authorize(|| Some(a.clone()), &sessions).is_some());
    }

    #[test]
    fn upstream_uri_keeps_path_and_query() {
        let up = Upstream::parse("https://10.96.0.1:443").unwrap();
        let u = up.uri(&"/api/v1/pods?limit=5".parse().unwrap()).unwrap();
        assert_eq!(u.to_string(), "https://10.96.0.1:443/api/v1/pods?limit=5");
        assert!(up.uri(&"*".parse().unwrap()).is_none());
        assert!(up
            .uri(&"http://evil.example/api".parse().unwrap())
            .is_none_or(|u| u.host() == Some("10.96.0.1")));
        let gw = Upstream::parse("https://gw.example/k8s/").unwrap();
        let u = gw.uri(&"/version".parse().unwrap()).unwrap();
        assert_eq!(u.to_string(), "https://gw.example/k8s/version");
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
