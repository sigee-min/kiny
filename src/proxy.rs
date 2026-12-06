//! Kubernetes impersonation reverse proxy.

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use bytes::Bytes;
use http_body_util::BodyExt;
use hyper::body::{Body, Frame, Incoming, SizeHint};
use hyper::header::{self, HeaderMap, HeaderName, HeaderValue};
use hyper::{Request, Response, StatusCode, Uri, Version};
use hyper_util::rt::TokioIo;
use serde_json::json;
use tokio_util::sync::{CancellationToken, WaitForCancellationFutureOwned};

use crate::app::Shared;
use crate::oidc::bearer_token;
use crate::state::UserAccess;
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

/// Name prefixes that carry built-in privileges: `system:` (system:masters,
/// system:serviceaccount:..., node and controller identities) and
/// `kubeadm:` (kubeadm >= 1.29 binds `kubeadm:cluster-admins` to
/// cluster-admin). Compared case-insensitively to be safe.
pub fn reserved(name: &str) -> bool {
    ["system:", "kubeadm:"].iter().any(|p| {
        name.get(..p.len())
            .is_some_and(|h| h.eq_ignore_ascii_case(p))
    })
}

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

pub fn inject_identity(
    h: &mut HeaderMap,
    access: &UserAccess,
    sa_token: &str,
    group_prefix: &str,
    add_system_authenticated: bool,
) -> Result<(), &'static str> {
    let auth =
        HeaderValue::from_str(&format!("Bearer {sa_token}")).map_err(|_| "invalid SA token")?;
    h.insert(header::AUTHORIZATION, auth);
    if reserved(&access.user_name) {
        return Err("reserved username");
    }
    // from_bytes keeps UTF-8 names (obs-text) while still rejecting CR/LF/NUL.
    let user = HeaderValue::from_bytes(access.user_name.as_bytes())
        .map_err(|_| "userName is not a valid header value")?;
    h.insert(HeaderName::from_static("impersonate-user"), user);
    let group_header = HeaderName::from_static("impersonate-group");
    let mut name = String::new();
    for g in &access.groups {
        name.clear();
        name.push_str(group_prefix);
        name.push_str(g);
        // Never let an IdP group name map onto a reserved Kubernetes group
        // such as system:masters.
        if reserved(&name) {
            continue;
        }
        if let Ok(v) = HeaderValue::from_bytes(name.as_bytes()) {
            h.append(group_header.clone(), v);
        }
    }
    if add_system_authenticated {
        h.append(
            group_header,
            HeaderValue::from_static("system:authenticated"),
        );
    }
    Ok(())
}

fn upstream_uri(base: &str, uri: &Uri) -> Result<Uri, hyper::http::uri::InvalidUri> {
    let pq = uri.path_and_query().map(|p| p.as_str()).unwrap_or("/");
    format!("{base}{pq}").parse()
}

pub async fn handle(shared: Arc<Shared>, mut req: Request<Incoming>) -> Response<RespBody> {
    // 1. Authenticate.
    let Some(token) = bearer_token(req.headers()).map(str::to_owned) else {
        return unauthorized("bearer token required");
    };
    if !shared.ready() {
        return k8s_status(
            StatusCode::SERVICE_UNAVAILABLE,
            "ServiceUnavailable",
            "proxy is not ready",
        );
    }
    let username = match shared.oidc.verify(&token).await {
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

    // 2. Authorise against the in-memory snapshot. The session token is
    //    taken *before* the final check so a revocation racing with this
    //    request either fails the check or cancels the token.
    let username: &str = &username;
    let user_id = match shared.snapshot.load().lookup(username) {
        Some(a) if a.active => a.user_id.clone(),
        _ => return forbidden(username),
    };
    let cancel = shared.sessions.session_token(&user_id);
    let access = match shared.snapshot.load().lookup(username) {
        Some(a) if a.active && a.user_id == user_id => a.clone(),
        _ => return forbidden(username),
    };

    // 3+4. Strip client identity headers, inject impersonation headers.
    let upgrade = req.headers().contains_key(header::UPGRADE);
    let client_upgrade = upgrade.then(|| hyper::upgrade::on(&mut req));
    let (mut parts, body) = req.into_parts();
    sanitize_request_headers(&mut parts.headers, upgrade);
    let sa = shared.kube.bearer();
    if let Err(e) = inject_identity(
        &mut parts.headers,
        &access,
        &sa,
        &shared.cfg.group_prefix,
        shared.cfg.impersonate_system_authenticated,
    ) {
        return k8s_status(StatusCode::FORBIDDEN, "Forbidden", e);
    }
    parts.uri = match upstream_uri(&shared.kube.base, &parts.uri) {
        Ok(u) => u,
        Err(_) => return k8s_status(StatusCode::BAD_REQUEST, "BadRequest", "invalid request URI"),
    };
    parts.version = Version::HTTP_11;
    let method = parts.method.clone();
    let path = parts.uri.path().to_owned();
    let upstream_req = Request::from_parts(parts, body.boxed_unsync());

    // 5. Forward (streaming both ways).
    let mut resp = tokio::select! {
        r = shared.kube.http.request(upstream_req) => match r {
            Ok(r) => r,
            Err(e) => {
                warn!("upstream {method} {path}: {e}");
                return k8s_status(StatusCode::BAD_GATEWAY, "BadGateway", "kube-apiserver unreachable");
            }
        },
        _ = cancel.cancelled() => return forbidden(username),
    };

    if let Some(client_upgrade) = client_upgrade {
        if resp.status() == StatusCode::SWITCHING_PROTOCOLS {
            let upstream_upgrade = hyper::upgrade::on(&mut resp);
            let mut out = Response::builder().status(StatusCode::SWITCHING_PROTOCOLS);
            if let Some(h) = out.headers_mut() {
                *h = resp.headers().clone();
            }
            let user = access.user_name.clone();
            tokio::spawn(pipe_upgraded(
                client_upgrade,
                upstream_upgrade,
                cancel,
                user,
                path,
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
    user: String,
    path: String,
) {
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

        let access = UserAccess {
            user_id: "u1".into(),
            user_name: "alice@x.com".into(),
            active: true,
            groups: vec![
                "dev".into(),
                "system:masters".into(),
                "SYSTEM:Masters".into(),
                "ops".into(),
            ],
        };
        inject_identity(&mut h, &access, "sa-token", "", true).unwrap();
        assert_eq!(h.get(header::AUTHORIZATION).unwrap(), "Bearer sa-token");
        assert_eq!(h.get("impersonate-user").unwrap(), "alice@x.com");
        let groups: Vec<_> = h
            .get_all("impersonate-group")
            .iter()
            .map(|v| v.to_str().unwrap())
            .collect();
        assert_eq!(groups, vec!["dev", "ops", "system:authenticated"]);

        let mut h = HeaderMap::new();
        let admin = UserAccess {
            user_name: "System:Admin".into(),
            ..access.clone()
        };
        assert!(inject_identity(&mut h, &admin, "sa", "", false).is_err());
        let utf8 = UserAccess {
            user_name: "jürgen@x.com".into(),
            groups: vec!["équipe".into()],
            ..access
        };
        inject_identity(&mut h, &utf8, "sa", "", false).unwrap();
        assert_eq!(
            h.get("impersonate-user").unwrap().as_bytes(),
            "jürgen@x.com".as_bytes()
        );
        assert_eq!(
            h.get("impersonate-group").unwrap().as_bytes(),
            "équipe".as_bytes()
        );

        let mut h = HeaderMap::new();
        let kubeadm = UserAccess {
            user_name: "a@x.com".into(),
            groups: vec!["kubeadm:cluster-admins".into(), "dev".into()],
            ..utf8
        };
        inject_identity(&mut h, &kubeadm, "sa", "", false).unwrap();
        assert_eq!(h.get_all("impersonate-group").iter().count(), 1);
        let mut h = HeaderMap::new();
        inject_identity(&mut h, &kubeadm, "sa", "idp:", false).unwrap();
        let groups: Vec<_> = h
            .get_all("impersonate-group")
            .iter()
            .map(|v| v.to_str().unwrap())
            .collect();
        assert_eq!(groups, vec!["idp:kubeadm:cluster-admins", "idp:dev"]);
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
