//! Everything under `/kiny/` on the proxy listener: the access API used by
//! `kinyctl` and the dashboard, browser login, and the dashboard's files.
//!
//! The API accepts an OIDC bearer token or a browser session. A session
//! cookie is only ever honoured here, never by the Kubernetes proxy, so a
//! web page can't use it to reach the cluster. Every call looks the user up
//! in the live state: a deactivated user's session stops working at once.

use std::net::IpAddr;
use std::sync::Arc;

use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64, Engine};
use http_body_util::{BodyExt, Limited};
use hyper::body::Incoming;
use hyper::header::{self, HeaderMap, HeaderValue};
use hyper::{Method, Request, Response, StatusCode};
use ring::hmac;
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use serde_json::{json, Value};
use subtle::ConstantTimeEq;

use crate::access::{self, Action};
use crate::app::Shared;
use crate::config::DashboardCfg;
use crate::oidc::{bearer_token, pkce_challenge, random_token};
use crate::scim::ScimError;
use crate::state::{ScimStore, StateSnapshot, UserAccess};
use crate::sync::mutate;
use crate::util::{full, json_response, new_uuid, query_get, query_params, unix_now, RespBody};
use crate::warn;

const JSON: &str = "application/json";
const MAX_BODY: usize = 4096;
const PAGE: usize = 50;
const SESSION_TTL: u64 = 8 * 3600;
const LOGIN_TTL: u64 = 600;
/// `__Host-`: no other host of the same domain can plant one. Browsers insist
/// on `Path=/` for that; only `/kiny/` ever reads them.
pub const SESSION: &str = "__Host-kiny";
const LOGIN: &str = "__Host-kiny-login";
/// A cross-origin page can't send this header without a CORS preflight,
/// which is never answered.
const CSRF_HEADER: &str = "x-kiny-request";

const CSP: &str = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; \
                   connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'";

type Resp = Response<RespBody>;
type ApiResult = Result<Value, ScimError>;

fn error(status: StatusCode, detail: &str) -> ScimError {
    ScimError {
        status,
        scim_type: None,
        detail: detail.to_owned(),
    }
}

pub fn owns(path: &str) -> bool {
    path == "/kiny" || path.starts_with("/kiny/")
}

pub async fn handle(shared: Arc<Shared>, req: Request<Incoming>, ip: IpAddr) -> Resp {
    let path = req.uri().path().to_owned();
    let get = req.method() == Method::GET;
    let mut resp = if let Some(rest) = path.strip_prefix("/kiny/v1/") {
        match api(&shared, req, rest).await {
            Ok(v) => json_response(StatusCode::OK, JSON, &v),
            Err(e) => json_response(e.status, JSON, &json!({ "error": e.detail })),
        }
    } else if let Some(d) = &shared.cfg.dashboard {
        match path.as_str() {
            "/kiny" if get => redirect("/kiny/"),
            "/kiny/" if get => page("text/html; charset=utf-8", INDEX),
            "/kiny/app.js" if get => asset(&req, "text/javascript; charset=utf-8", APP_JS),
            "/kiny/app.css" if get => asset(&req, "text/css; charset=utf-8", APP_CSS),
            p if get && language(p).is_some() => page(JSON, language(p).unwrap_or_default()),
            "/kiny/icon.svg" if get => page("image/svg+xml", ICON),
            "/kiny/auth/login" if get => login(&shared, d).await,
            "/kiny/auth/callback" if get => callback(&shared, d, &req, ip).await,
            "/kiny/auth/logout"
                if req.method() == Method::POST && same_origin(d, req.headers()) =>
            {
                let mut r = json_response(StatusCode::OK, JSON, &json!({}));
                set_cookie(&mut r, SESSION, "", 0);
                r
            }
            _ => json_response(StatusCode::NOT_FOUND, JSON, &json!({"error": "not found"})),
        }
    } else {
        let v = json!({"error": "the dashboard is not enabled"});
        json_response(StatusCode::NOT_FOUND, JSON, &v)
    };
    let h = resp.headers_mut();
    for (k, v) in [
        (header::CONTENT_SECURITY_POLICY, CSP),
        (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
        (header::X_FRAME_OPTIONS, "DENY"),
        (header::REFERRER_POLICY, "no-referrer"),
    ] {
        h.insert(k, HeaderValue::from_static(v));
    }
    h.entry(header::CACHE_CONTROL)
        .or_insert(HeaderValue::from_static("no-store"));
    resp
}

/// Built by `npm run build` in `web`; scripts and styles are gzipped there.
const INDEX: &str = include_str!("../web/dist/index.html");
const ICON: &str = include_str!("../web/dist/icon.svg");
const APP_JS: &[u8] = include_bytes!("../web/dist/app.js.gz");
const APP_CSS: &[u8] = include_bytes!("../web/dist/app.css.gz");

/// Browsers may keep a file for good under the address this build's index
/// page has for it. During an update another build's page can ask for it.
fn cacheable(uri: &hyper::Uri) -> bool {
    let address = uri.path_and_query().map(|p| format!("\"{p}\""));
    uri.query().is_some() && address.is_some_and(|a| INDEX.contains(&a))
}

fn asset(req: &Request<Incoming>, content_type: &'static str, gzipped: &'static [u8]) -> Resp {
    let keep = if cacheable(req.uri()) {
        "public, max-age=31536000, immutable"
    } else {
        "no-store"
    };
    Response::builder()
        .header(header::CONTENT_TYPE, content_type)
        .header(header::CONTENT_ENCODING, "gzip")
        .header(header::CACHE_CONTROL, keep)
        .body(full(gzipped))
        .expect("valid response")
}

/// Translations of the dashboard; English is in its source.
const LANGUAGES: [(&str, &str); 6] = [
    ("ko", include_str!("../web/lang/ko.json")),
    ("ja", include_str!("../web/lang/ja.json")),
    ("zh", include_str!("../web/lang/zh.json")),
    ("es", include_str!("../web/lang/es.json")),
    ("de", include_str!("../web/lang/de.json")),
    ("fr", include_str!("../web/lang/fr.json")),
];

fn language(path: &str) -> Option<&'static str> {
    let code = path.strip_prefix("/kiny/lang/")?.strip_suffix(".json")?;
    let found = LANGUAGES.iter().find(|(c, _)| *c == code);
    found.map(|(_, table)| *table)
}

fn page(content_type: &'static str, body: &'static str) -> Resp {
    Response::builder()
        .header(header::CONTENT_TYPE, content_type)
        .body(full(body))
        .expect("valid response")
}

fn redirect(to: &str) -> Resp {
    Response::builder()
        .status(StatusCode::SEE_OTHER)
        .header(header::LOCATION, to)
        .body(crate::util::empty())
        .unwrap_or_else(|_| {
            json_response(
                StatusCode::BAD_GATEWAY,
                JSON,
                &json!({"error": "bad redirect"}),
            )
        })
}

// ------------------------------------------------------------ signed cookies

#[derive(Serialize, Deserialize)]
struct Session {
    user: String,
    /// SCIM id: a re-created user with the same name has to log in again.
    id: String,
    exp: u64,
}

#[derive(Serialize, Deserialize)]
struct Login {
    state: String,
    nonce: String,
    verifier: String,
    exp: u64,
}

/// `<payload>.<HMAC over cookie name and payload>`; naming the cookie keeps
/// one kind from being replayed as the other.
fn seal<T: Serialize>(d: &DashboardCfg, name: &str, v: &T) -> String {
    let payload = B64.encode(serde_json::to_vec(v).unwrap_or_default());
    let tag = hmac::sign(&key(d), format!("{name}={payload}").as_bytes());
    format!("{payload}.{}", B64.encode(tag))
}

fn open<T: DeserializeOwned>(d: &DashboardCfg, name: &str, headers: &HeaderMap) -> Option<T> {
    let mut found = headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .filter_map(|c| c.trim().strip_prefix(name)?.strip_prefix('='));
    let (Some(value), None) = (found.next(), found.next()) else {
        return None;
    };
    let (payload, tag) = value.split_once('.')?;
    let tag = B64.decode(tag).ok()?;
    hmac::verify(&key(d), format!("{name}={payload}").as_bytes(), &tag).ok()?;
    serde_json::from_slice(&B64.decode(payload).ok()?).ok()
}

fn key(d: &DashboardCfg) -> hmac::Key {
    hmac::Key::new(hmac::HMAC_SHA256, &d.session_key)
}

fn set_cookie(resp: &mut Resp, name: &str, value: &str, max_age: u64) {
    let c = format!("{name}={value}; Path=/; Max-Age={max_age}; Secure; HttpOnly; SameSite=Lax");
    if let Ok(v) = HeaderValue::from_str(&c) {
        resp.headers_mut().append(header::SET_COOKIE, v);
    }
}

// ------------------------------------------------------------- browser login

/// Authorization code flow with PKCE. The whole login state travels in a
/// signed cookie, so any replica can finish what another one started.
async fn login(shared: &Shared, d: &DashboardCfg) -> Resp {
    let endpoint = match shared.oidc.endpoints().await {
        Ok(e) => e.authorization,
        Err(e) => {
            warn!("dashboard login: {e}");
            return redirect("/kiny/?error=idp");
        }
    };
    let l = Login {
        state: random_token(),
        nonce: random_token(),
        verifier: random_token(),
        exp: unix_now() + LOGIN_TTL,
    };
    let cfg = &shared.cfg;
    let mut resp = redirect(&crate::oidc::authorize_url(
        &endpoint,
        &cfg.oidc_client_id,
        &cfg.oidc_scopes,
        &redirect_uri(d),
        &l.state,
        &l.nonce,
        &pkce_challenge(&l.verifier),
    ));
    set_cookie(&mut resp, LOGIN, &seal(d, LOGIN, &l), LOGIN_TTL);
    resp
}

fn redirect_uri(d: &DashboardCfg) -> String {
    format!("{}/kiny/auth/callback", d.public_url)
}

async fn callback(shared: &Shared, d: &DashboardCfg, req: &Request<Incoming>, ip: IpAddr) -> Resp {
    let mut resp = match finish_login(shared, d, req).await {
        Ok(s) => {
            shared
                .audit
                .record(&crate::audit::login_event(&s.user, ip))
                .await;
            let mut r = redirect("/kiny/");
            set_cookie(&mut r, SESSION, &seal(d, SESSION, &s), SESSION_TTL);
            r
        }
        Err((code, detail)) => {
            warn!("dashboard login failed: {detail:?}");
            redirect(&format!("/kiny/?error={code}"))
        }
    };
    set_cookie(&mut resp, LOGIN, "", 0);
    resp
}

async fn finish_login(
    shared: &Shared,
    d: &DashboardCfg,
    req: &Request<Incoming>,
) -> Result<Session, (&'static str, String)> {
    let params = query_params(req.uri().query());
    let param = |k| query_get(&params, k).unwrap_or_default();
    let now = unix_now();
    let l: Login = open(d, LOGIN, req.headers())
        .filter(|l: &Login| now < l.exp)
        .ok_or(("expired", "no valid login cookie".to_owned()))?;
    if !bool::from(param("state").as_bytes().ct_eq(l.state.as_bytes())) {
        return Err(("expired", "state mismatch".into()));
    }
    if !param("error").is_empty() {
        return Err(("denied", param("error").chars().take(200).collect()));
    }
    // RFC 9207: refuse a response that came from another IdP.
    if !param("iss").is_empty() && param("iss").trim_end_matches('/') != shared.cfg.oidc_issuer {
        return Err(("idp", "issuer mismatch".into()));
    }
    let cfg = &shared.cfg;
    let user = shared
        .oidc
        .login(
            &cfg.oidc_client_id,
            param("code"),
            &l.verifier,
            &redirect_uri(d),
            &l.nonce,
        )
        .await
        .map_err(|e| ("idp", e.to_string()))?;
    let snap = shared.snapshot.load();
    match snap.lookup(&user).filter(|a| shared.ready() && a.active) {
        Some(a) => Ok(Session {
            user: a.user_name.to_string(),
            id: a.user_id.to_string(),
            exp: now + SESSION_TTL,
        }),
        None => Err(("unknown", format!("{user} is not provisioned"))),
    }
}

// ----------------------------------------------------------------------- API

struct Caller {
    access: Arc<UserAccess>,
    snap: Arc<StateSnapshot>,
}

async fn authenticate(shared: &Shared, req: &Request<Incoming>) -> Result<Caller, ScimError> {
    let unauthorized = || error(StatusCode::UNAUTHORIZED, "login required");
    if !shared.ready() {
        return Err(ScimError::unavailable("kiny is not ready"));
    }
    let (user, id) = if req.headers().contains_key(header::AUTHORIZATION) {
        let token = bearer_token(req.headers()).ok_or_else(unauthorized)?;
        let user = shared.oidc.verify(token).await;
        (user.map_err(|_| unauthorized())?.to_string(), None)
    } else {
        let d = shared.cfg.dashboard.as_ref().ok_or_else(unauthorized)?;
        let s: Session = open(d, SESSION, req.headers()).ok_or_else(unauthorized)?;
        if unix_now() >= s.exp {
            return Err(unauthorized());
        }
        if req.method() != Method::GET && !same_origin(d, req.headers()) {
            return Err(error(StatusCode::FORBIDDEN, "cross-origin request refused"));
        }
        (s.user, Some(s.id))
    };
    // The state may have become unreadable while the token was checked.
    if !shared.ready() {
        return Err(ScimError::unavailable("kiny is not ready"));
    }
    shared.expire_grants();
    let snap = shared.snapshot.load_full();
    let access = snap
        .lookup(&user)
        .filter(|a| a.active && a.user_header.is_some())
        .filter(|a| id.is_none_or(|id| *id == *a.user_id))
        .cloned()
        .ok_or_else(|| error(StatusCode::FORBIDDEN, "not provisioned or deactivated"))?;
    Ok(Caller { access, snap })
}

fn same_origin(d: &DashboardCfg, h: &HeaderMap) -> bool {
    h.contains_key(CSRF_HEADER)
        && h.get(header::ORIGIN)
            .is_none_or(|o| o.as_bytes() == d.public_url.as_bytes())
        && h.get("sec-fetch-site")
            .is_none_or(|s| s.as_bytes() == b"same-origin")
}

async fn body(req: Request<Incoming>) -> ApiResult {
    let read = Limited::new(req.into_body(), MAX_BODY).collect();
    let b = tokio::time::timeout(std::time::Duration::from_secs(10), read)
        .await
        .map_err(|_| error(StatusCode::REQUEST_TIMEOUT, "the body took too long"))?
        .map_err(|_| {
            error(
                StatusCode::PAYLOAD_TOO_LARGE,
                "unreadable or too large body",
            )
        })?
        .to_bytes();
    if b.is_empty() {
        return Ok(Value::Null);
    }
    serde_json::from_slice(&b).map_err(|_| error(StatusCode::BAD_REQUEST, "invalid JSON"))
}

async fn api(shared: &Arc<Shared>, req: Request<Incoming>, path: &str) -> ApiResult {
    let cfg = &shared.cfg;
    let segs: Vec<&str> = path.split('/').collect();
    let method = req.method().clone();
    if (&method, segs.as_slice()) == (&Method::GET, ["config"].as_slice()) {
        return Ok(json!({
            "issuer": cfg.oidc_issuer, "client_id": cfg.oidc_client_id, "scopes": cfg.oidc_scopes,
        }));
    }
    let Caller { access, snap } = authenticate(shared, &req).await?;
    let max = cfg.max_requests_per_user;
    let _slot = shared
        .open
        .acquire(&access.user_id, max)
        .filter(|_| method != Method::POST || shared.may_write(&access.user_id))
        .ok_or_else(|| {
            error(
                StatusCode::TOO_MANY_REQUESTS,
                "too many requests, try again in a minute",
            )
        })?;
    let params = query_params(req.uri().query());
    let policy = &shared.identity.policy;
    let uid = access.user_id.clone();
    let admin = snap.raw.in_group(&uid, &policy.admins);
    let reader = admin || snap.raw.in_group(&uid, &policy.auditors);
    let now = unix_now();
    let server = shared.clone();
    match (&method, segs.as_slice()) {
        (&Method::GET, ["me"]) => {
            let mut v = me(&snap, policy, &access, now);
            v["admin"] = json!(admin);
            v["reader"] = json!(reader);
            Ok(v)
        }
        (&Method::GET, ["wait"]) => {
            let seen = query_get(&params, "v").unwrap_or_default().to_owned();
            drop(snap);
            wait(shared, &seen).await
        }
        (&Method::GET, ["people"]) => {
            let p = |k| query_get(&params, k).unwrap_or_default();
            let found = access::people(&snap.raw, policy, &uid, p("role"), p("q"), now)?;
            let show = |u: &&crate::state::User| json!({"user": &*u.user_name, "display_name": u.display_name});
            Ok(json!({ "people": found.iter().map(show).collect::<Vec<_>>() }))
        }
        (&Method::GET, ["requests"]) => {
            let list: Vec<Value> = snap
                .raw
                .access
                .requests
                .iter()
                .rev()
                .filter(|r| access::can_see(&snap.raw, policy, r, &uid))
                .map(|r| {
                    let mut v = r.to_json(now);
                    v["can"] = json!(access::allowed(&snap.raw, policy, r, &uid, now));
                    v
                })
                .collect();
            Ok(json!({ "requests": list, "now": now, "version": snap.resource_version }))
        }
        (&Method::POST, ["requests"]) => {
            let b = body(req).await?;
            let id = new_uuid();
            let op = move |s: &mut ScimStore| {
                access::create(s, &server.identity.policy, &uid, &b, &id, unix_now())
            };
            mutate(shared, None, op).await
        }
        (&Method::POST, ["grants"]) => {
            let b = body(req).await?;
            let id = new_uuid();
            let op = move |s: &mut ScimStore| {
                access::give(s, &server.identity.policy, &uid, &b, &id, unix_now())
            };
            mutate(shared, None, op).await
        }
        (&Method::POST, ["requests", id, "handover"]) => {
            let (id, new_id) = (id.to_string(), new_uuid());
            let b = body(req).await?;
            let op = move |s: &mut ScimStore| {
                let policy = &server.identity.policy;
                access::handover(s, policy, &uid, &id, &b, &new_id, unix_now())
            };
            mutate(shared, None, op).await
        }
        (&Method::POST, ["requests", id, action]) => {
            let action = Action::parse(action).ok_or_else(|| ScimError::not_found("not found"))?;
            let id = id.to_string();
            let b = body(req).await?;
            let op = move |s: &mut ScimStore| {
                access::act(
                    s,
                    &server.identity.policy,
                    &uid,
                    &id,
                    action,
                    &b,
                    unix_now(),
                )
            };
            mutate(shared, None, op).await
        }
        (_, ["admin", ..]) if !reader => Err(error(StatusCode::FORBIDDEN, "not an administrator")),
        (&Method::GET, ["admin", "users"]) => Ok(users(&snap, &params)),
        (&Method::GET, ["admin", "groups"]) => Ok(groups(&snap, policy)),
        (&Method::GET, ["admin", "audit"]) => {
            Ok(json!({ "pod": pod(), "events": shared.audit.recent() }))
        }
        (&Method::GET, ["admin", "status"]) => Ok(json!({
            "pod": pod(),
            "version": env!("CARGO_PKG_VERSION"),
            "users": snap.raw.users.len(),
            "active_users": snap.raw.users.values().filter(|u| u.active).count(),
            "groups": snap.raw.groups.len(),
            "active_grants": snap.grants.len(),
            "pending_requests": snap.raw.access.requests.iter().filter(|r| r.is_pending(now)).count(),
            "resource_version": snap.resource_version,
            "synced_seconds_ago": shared.synced_ago().as_secs(),
            "audit_log": format!("{:?}", cfg.audit_level).to_lowercase(),
            "clusters": probe_all(shared).await,
        })),
        _ => Err(ScimError::not_found("not found")),
    }
}

fn pod() -> String {
    std::env::var("HOSTNAME").unwrap_or_default()
}

fn scim_groups<'a>(s: &'a ScimStore, uid: &'a str) -> Vec<&'a str> {
    let mine = s.groups.values().filter(|g| g.members.contains(uid));
    let mut v: Vec<&str> = mine.map(|g| &*g.display_name).collect();
    v.sort_unstable();
    v
}

fn names<'a>(h: impl IntoIterator<Item = &'a HeaderValue>) -> Vec<String> {
    h.into_iter()
        .map(|h| String::from_utf8_lossy(h.as_bytes()).into_owned())
        .collect()
}

/// Waiting dashboards each hold a connection, so only so many may; the rest
/// are told to poll instead.
const MAX_WAITING: usize = 64;
const MAX_WAIT: std::time::Duration = std::time::Duration::from_secs(25);

/// Answer as soon as there is something newer than `seen`.
async fn wait(shared: &Shared, seen: &str) -> ApiResult {
    use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
    static WAITING: AtomicUsize = AtomicUsize::new(0);
    struct Place;
    impl Drop for Place {
        fn drop(&mut self) {
            WAITING.fetch_sub(1, Relaxed);
        }
    }
    let answer = |changed: bool| {
        let v = shared.snapshot.load().resource_version.clone();
        Ok(json!({ "changed": changed, "version": v }))
    };
    let newer = || {
        // "Newer", not "different": the next call may reach a replica that is
        // a moment behind the one that answered the last.
        crate::state::rv_is_newer(&shared.snapshot.load().resource_version, seen)
    };
    let _place = Place;
    if WAITING.fetch_add(1, Relaxed) >= MAX_WAITING {
        return Ok(json!({ "changed": true, "poll": 15 }));
    }
    let end = tokio::time::Instant::now() + MAX_WAIT;
    loop {
        let change = shared.changed.notified();
        if newer() {
            break answer(true);
        }
        if tokio::time::timeout_at(end, change).await.is_err() {
            break answer(false);
        }
    }
}

async fn probe_all(shared: &Arc<Shared>) -> Vec<Value> {
    let mut tasks = tokio::task::JoinSet::new();
    for i in 0..shared.targets.len() {
        let s = shared.clone();
        tasks.spawn(async move { (i, s.targets[i].probe().await.map_err(|e| e.to_string())) });
    }
    let mut out = vec![Value::Null; shared.targets.len()];
    while let Some(Ok((i, r))) = tasks.join_next().await {
        let name = &*shared.targets[i].name;
        out[i] = match r {
            Ok(v) => json!({ "name": name, "ok": true, "version": v }),
            Err(e) => json!({ "name": name, "ok": false, "error": e }),
        };
    }
    out
}

fn me(snap: &StateSnapshot, policy: &access::Policy, a: &UserAccess, now: u64) -> Value {
    let (s, uid) = (&snap.raw, &*a.user_id);
    let role = |(name, r): (&String, &access::Role)| {
        json!({
            "name": name, "description": r.description, "max_duration": r.max_duration,
            "auto_approve": r.auto_approve, "kubernetes_groups": r.kubernetes_groups,
            "clusters": policy.clusters_of(r).collect::<Vec<_>>(),
        })
    };
    let can_ask = |r: &access::Role| access::eligible(s, r, uid, false);
    let can_give = |r: &access::Role| s.in_group(uid, &r.approvers);
    let roles = policy.roles.iter();
    let ask: Vec<Value> = roles.filter(|(_, r)| can_ask(r)).map(role).collect();
    let roles = policy.roles.iter();
    let give: Vec<Value> = roles.filter(|(_, r)| can_give(r)).map(role).collect();
    // Clusters the user can use, and those they could get into by asking.
    let clusters: Vec<Value> = policy
        .clusters
        .iter()
        .filter_map(|c| {
            let open = snap.may_enter(uid, c);
            let there = |r: &access::Role| policy.clusters_of(r).any(|n| n == c.name);
            if !open && !policy.roles.values().any(|r| can_ask(r) && there(r)) {
                return None;
            }
            let groups = snap.granted_groups(a, &c.name);
            Some(json!({
                "name": c.name, "description": c.description, "open": open,
                "path": format!("/clusters/{}", c.name),
                "kubernetes_groups": names(a.group_headers.iter().chain(&groups)),
            }))
        })
        .collect();
    let mine = |r: &&access::AccessRequest| {
        snap.grants
            .iter()
            .any(|g| *g.user_id == *uid && g.request_id == r.id)
    };
    let grants: Vec<Value> = s
        .access
        .requests
        .iter()
        .filter(mine)
        .map(|r| {
            let mut v = r.to_json(now);
            v["can"] = json!(access::allowed(s, policy, r, uid, now));
            v
        })
        .collect();
    json!({
        "user": &*a.user_name, "groups": scim_groups(s, uid), "now": now,
        "grants": grants, "roles": ask, "give": give, "clusters": clusters,
        "version": snap.resource_version, "approver": !give.is_empty(),
    })
}

fn users(snap: &StateSnapshot, params: &[(String, String)]) -> Value {
    let q = query_get(params, "q").unwrap_or_default().to_lowercase();
    let offset = query_get(params, "offset")
        .and_then(|o| o.parse().ok())
        .unwrap_or(0);
    let matches = |u: &&Arc<crate::state::User>| {
        u.user_name.to_lowercase().contains(&q)
            || u.display_name
                .as_ref()
                .is_some_and(|d| d.to_lowercase().contains(&q))
    };
    let mut hits: Vec<_> = snap.raw.users.values().filter(matches).collect();
    hits.sort_unstable_by(|a, b| a.user_name.cmp(&b.user_name));
    let list: Vec<Value> = hits
        .iter()
        .skip(offset)
        .take(PAGE)
        .map(|u| {
            let a = snap.lookup(&u.user_name);
            json!({
                "id": &*u.id, "user": &*u.user_name, "display_name": u.display_name,
                "active": u.active, "groups": scim_groups(&snap.raw, &u.id),
                "kubernetes_groups": a.map(|a| names(&a.group_headers)),
                "grants": snap.grants.iter().filter(|g| g.user_id == u.id).count(),
            })
        })
        .collect();
    json!({ "total": hits.len(), "offset": offset, "page": PAGE, "users": list })
}

fn groups(snap: &StateSnapshot, policy: &access::Policy) -> Value {
    let roles = |pick: fn(&access::Role) -> &Vec<String>, name: &str| -> Vec<&String> {
        let hit = policy.roles.iter();
        hit.filter(|(_, r)| pick(r).iter().any(|g| g == name || g == "*"))
            .map(|(n, _)| n)
            .collect()
    };
    let mut list: Vec<Value> = snap
        .raw
        .groups
        .values()
        .map(|g| {
            let name = &*g.display_name;
            json!({
                "name": name, "members": g.members.len(),
                "defaults": policy.defaults.get(name).cloned().unwrap_or_default(),
                "can_request": roles(|r| &r.requesters, name),
                "can_approve": roles(|r| &r.approvers, name),
            })
        })
        .collect();
    list.sort_by(|a, b| a["name"].as_str().cmp(&b["name"].as_str()));
    json!({ "groups": list })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg() -> DashboardCfg {
        DashboardCfg {
            public_url: "https://kiny.corp".into(),
            session_key: vec![7; 32],
        }
    }

    fn with_cookie(c: &str) -> HeaderMap {
        let mut h = HeaderMap::new();
        h.insert(header::COOKIE, format!("a=b; {c}; z=1").parse().unwrap());
        h
    }

    #[test]
    fn two_cookies_of_one_name_are_refused() {
        let d = cfg();
        let v = seal(&d, SESSION, &1);
        let get = |c: String| open::<u64>(&d, SESSION, &with_cookie(&c));
        assert_eq!(get(format!("a=b; {SESSION}={v}")), Some(1));
        assert_eq!(get(format!("{SESSION}={v}; {SESSION}={v}")), None);
    }

    #[test]
    fn cookies_are_bound_to_key_name_and_content() {
        let d = cfg();
        let s = Session {
            user: "a@x.com".into(),
            id: "u1".into(),
            exp: 5,
        };
        let v = seal(&d, SESSION, &s);
        let good = with_cookie(&format!("{SESSION}={v}"));
        assert_eq!(open::<Session>(&d, SESSION, &good).unwrap().user, "a@x.com");
        let other = DashboardCfg {
            session_key: vec![8; 32],
            ..cfg()
        };
        assert!(open::<Session>(&other, SESSION, &good).is_none());
        // A login cookie's value doesn't pass as a session.
        let swapped = with_cookie(&format!("{SESSION}={}", seal(&d, LOGIN, &s)));
        assert!(open::<Session>(&d, SESSION, &swapped).is_none());
        let forged = B64.encode(br#"{"user":"root@x.com","id":"u1","exp":99}"#);
        let tag = v.split_once('.').unwrap().1;
        for bad in [
            format!("{forged}.{tag}"),
            format!("{forged}."),
            forged,
            String::new(),
        ] {
            let h = with_cookie(&format!("{SESSION}={bad}"));
            assert!(open::<Session>(&d, SESSION, &h).is_none());
        }
        assert!(open::<Session>(&d, SESSION, &HeaderMap::new()).is_none());
    }

    #[test]
    fn cross_origin_writes_are_refused() {
        let d = cfg();
        let h = |pairs: &[(&'static str, &'static str)]| {
            let mut h = HeaderMap::new();
            for (k, v) in pairs {
                h.insert(*k, v.parse().unwrap());
            }
            same_origin(&d, &h)
        };
        assert!(h(&[(CSRF_HEADER, "1")]));
        assert!(h(&[(CSRF_HEADER, "1"), ("origin", "https://kiny.corp")]));
        assert!(!h(&[("origin", "https://kiny.corp")]));
        assert!(!h(&[
            (CSRF_HEADER, "1"),
            ("origin", "https://evil.example")
        ]));
        assert!(!h(&[(CSRF_HEADER, "1"), ("origin", "null")]));
        assert!(!h(&[(CSRF_HEADER, "1"), ("sec-fetch-site", "same-site")]));
    }

    #[test]
    fn only_kiny_paths_are_taken_from_the_apiserver() {
        assert!(owns("/kiny") && owns("/kiny/v1/me"));
        assert!(!owns("/kinyx") && !owns("/api/kiny/") && !owns("//kiny/"));
    }

    /// Every language has the same strings with the same placeholders, and
    /// each is still in use.
    #[test]
    fn only_this_builds_files_are_kept_by_browsers() {
        let at = INDEX.split("src=\"").nth(1).unwrap().split('"').next();
        let at = at.unwrap();
        assert!(at.starts_with("/kiny/app.js?v="));
        assert!(cacheable(&at.parse().unwrap()));
        for other in ["/kiny/app.js", "/kiny/app.js?v=", "/kiny/app.js?v=0"] {
            assert!(!cacheable(&other.parse().unwrap()), "{other}");
        }
        // gzip, and nothing the Content-Security-Policy would refuse.
        assert!(APP_JS.starts_with(&[0x1f, 0x8b]) && APP_CSS.starts_with(&[0x1f, 0x8b]));
        assert!(!INDEX.contains("<style") && !INDEX.contains("<script>"));
    }

    #[test]
    fn translations_are_complete() {
        use std::collections::{BTreeMap, BTreeSet};
        type Table = BTreeMap<String, String>;
        let holes = |s: &str| -> BTreeSet<String> {
            let parts = s.split('{').skip(1);
            parts
                .filter_map(|p| Some(p.split_once('}')?.0.to_owned()))
                .collect()
        };
        // That every text has a translation is checked by the types there.
        fn read(dir: &std::path::Path, all: &mut String) {
            for f in std::fs::read_dir(dir).unwrap() {
                let f = f.unwrap().path();
                if f.is_dir() {
                    read(&f, all);
                } else {
                    all.push_str(&std::fs::read_to_string(f).unwrap());
                }
            }
        }
        let mut js = String::new();
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
        read(&root.join("web/src"), &mut js);
        let server = [include_str!("access.rs"), include_str!("portal.rs")];
        let used = [&*js, server[0], server[1]].map(str::to_lowercase);
        let first: Table = serde_json::from_str(LANGUAGES[0].1).unwrap();
        for (code, text) in LANGUAGES {
            assert!(js.contains(&format!(" {code}: '")), "{code} not offered");
            assert!(language(&format!("/kiny/lang/{code}.json")).is_some());
            let table: Table = serde_json::from_str(text).unwrap();
            assert!(table.keys().eq(first.keys()), "{code} differs from ko");
            for (k, v) in &table {
                assert!(!v.is_empty() && holes(k) == holes(v), "{code}: {k}");
                let name = k.replace(" {user}", "").to_lowercase();
                assert!(used.iter().any(|s| s.contains(&*name)), "{k}: unused");
            }
        }
        assert!(language("/kiny/lang/../app.js").is_none());
    }
}
