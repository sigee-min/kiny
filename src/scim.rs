//! SCIM 2.0 server (RFC 7643/7644 subset needed by Okta / Entra ID).
//!
//! Resource logic is written as pure functions over `ScimStore` so it can
//! be unit tested and re-run on optimistic-lock retries.

use std::collections::BTreeSet;
use std::sync::Arc;

use http_body_util::{BodyExt, Limited};
use hyper::body::Incoming;
use hyper::{header, Method, Request, Response, StatusCode};
use serde_json::{json, Map, Value};
use subtle::ConstantTimeEq;

use crate::app::Shared;
use crate::state::{Group, Raw, ScimStore, Str, User};
use crate::sync::mutate;
use crate::util::{json_response, new_uuid, query_get, query_params, text_response, RespBody};
use crate::warn;

pub const USER_SCHEMA: &str = "urn:ietf:params:scim:schemas:core:2.0:User";
pub const GROUP_SCHEMA: &str = "urn:ietf:params:scim:schemas:core:2.0:Group";
const LIST_SCHEMA: &str = "urn:ietf:params:scim:api:messages:2.0:ListResponse";
const ERROR_SCHEMA: &str = "urn:ietf:params:scim:api:messages:2.0:Error";
const SCIM_CT: &str = "application/scim+json";
const MAX_BODY: usize = 1 << 20;
const MAX_PAGE: usize = 500;
/// Longest accepted userName / displayName / externalId (bytes).
const MAX_NAME: usize = 256;
/// Largest serialised user record. Keeps opaque `name`/`emails` from
/// bloating the single state Secret (1 MiB for everyone).
const MAX_USER_BYTES: usize = 4096;

#[derive(Debug, Clone, PartialEq)]
pub struct ScimError {
    pub status: StatusCode,
    pub scim_type: Option<&'static str>,
    pub detail: String,
}

impl ScimError {
    fn new(status: StatusCode, scim_type: Option<&'static str>, detail: &str) -> Self {
        ScimError {
            status,
            scim_type,
            detail: detail.to_owned(),
        }
    }
    pub fn bad(scim_type: &'static str, detail: &str) -> Self {
        Self::new(StatusCode::BAD_REQUEST, Some(scim_type), detail)
    }
    pub fn not_found(detail: &str) -> Self {
        Self::new(StatusCode::NOT_FOUND, None, detail)
    }
    pub fn conflict(detail: &str) -> Self {
        Self::new(StatusCode::CONFLICT, Some("uniqueness"), detail)
    }
    pub fn unavailable(detail: &str) -> Self {
        Self::new(StatusCode::SERVICE_UNAVAILABLE, None, detail)
    }

    fn into_response(self) -> Response<RespBody> {
        let mut v = json!({
            "schemas": [ERROR_SCHEMA],
            "status": self.status.as_u16().to_string(),
            "detail": self.detail,
        });
        if let Some(t) = self.scim_type {
            v["scimType"] = json!(t);
        }
        json_response(self.status, SCIM_CT, &v)
    }
}

type ScimResult<T> = Result<T, ScimError>;

// ---------------------------------------------------------------- HTTP glue

pub async fn handle(
    shared: Arc<Shared>,
    req: Request<Incoming>,
    ip: std::net::IpAddr,
) -> Response<RespBody> {
    match req.uri().path() {
        "/healthz" => return text_response(StatusCode::OK, "ok"),
        "/readyz" => {
            return if shared.ready() {
                text_response(StatusCode::OK, "ok")
            } else {
                text_response(StatusCode::SERVICE_UNAVAILABLE, "not ready")
            }
        }
        _ => {}
    }
    if !authorized(&shared, &req) {
        let mut r = ScimError::new(
            StatusCode::UNAUTHORIZED,
            None,
            "invalid or missing bearer token",
        )
        .into_response();
        r.headers_mut().insert(
            header::WWW_AUTHENTICATE,
            header::HeaderValue::from_static("Bearer"),
        );
        return r;
    }
    let (method, uri) = (req.method().clone(), req.uri().clone());
    let resp = match route(&shared, req).await {
        Ok(resp) => resp,
        Err(e) => e.into_response(),
    };
    if method != Method::GET {
        let event = crate::audit::scim_event(ip, &method, uri.path(), resp.status());
        if !shared.audit.record(&event).await {
            crate::error!("audit log unavailable; not recorded: {event}");
        }
    }
    resp
}

fn authorized(shared: &Shared, req: &Request<Incoming>) -> bool {
    let Some(v) = req.headers().get(header::AUTHORIZATION) else {
        return false;
    };
    let v = v.as_bytes();
    if v.len() < 7 || !v[..7].eq_ignore_ascii_case(b"bearer ") {
        return false;
    }
    let presented = v[7..].trim_ascii();
    bool::from(presented.ct_eq(shared.cfg.scim_token.as_bytes()))
}

async fn read_json(req: Request<Incoming>) -> ScimResult<Value> {
    let bytes = Limited::new(req.into_body(), MAX_BODY)
        .collect()
        .await
        .map_err(|_| ScimError::bad("invalidSyntax", "unreadable or too large request body"))?
        .to_bytes();
    serde_json::from_slice(&bytes)
        .map_err(|e| ScimError::bad("invalidSyntax", &format!("invalid JSON: {e}")))
}

fn ok(status: StatusCode, v: Value) -> ScimResult<Response<RespBody>> {
    Ok(json_response(status, SCIM_CT, &v))
}

fn no_content() -> ScimResult<Response<RespBody>> {
    Ok(Response::builder()
        .status(StatusCode::NO_CONTENT)
        .body(crate::util::empty())
        .expect("valid"))
}

async fn route(shared: &Shared, req: Request<Incoming>) -> ScimResult<Response<RespBody>> {
    let path = req.uri().path().to_owned();
    let Some(rest) = path.strip_prefix("/scim/v2") else {
        return Err(ScimError::not_found("unknown endpoint"));
    };
    let segs: Vec<&str> = rest.split('/').filter(|s| !s.is_empty()).collect();
    let params = query_params(req.uri().query());
    let method = req.method().clone();
    let snap = || shared.snapshot.load_full();

    match (&method, segs.as_slice()) {
        (&Method::GET, ["ServiceProviderConfig"]) => ok(StatusCode::OK, service_provider_config()),
        (&Method::GET, ["ResourceTypes"]) => ok(StatusCode::OK, resource_types()),

        (&Method::GET, ["Users"]) => ok(StatusCode::OK, list_users(&snap().raw, &params)?),
        (&Method::GET, ["Users", id]) => {
            let s = snap();
            let u = s
                .raw
                .users
                .get(*id)
                .ok_or_else(|| ScimError::not_found("user not found"))?;
            ok(StatusCode::OK, user_json(u))
        }
        (&Method::POST, ["Users"]) => {
            let body = read_json(req).await?;
            let id = new_uuid();
            let v = mutate(shared, None, move |s| create_user(s, &body, &id)).await?;
            ok(StatusCode::CREATED, v)
        }
        (&Method::PUT, ["Users", id]) => {
            let body = read_json(req).await?;
            let (key, id) = (Some(*id), id.to_string());
            ok(
                StatusCode::OK,
                mutate(shared, key, move |s| replace_user(s, &id, &body)).await?,
            )
        }
        (&Method::PATCH, ["Users", id]) => {
            let body = read_json(req).await?;
            let (key, id) = (Some(*id), id.to_string());
            ok(
                StatusCode::OK,
                mutate(shared, key, move |s| patch_user(s, &id, &body)).await?,
            )
        }
        (&Method::DELETE, ["Users", id]) => {
            let (key, id) = (Some(*id), id.to_string());
            mutate(shared, key, move |s| {
                delete_user(s, &id).map(|_| Value::Null)
            })
            .await?;
            no_content()
        }

        (&Method::GET, ["Groups"]) => ok(StatusCode::OK, list_groups(&snap().raw, &params)?),
        (&Method::GET, ["Groups", id]) => {
            let s = snap();
            let g = s
                .raw
                .groups
                .get(*id)
                .ok_or_else(|| ScimError::not_found("group not found"))?;
            ok(
                StatusCode::OK,
                group_json(g, &s.raw, !excludes_members(&params)),
            )
        }
        (&Method::POST, ["Groups"]) => {
            let body = read_json(req).await?;
            let id = new_uuid();
            ok(
                StatusCode::CREATED,
                mutate(shared, None, move |s| create_group(s, &body, &id)).await?,
            )
        }
        (&Method::PUT, ["Groups", id]) => {
            let body = read_json(req).await?;
            let (key, id) = (Some(*id), id.to_string());
            ok(
                StatusCode::OK,
                mutate(shared, key, move |s| replace_group(s, &id, &body)).await?,
            )
        }
        (&Method::PATCH, ["Groups", id]) => {
            let body = read_json(req).await?;
            let (key, id) = (Some(*id), id.to_string());
            mutate(shared, key, move |s| {
                patch_group(s, &id, &body).map(|_| Value::Null)
            })
            .await?;
            no_content()
        }
        (&Method::DELETE, ["Groups", id]) => {
            let (key, id) = (Some(*id), id.to_string());
            mutate(shared, key, move |s| {
                delete_group(s, &id).map(|_| Value::Null)
            })
            .await?;
            no_content()
        }
        (_, ["Users" | "Groups", ..]) => {
            warn!("SCIM: unsupported {method} {path}");
            Err(ScimError::new(
                StatusCode::METHOD_NOT_ALLOWED,
                None,
                "method not allowed",
            ))
        }
        _ => Err(ScimError::not_found("unknown endpoint")),
    }
}

fn service_provider_config() -> Value {
    json!({
        "schemas": ["urn:ietf:params:scim:schemas:core:2.0:ServiceProviderConfig"],
        "patch": {"supported": true},
        "bulk": {"supported": false, "maxOperations": 0, "maxPayloadSize": 0},
        "filter": {"supported": true, "maxResults": MAX_PAGE},
        "changePassword": {"supported": false},
        "sort": {"supported": false},
        "etag": {"supported": false},
        "authenticationSchemes": [{
            "type": "oauthbearertoken",
            "name": "OAuth Bearer Token",
            "description": "Static bearer token",
        }],
    })
}

fn resource_types() -> Value {
    json!({
        "schemas": [LIST_SCHEMA],
        "totalResults": 2,
        "Resources": [
            {"schemas": ["urn:ietf:params:scim:schemas:core:2.0:ResourceType"], "id": "User", "name": "User", "endpoint": "/Users", "schema": USER_SCHEMA},
            {"schemas": ["urn:ietf:params:scim:schemas:core:2.0:ResourceType"], "id": "Group", "name": "Group", "endpoint": "/Groups", "schema": GROUP_SCHEMA},
        ],
    })
}

// ---------------------------------------------------------------- helpers

fn as_bool(v: &Value) -> Option<bool> {
    match v {
        Value::Bool(b) => Some(*b),
        // Entra ID sends "True"/"False" strings.
        Value::String(s) if s.eq_ignore_ascii_case("true") => Some(true),
        Value::String(s) if s.eq_ignore_ascii_case("false") => Some(false),
        _ => None,
    }
}

/// Identity strings end up in HTTP headers and logs: no control
/// characters, bounded length.
fn valid_name(s: &str) -> bool {
    !s.is_empty() && s.len() <= MAX_NAME && !s.chars().any(char::is_control)
}

fn as_nonempty_str(v: &Value, attr: &str) -> ScimResult<String> {
    match v.as_str().map(str::trim) {
        Some(s) if valid_name(s) => Ok(s.to_owned()),
        _ => Err(ScimError::bad(
            "invalidValue",
            &format!("{attr} must be a non-empty string of at most {MAX_NAME} bytes without control characters"),
        )),
    }
}

fn opt_str(v: Option<&Value>) -> Option<Box<str>> {
    v.and_then(Value::as_str)
        .map(|s| s.chars().filter(|c| !c.is_control()).collect::<String>())
        .filter(|s| !s.is_empty())
        .map(|mut s| {
            if s.len() > MAX_NAME {
                let mut cut = MAX_NAME;
                while !s.is_char_boundary(cut) {
                    cut -= 1;
                }
                s.truncate(cut);
            }
            s.into_boxed_str()
        })
}

fn check_user(u: &User) -> ScimResult<()> {
    if crate::state::reserved(&u.user_name) {
        return Err(ScimError::bad(
            "invalidValue",
            "userName uses a prefix reserved by Kubernetes",
        ));
    }
    let n = serde_json::to_vec(u).map(|v| v.len()).unwrap_or(usize::MAX);
    if n > MAX_USER_BYTES {
        return Err(ScimError::bad(
            "invalidValue",
            &format!("user record too large ({n} > {MAX_USER_BYTES} bytes)"),
        ));
    }
    Ok(())
}

/// Parses `attr eq "value"` (the only operator IdPs rely on for lookups).
pub fn parse_eq_filter(filter: &str) -> ScimResult<(String, String)> {
    let invalid = || {
        ScimError::bad(
            "invalidFilter",
            "only `<attr> eq \"<value>\"` filters are supported",
        )
    };
    let f = filter.trim();
    let (attr, rest) = f.split_once(char::is_whitespace).ok_or_else(invalid)?;
    let rest = rest.trim_start();
    let (op, value) = rest.split_once(char::is_whitespace).ok_or_else(invalid)?;
    if !op.eq_ignore_ascii_case("eq") {
        return Err(invalid());
    }
    let value = value.trim();
    let inner = value
        .strip_prefix('"')
        .and_then(|v| v.strip_suffix('"'))
        .ok_or_else(invalid)?;
    let mut out = String::with_capacity(inner.len());
    let mut chars = inner.chars();
    while let Some(c) = chars.next() {
        match c {
            '\\' => out.push(chars.next().ok_or_else(invalid)?),
            '"' => return Err(invalid()),
            c => out.push(c),
        }
    }
    Ok((attr.to_owned(), out))
}

fn paginate(items: Vec<Value>, params: &[(String, String)]) -> ScimResult<Value> {
    let total = items.len();
    let start = query_get(params, "startIndex")
        .map(|v| {
            v.parse::<usize>()
                .map_err(|_| ScimError::bad("invalidValue", "bad startIndex"))
        })
        .transpose()?
        .unwrap_or(1)
        .max(1);
    let count = query_get(params, "count")
        .map(|v| {
            v.parse::<usize>()
                .map_err(|_| ScimError::bad("invalidValue", "bad count"))
        })
        .transpose()?
        .unwrap_or(100)
        .min(MAX_PAGE);
    let page: Vec<Value> = items.into_iter().skip(start - 1).take(count).collect();
    Ok(json!({
        "schemas": [LIST_SCHEMA],
        "totalResults": total,
        "startIndex": start,
        "itemsPerPage": page.len(),
        "Resources": page,
    }))
}

fn excludes_members(params: &[(String, String)]) -> bool {
    query_get(params, "excludedAttributes")
        .map(|v| {
            v.split(',')
                .any(|a| a.trim().eq_ignore_ascii_case("members"))
        })
        .unwrap_or(false)
}

// ---------------------------------------------------------------- Users

pub fn user_json(u: &User) -> Value {
    let mut v = json!({
        "schemas": [USER_SCHEMA],
        "id": u.id,
        "userName": u.user_name,
        "active": u.active,
        "meta": {"resourceType": "User", "location": format!("/scim/v2/Users/{}", u.id)},
    });
    if let Some(x) = &u.external_id {
        v["externalId"] = json!(x);
    }
    if let Some(x) = &u.display_name {
        v["displayName"] = json!(x);
    }
    if let Some(x) = &u.name {
        v["name"] = x.to_value();
    }
    if let Some(x) = &u.emails {
        v["emails"] = x.to_value();
    }
    v
}

pub fn list_users(store: &ScimStore, params: &[(String, String)]) -> ScimResult<Value> {
    let filter = query_get(params, "filter")
        .filter(|f| !f.trim().is_empty())
        .map(parse_eq_filter)
        .transpose()?;
    let items = store
        .users
        .values()
        .filter(|u| match &filter {
            None => true,
            Some((attr, val)) => match attr.to_ascii_lowercase().as_str() {
                "username" => u.user_name.eq_ignore_ascii_case(val),
                "externalid" => u.external_id.as_deref() == Some(val.as_str()),
                "id" => *u.id == **val,
                _ => false,
            },
        })
        .map(|u| user_json(u))
        .collect();
    if let Some((attr, _)) = &filter {
        if !matches!(
            attr.to_ascii_lowercase().as_str(),
            "username" | "externalid" | "id"
        ) {
            return Err(ScimError::bad(
                "invalidFilter",
                &format!("unsupported filter attribute {attr}"),
            ));
        }
    }
    paginate(items, params)
}

fn ensure_unique_user_name(
    store: &ScimStore,
    user_name: &str,
    except_id: Option<&str>,
) -> ScimResult<()> {
    match store.user_by_name(user_name) {
        Some(u) if Some(&*u.id) != except_id => Err(ScimError::conflict("userName already exists")),
        _ => Ok(()),
    }
}

fn user_from_body(id: Str, body: &Value, default_active: bool) -> ScimResult<User> {
    let user_name = as_nonempty_str(body.get("userName").unwrap_or(&Value::Null), "userName")?;
    let active = match body.get("active") {
        None | Some(Value::Null) => default_active,
        Some(v) => {
            as_bool(v).ok_or_else(|| ScimError::bad("invalidValue", "active must be boolean"))?
        }
    };
    Ok(User {
        id,
        external_id: opt_str(body.get("externalId")),
        user_name: user_name.into(),
        active,
        display_name: opt_str(body.get("displayName")),
        name: body
            .get("name")
            .filter(|v| v.is_object())
            .and_then(Raw::from_value),
        emails: body
            .get("emails")
            .filter(|v| v.is_array())
            .and_then(Raw::from_value),
    })
}

pub fn create_user(store: &mut ScimStore, body: &Value, id: &str) -> ScimResult<Value> {
    let u = user_from_body(id.into(), body, true)?;
    check_user(&u)?;
    ensure_unique_user_name(store, &u.user_name, None)?;
    let v = user_json(&u);
    store.users.insert(u.id.clone(), Arc::new(u));
    Ok(v)
}

pub fn replace_user(store: &mut ScimStore, id: &str, body: &Value) -> ScimResult<Value> {
    // A PUT that omits `active` must not silently re-enable a user that
    // was deactivated.
    let (key, current_active) = store
        .users
        .get_key_value(id)
        .map(|(k, u)| (k.clone(), u.active))
        .ok_or_else(|| ScimError::not_found("user not found"))?;
    let u = user_from_body(key.clone(), body, current_active)?;
    check_user(&u)?;
    ensure_unique_user_name(store, &u.user_name, Some(id))?;
    let v = user_json(&u);
    store.users.insert(key, Arc::new(u));
    Ok(v)
}

fn set_user_attr(u: &mut User, attr: &str, v: &Value) -> ScimResult<()> {
    let a = attr.to_ascii_lowercase();
    // Strip an optional core schema URN prefix ("urn:...:User:active").
    let a = a
        .strip_prefix(&format!("{}:", USER_SCHEMA.to_ascii_lowercase()))
        .unwrap_or(&a);
    match a {
        "active" => {
            u.active = as_bool(v)
                .ok_or_else(|| ScimError::bad("invalidValue", "active must be boolean"))?
        }
        "username" => u.user_name = as_nonempty_str(v, "userName")?.into(),
        "externalid" => u.external_id = opt_str(Some(v)),
        "displayname" => u.display_name = opt_str(Some(v)),
        "name" => u.name = v.is_object().then(|| Raw::from_value(v)).flatten(),
        "emails" => u.emails = v.is_array().then(|| Raw::from_value(v)).flatten(),
        sub if sub.starts_with("name.") => {
            // `a` may have had the URN prefix stripped: take the sub-attribute
            // from the same offset in the original (case-preserved) string.
            // ASCII lowercasing keeps byte offsets, so this is a char boundary.
            let key = &attr[attr.len() - sub.len() + 5..];
            let mut name = match u.name.as_ref().map(Raw::to_value) {
                Some(Value::Object(m)) => m,
                _ => Map::new(),
            };
            name.insert(key.to_owned(), v.clone());
            u.name = Raw::from_value(&Value::Object(name));
        }
        // Attributes we do not model (phoneNumbers, enterprise extension,
        // emails[type eq "work"].value, ...) are accepted and ignored.
        _ => {}
    }
    Ok(())
}

fn patch_ops(body: &Value) -> ScimResult<&Vec<Value>> {
    body.get("Operations")
        .or_else(|| body.get("operations"))
        .and_then(Value::as_array)
        .ok_or_else(|| ScimError::bad("invalidSyntax", "PATCH body requires an Operations array"))
}

fn op_kind(op: &Value) -> ScimResult<String> {
    op.get("op")
        .and_then(Value::as_str)
        .map(str::to_ascii_lowercase)
        .ok_or_else(|| ScimError::bad("invalidSyntax", "operation missing `op`"))
}

pub fn patch_user(store: &mut ScimStore, id: &str, body: &Value) -> ScimResult<Value> {
    let (key, mut u) = store
        .users
        .get_key_value(id)
        .map(|(k, u)| (k.clone(), User::clone(u)))
        .ok_or_else(|| ScimError::not_found("user not found"))?;
    for op in patch_ops(body)? {
        let kind = op_kind(op)?;
        let path = op
            .get("path")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|p| !p.is_empty());
        let value = op.get("value").unwrap_or(&Value::Null);
        match (kind.as_str(), path) {
            ("add" | "replace", None) => {
                let obj = value.as_object().ok_or_else(|| {
                    ScimError::bad(
                        "invalidValue",
                        "value must be an object when path is absent",
                    )
                })?;
                for (k, v) in obj {
                    set_user_attr(&mut u, k, v)?;
                }
            }
            ("add" | "replace", Some(p)) => set_user_attr(&mut u, p, value)?,
            ("remove", Some(p)) => match p.to_ascii_lowercase().as_str() {
                "username" | "active" => {
                    return Err(ScimError::bad(
                        "mutability",
                        &format!("{p} cannot be removed"),
                    ))
                }
                _ => set_user_attr(&mut u, p, &Value::Null)?,
            },
            ("remove", None) => return Err(ScimError::bad("noTarget", "remove requires a path")),
            _ => {
                return Err(ScimError::bad(
                    "invalidSyntax",
                    &format!("unsupported op {kind}"),
                ))
            }
        }
    }
    check_user(&u)?;
    ensure_unique_user_name(store, &u.user_name, Some(id))?;
    let v = user_json(&u);
    // Keep the old Arc when nothing changed (cheap equality, snapshot reuse).
    if **store.users.get(id).expect("checked above") != u {
        store.users.insert(key, Arc::new(u));
    }
    Ok(v)
}

pub fn delete_user(store: &mut ScimStore, id: &str) -> ScimResult<()> {
    if store.users.remove(id).is_none() {
        return Err(ScimError::not_found("user not found"));
    }
    for g in store.groups.values_mut() {
        if g.members.contains(id) {
            Arc::make_mut(g).members.remove(id);
        }
    }
    Ok(())
}

// ---------------------------------------------------------------- Groups

pub fn group_json(g: &Group, store: &ScimStore, include_members: bool) -> Value {
    let mut v = json!({
        "schemas": [GROUP_SCHEMA],
        "id": g.id,
        "displayName": g.display_name,
        "meta": {"resourceType": "Group", "location": format!("/scim/v2/Groups/{}", g.id)},
    });
    if let Some(x) = &g.external_id {
        v["externalId"] = json!(x);
    }
    if include_members {
        v["members"] = g
            .members
            .iter()
            .map(|m| match store.users.get(&**m) {
                Some(u) => json!({"value": m, "display": u.user_name, "$ref": format!("/scim/v2/Users/{m}")}),
                None => json!({"value": m}),
            })
            .collect();
    }
    v
}

pub fn list_groups(store: &ScimStore, params: &[(String, String)]) -> ScimResult<Value> {
    let filter = query_get(params, "filter")
        .filter(|f| !f.trim().is_empty())
        .map(parse_eq_filter)
        .transpose()?;
    if let Some((attr, _)) = &filter {
        if !matches!(
            attr.to_ascii_lowercase().as_str(),
            "displayname" | "externalid" | "id"
        ) {
            return Err(ScimError::bad(
                "invalidFilter",
                &format!("unsupported filter attribute {attr}"),
            ));
        }
    }
    let include = !excludes_members(params);
    let items = store
        .groups
        .values()
        .filter(|g| match &filter {
            None => true,
            Some((attr, val)) => match attr.to_ascii_lowercase().as_str() {
                "displayname" => g.display_name.eq_ignore_ascii_case(val),
                "externalid" => g.external_id.as_deref() == Some(val.as_str()),
                _ => *g.id == **val,
            },
        })
        .map(|g| group_json(g, store, include))
        .collect();
    paginate(items, params)
}

/// Member references from `[{"value": "id"}, ...]` (or a single object).
fn member_ids(v: &Value) -> ScimResult<Vec<String>> {
    let one = |m: &Value| -> ScimResult<String> {
        m.get("value")
            .and_then(Value::as_str)
            .map(str::to_owned)
            .ok_or_else(|| ScimError::bad("invalidValue", "member requires a string `value`"))
    };
    match v {
        Value::Array(a) => a.iter().map(one).collect(),
        Value::Object(_) => Ok(vec![one(v)?]),
        Value::Null => Ok(vec![]),
        _ => Err(ScimError::bad("invalidValue", "members must be an array")),
    }
}

/// Keep only references to users that exist (ids are server-assigned, so an
/// unknown id can never become valid later).
fn known_members(store: &ScimStore, ids: impl IntoIterator<Item = String>) -> BTreeSet<Str> {
    ids.into_iter()
        .filter_map(|id| store.user_key(&id))
        .collect()
}

fn ensure_unique_group_name(
    store: &ScimStore,
    name: &str,
    except_id: Option<&str>,
) -> ScimResult<()> {
    match store.group_by_name(name) {
        Some(g) if Some(&*g.id) != except_id => {
            Err(ScimError::conflict("displayName already exists"))
        }
        _ => Ok(()),
    }
}

fn group_from_body(store: &ScimStore, id: Str, body: &Value) -> ScimResult<Group> {
    Ok(Group {
        id,
        display_name: as_nonempty_str(
            body.get("displayName").unwrap_or(&Value::Null),
            "displayName",
        )?
        .into(),
        external_id: opt_str(body.get("externalId")),
        members: known_members(
            store,
            member_ids(body.get("members").unwrap_or(&Value::Null))?,
        ),
    })
}

pub fn create_group(store: &mut ScimStore, body: &Value, id: &str) -> ScimResult<Value> {
    let g = group_from_body(store, id.into(), body)?;
    ensure_unique_group_name(store, &g.display_name, None)?;
    let v = group_json(&g, store, true);
    store.groups.insert(g.id.clone(), Arc::new(g));
    Ok(v)
}

pub fn replace_group(store: &mut ScimStore, id: &str, body: &Value) -> ScimResult<Value> {
    let key = store
        .groups
        .get_key_value(id)
        .map(|(k, _)| k.clone())
        .ok_or_else(|| ScimError::not_found("group not found"))?;
    let g = group_from_body(store, key.clone(), body)?;
    ensure_unique_group_name(store, &g.display_name, Some(id))?;
    let v = group_json(&g, store, true);
    store.groups.insert(key, Arc::new(g));
    Ok(v)
}

/// `members[value eq "id"]` -> `Some("id")`.
fn member_value_filter(path: &str) -> ScimResult<Option<String>> {
    let lower = path.to_ascii_lowercase();
    if !lower.starts_with("members[") {
        return Ok(None);
    }
    let inner = path[8..]
        .strip_suffix(']')
        .ok_or_else(|| ScimError::bad("invalidPath", "unterminated members filter"))?;
    let (attr, val) = parse_eq_filter(inner)?;
    if !attr.eq_ignore_ascii_case("value") {
        return Err(ScimError::bad(
            "invalidPath",
            "only members[value eq \"...\"] is supported",
        ));
    }
    Ok(Some(val))
}

pub fn patch_group(store: &mut ScimStore, id: &str, body: &Value) -> ScimResult<()> {
    let (key, mut g) = store
        .groups
        .get_key_value(id)
        .map(|(k, g)| (k.clone(), Group::clone(g)))
        .ok_or_else(|| ScimError::not_found("group not found"))?;
    for op in patch_ops(body)? {
        let kind = op_kind(op)?;
        let path = op
            .get("path")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|p| !p.is_empty());
        let value = op.get("value").unwrap_or(&Value::Null);
        match path {
            None => {
                if kind == "remove" {
                    return Err(ScimError::bad("noTarget", "remove requires a path"));
                }
                let obj = value.as_object().ok_or_else(|| {
                    ScimError::bad(
                        "invalidValue",
                        "value must be an object when path is absent",
                    )
                })?;
                for (k, v) in obj {
                    match k.to_ascii_lowercase().as_str() {
                        "displayname" => g.display_name = as_nonempty_str(v, "displayName")?.into(),
                        "externalid" => g.external_id = opt_str(Some(v)),
                        "members" => {
                            let ids = known_members(store, member_ids(v)?);
                            if kind == "replace" {
                                g.members = ids;
                            } else {
                                g.members.extend(ids);
                            }
                        }
                        _ => {}
                    }
                }
            }
            Some(p) => {
                if let Some(member) = member_value_filter(p)? {
                    match kind.as_str() {
                        "remove" => {
                            g.members.remove(member.as_str());
                        }
                        "add" | "replace" => {
                            if let Some(k) = store.user_key(&member) {
                                g.members.insert(k);
                            }
                        }
                        _ => {
                            return Err(ScimError::bad(
                                "invalidSyntax",
                                &format!("unsupported op {kind}"),
                            ))
                        }
                    }
                    continue;
                }
                match (kind.as_str(), p.to_ascii_lowercase().as_str()) {
                    ("add", "members") => {
                        g.members.extend(known_members(store, member_ids(value)?))
                    }
                    ("replace", "members") => g.members = known_members(store, member_ids(value)?),
                    ("remove", "members") => {
                        let ids = member_ids(value)?;
                        if ids.is_empty() {
                            g.members.clear();
                        } else {
                            for m in ids {
                                g.members.remove(m.as_str());
                            }
                        }
                    }
                    ("add" | "replace", "displayname") => {
                        g.display_name = as_nonempty_str(value, "displayName")?.into()
                    }
                    ("add" | "replace", "externalid") => g.external_id = opt_str(Some(value)),
                    ("remove", "externalid") => g.external_id = None,
                    ("add" | "replace" | "remove", _) => {
                        return Err(ScimError::bad(
                            "invalidPath",
                            &format!("unsupported path {p}"),
                        ))
                    }
                    _ => {
                        return Err(ScimError::bad(
                            "invalidSyntax",
                            &format!("unsupported op {kind}"),
                        ))
                    }
                }
            }
        }
    }
    ensure_unique_group_name(store, &g.display_name, Some(id))?;
    if **store.groups.get(id).expect("checked above") != g {
        store.groups.insert(key, Arc::new(g));
    }
    Ok(())
}

pub fn delete_group(store: &mut ScimStore, id: &str) -> ScimResult<()> {
    store
        .groups
        .remove(id)
        .map(|_| ())
        .ok_or_else(|| ScimError::not_found("group not found"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(pairs: &[(&str, &str)]) -> Vec<(String, String)> {
        pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect()
    }

    fn seeded() -> ScimStore {
        let mut s = ScimStore::default();
        create_user(
            &mut s,
            &json!({"userName": "alice@x.com", "externalId": "00u1"}),
            "u1",
        )
        .unwrap();
        create_user(&mut s, &json!({"userName": "bob@x.com"}), "u2").unwrap();
        create_group(
            &mut s,
            &json!({"displayName": "dev", "members": [{"value": "u1"}]}),
            "g1",
        )
        .unwrap();
        s
    }

    #[test]
    fn filter_parsing() {
        assert_eq!(
            parse_eq_filter(r#"userName eq "a@b.com""#).unwrap(),
            ("userName".into(), "a@b.com".into())
        );
        assert_eq!(
            parse_eq_filter(r#"displayName  EQ  "a \"q\"""#).unwrap().1,
            "a \"q\""
        );
        assert!(parse_eq_filter(r#"userName sw "a""#).is_err());
        assert!(parse_eq_filter(r#"userName eq a"#).is_err());
    }

    #[test]
    fn user_crud_and_uniqueness() {
        let mut s = seeded();
        let e = create_user(&mut s, &json!({"userName": "ALICE@x.com"}), "u3").unwrap_err();
        assert_eq!(e.status, StatusCode::CONFLICT);
        let l = list_users(&s, &p(&[("filter", r#"userName eq "Alice@X.com""#)])).unwrap();
        assert_eq!(l["totalResults"], 1);
        assert_eq!(l["Resources"][0]["id"], "u1");
        assert_eq!(l["Resources"][0]["schemas"][0], USER_SCHEMA);
        let page = list_users(&s, &p(&[("startIndex", "2"), ("count", "1")])).unwrap();
        assert_eq!(page["totalResults"], 2);
        assert_eq!(page["itemsPerPage"], 1);
        assert_eq!(page["Resources"][0]["id"], "u2");
        assert!(replace_user(&mut s, "u2", &json!({"userName": "alice@x.com"})).is_err());
        replace_user(
            &mut s,
            "u2",
            &json!({"userName": "bobby@x.com", "active": false}),
        )
        .unwrap();
        assert!(!s.users["u2"].active);
        replace_user(
            &mut s,
            "u2",
            &json!({"userName": "bobby@x.com", "displayName": "B"}),
        )
        .unwrap();
        assert!(
            !s.users["u2"].active,
            "PUT without active must not re-enable"
        );
    }

    #[test]
    fn user_patch_okta_and_entra_styles() {
        let mut s = seeded();
        // Okta: no path, value object
        patch_user(
            &mut s,
            "u1",
            &json!({"Operations": [{"op": "replace", "value": {"active": false}}]}),
        )
        .unwrap();
        assert!(!s.users["u1"].active);
        // Entra: capitalised op, string boolean
        patch_user(
            &mut s,
            "u1",
            &json!({"Operations": [{"op": "Replace", "path": "active", "value": "True"}]}),
        )
        .unwrap();
        assert!(s.users["u1"].active);
        patch_user(
            &mut s,
            "u1",
            &json!({"Operations": [{"op": "replace", "path": "userName", "value": "alice2@x.com"},
                                   {"op": "add", "path": "name.givenName", "value": "Alice"}]}),
        )
        .unwrap();
        assert_eq!(&*s.users["u1"].user_name, "alice2@x.com");
        assert_eq!(
            s.users["u1"].name.as_ref().unwrap().to_value()["givenName"],
            "Alice"
        );
        let e = patch_user(
            &mut s,
            "u1",
            &json!({"Operations": [{"op": "replace", "path": "userName", "value": "bob@x.com"}]}),
        )
        .unwrap_err();
        assert_eq!(e.status, StatusCode::CONFLICT);
    }

    #[test]
    fn delete_user_cleans_membership() {
        let mut s = seeded();
        delete_user(&mut s, "u1").unwrap();
        assert!(s.groups["g1"].members.is_empty());
        assert_eq!(
            delete_user(&mut s, "u1").unwrap_err().status,
            StatusCode::NOT_FOUND
        );
    }

    #[test]
    fn group_patch_members() {
        let mut s = seeded();
        patch_group(&mut s, "g1", &json!({"Operations": [{"op": "add", "path": "members", "value": [{"value": "u2"}, {"value": "ghost"}]}]})).unwrap();
        assert_eq!(s.groups["g1"].members, ["u1".into(), "u2".into()].into());
        // Okta-style removal with value filter
        patch_group(
            &mut s,
            "g1",
            &json!({"Operations": [{"op": "remove", "path": "members[value eq \"u1\"]"}]}),
        )
        .unwrap();
        assert_eq!(s.groups["g1"].members, ["u2".into()].into());
        // Entra-style removal with value array
        patch_group(&mut s, "g1", &json!({"Operations": [{"op": "Remove", "path": "members", "value": [{"value": "u2"}]}]})).unwrap();
        assert!(s.groups["g1"].members.is_empty());
        // replace members + rename without path
        patch_group(&mut s, "g1", &json!({"Operations": [{"op": "replace", "value": {"displayName": "ops", "members": [{"value": "u1"}]}}]})).unwrap();
        assert_eq!(&*s.groups["g1"].display_name, "ops");
        assert_eq!(s.groups["g1"].members.len(), 1);
        patch_group(
            &mut s,
            "g1",
            &json!({"Operations": [{"op": "replace", "path": "members", "value": []}]}),
        )
        .unwrap();
        assert!(s.groups["g1"].members.is_empty());
        patch_group(
            &mut s,
            "g1",
            &json!({"Operations": [{"op": "replace", "path": "displayName", "value": "sre"}]}),
        )
        .unwrap();
        assert_eq!(&*s.groups["g1"].display_name, "sre");
    }

    #[test]
    fn group_listing() {
        let s = seeded();
        let l = list_groups(&s, &p(&[("filter", r#"displayName eq "DEV""#)])).unwrap();
        assert_eq!(l["totalResults"], 1);
        assert_eq!(l["Resources"][0]["members"][0]["value"], "u1");
        let l = list_groups(&s, &p(&[("excludedAttributes", "members")])).unwrap();
        assert!(l["Resources"][0].get("members").is_none());
        assert!(list_groups(&s, &p(&[("filter", r#"members eq "x""#)])).is_err());
    }

    #[test]
    fn group_uniqueness() {
        let mut s = seeded();
        assert_eq!(
            create_group(&mut s, &json!({"displayName": "Dev"}), "g2")
                .unwrap_err()
                .status,
            StatusCode::CONFLICT
        );
    }

    #[test]
    fn urn_prefixed_sub_attribute() {
        let mut s = seeded();
        patch_user(&mut s, "u1", &json!({"Operations": [{"op": "add",
            "path": "urn:ietf:params:scim:schemas:core:2.0:User:name.familyName", "value": "Doe"}]}))
        .unwrap();
        assert_eq!(
            s.users["u1"].name.as_ref().unwrap().to_value()["familyName"],
            "Doe"
        );
    }

    #[test]
    fn identity_strings_are_validated() {
        let mut s = seeded();
        for bad in [
            "a\r\nImpersonate-Group: system:masters",
            "x\u{0}y",
            "\t",
            "",
        ] {
            assert_eq!(
                create_user(&mut s, &json!({"userName": bad}), "u9")
                    .unwrap_err()
                    .status,
                StatusCode::BAD_REQUEST,
                "{bad:?}"
            );
            assert!(create_group(&mut s, &json!({"displayName": bad}), "g9").is_err());
        }
        for reserved in [
            "system:admin",
            "SYSTEM:kube-controller-manager",
            "Kubeadm:x",
        ] {
            assert!(create_user(&mut s, &json!({"userName": reserved}), "u9").is_err());
            assert!(patch_user(
                &mut s,
                "u1",
                &json!({"Operations": [{"op": "replace", "path": "userName", "value": reserved}]})
            )
            .is_err());
        }
        let long = "a".repeat(MAX_NAME + 1);
        assert!(create_user(&mut s, &json!({"userName": long}), "u9").is_err());
        let huge =
            json!({"userName": "big@x.com", "name": {"formatted": "x".repeat(MAX_USER_BYTES)}});
        assert!(create_user(&mut s, &huge, "u9").is_err());
        // Optional strings are cleaned instead of rejected.
        let v = create_user(
            &mut s,
            &json!({"userName": "c@x.com", "displayName": "C\nD", "externalId": "é".repeat(200)}),
            "u9",
        )
        .unwrap();
        assert_eq!(v["displayName"], "CD");
        assert!(v["externalId"].as_str().unwrap().len() <= MAX_NAME);
    }

    /// Tiny deterministic PRNG so the fuzz test needs no extra crates.
    struct Rng(u64);
    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0
        }
        fn pick<'a>(&mut self, xs: &[&'a str]) -> &'a str {
            xs[(self.next() % xs.len() as u64) as usize]
        }
    }

    #[test]
    fn fuzz_parsers_never_panic() {
        let atoms = [
            "",
            " ",
            "\"",
            "\\",
            "[",
            "]",
            "eq",
            " eq ",
            "members",
            "members[",
            "value",
            "name.",
            "é",
            "\u{212A}",
            "😀",
            "%",
            "%2",
            "%zz",
            "%e9",
            "+",
            "&",
            "=",
            ":",
            "urn:ietf:params:scim:schemas:core:2.0:User:",
            "userName",
            "active",
            "\n",
        ];
        let ops = ["add", "Replace", "remove", "REMOVE", "copy", ""];
        let values = [
            json!(null),
            json!(true),
            json!("False"),
            json!(1),
            json!([]),
            json!({}),
            json!([{"value": "u1"}, {"value": 7}]),
            json!({"value": "u2"}),
            json!("x"),
            json!({"userName": "z@x.com", "active": "true", "name": {"a": 1}}),
        ];
        let mut r = Rng(0x9e37_79b9_7f4a_7c15);
        for _ in 0..20_000 {
            let n = (r.next() % 6) as usize;
            let path: String = (0..n).map(|_| r.pick(&atoms)).collect();
            let _ = parse_eq_filter(&path);
            let _ = member_value_filter(&path);
            let _ = crate::util::query_params(Some(&path));
            let mut s = seeded();
            let op = json!({"Operations": [{
                "op": r.pick(&ops),
                "path": path,
                "value": values[(r.next() % values.len() as u64) as usize].clone(),
            }]});
            let before = s.clone();
            if patch_user(&mut s, "u1", &op).is_err() {
                assert_eq!(s, before, "failed op must not mutate");
            }
            if patch_group(&mut s, "g1", &op).is_err() {
                // groups only change on success
            }
            let _ = list_users(
                &s,
                &p(&[
                    ("filter", &path),
                    ("startIndex", "18446744073709551615"),
                    ("count", "0"),
                ]),
            );
            let _ = list_groups(&s, &p(&[("filter", &path)]));
        }
    }
}
