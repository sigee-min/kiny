//! Access policy, temporary grants and the request/approval workflow.
//!
//! kiny never creates RBAC objects. The policy maps SCIM groups and approved
//! requests to *Kubernetes group names* that are impersonated on top of the
//! user's own groups; what those groups may do is decided by ordinary
//! RoleBindings.
//!
//! Requests live in the state Secret under their own key, so they share its
//! resourceVersion: an approval and a deactivation can never both win. All
//! checks run inside the write operation, against the state being written,
//! and are repeated on a fresher state after a conflict.

use std::collections::BTreeMap;

use hyper::StatusCode;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::scim::ScimError;
use crate::state::{reserved, ScimStore, User};
use crate::util::{err, Result};

/// A request nobody decided on lapses after this long.
pub const PENDING_TTL: u64 = 24 * 3600;
const MAX_DURATION: u64 = 30 * 24 * 3600;
const MIN_DURATION: u64 = 60;
/// Entries kept per user, so one user can't push others out of the history.
const MAX_PER_USER: usize = 20;
/// Part of the Secret's 1 MiB that is kept for this document.
pub const RESERVED_BYTES: usize = 128 * 1024;
/// New entries fit in this much; the rest is for decisions on open ones.
const MAX_DOC_BYTES: usize = 96 * 1024;
/// Characters, not bytes: a reason in Korean gets as much room as any other.
const MAX_TEXT: usize = 200;

type OpResult = std::result::Result<Value, ScimError>;

// ------------------------------------------------------------------- policy

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    /// Clusters reachable through kiny, at `/clusters/<name>`. Just the one
    /// kiny runs in if there are none.
    #[serde(default)]
    pub clusters: Vec<Cluster>,
    /// SCIM group -> Kubernetes groups its members always get.
    #[serde(default)]
    pub defaults: BTreeMap<String, Vec<String>>,
    /// Roles that can be requested for a limited time.
    #[serde(default)]
    pub roles: BTreeMap<String, Role>,
    /// SCIM groups that may read everything in the dashboard.
    #[serde(default)]
    pub auditors: Vec<String>,
    /// Like auditors, and may also revoke any active grant. They can't
    /// approve: that stays with each role's approvers.
    #[serde(default)]
    pub admins: Vec<String>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Cluster {
    pub name: String,
    /// Address of its apiserver. Absent for the cluster kiny runs in.
    #[serde(default)]
    pub server: Option<String>,
    #[serde(default)]
    pub description: String,
    /// SCIM groups that may connect (everyone if empty). A grant for the
    /// cluster also lets its holder in, for as long as it lasts.
    #[serde(default)]
    pub groups: Vec<String>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Role {
    #[serde(default)]
    pub description: String,
    pub kubernetes_groups: Vec<String>,
    /// SCIM groups that may ask for the role (`*`: every active user).
    pub requesters: Vec<String>,
    /// Clusters the role exists in (`*`: all of them).
    #[serde(default = "everywhere")]
    pub clusters: Vec<String>,
    /// SCIM groups whose members can be *given* the role by an approver or
    /// a holder, besides those who may ask for it themselves.
    #[serde(default)]
    pub recipients: Vec<String>,
    /// A holder may hand the rest of their time over to a colleague.
    #[serde(default)]
    pub transferable: bool,
    /// SCIM groups that may approve it, or give it to someone directly.
    /// Nobody approves their own request or gives the role to themselves.
    #[serde(default)]
    pub approvers: Vec<String>,
    /// Grant at once, without an approver.
    #[serde(default)]
    pub auto_approve: bool,
    #[serde(deserialize_with = "duration")]
    pub max_duration: u64,
}

fn everywhere() -> Vec<String> {
    vec!["*".into()]
}

fn duration<'de, D: serde::Deserializer<'de>>(d: D) -> std::result::Result<u64, D::Error> {
    let s = String::deserialize(d)?;
    parse_duration(&s).ok_or_else(|| serde::de::Error::custom(format!("invalid duration {s:?}")))
}

/// `90s`, `30m`, `4h`, `2d`.
pub fn parse_duration(s: &str) -> Option<u64> {
    let unit = match s.as_bytes().last()? {
        b's' => 1,
        b'm' => 60,
        b'h' => 3600,
        b'd' => 86400,
        _ => return None,
    };
    let n = &s[..s.len() - 1];
    if n.is_empty() || !n.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    n.parse::<u64>().ok()?.checked_mul(unit)
}

/// Safe as a kubeconfig entry, a URL segment and a command-line argument.
pub fn valid_name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 63
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
        && s.as_bytes()[0].is_ascii_alphanumeric()
}

impl Policy {
    pub fn load(path: &str) -> Result<Self> {
        let text = std::fs::read(path).map_err(|e| err(format!("POLICY_PATH {path}: {e}")))?;
        Self::parse(&text).map_err(|e| err(format!("POLICY_PATH {path}: {e}")))
    }

    /// Any mistake is an error: a policy that is only partly understood
    /// must not be applied.
    pub fn parse(text: &[u8]) -> Result<Self> {
        let mut p: Policy = serde_json::from_slice(text)?;
        if p.clusters.is_empty() {
            p.clusters.push(Cluster {
                name: "local".into(),
                server: None,
                description: String::new(),
                groups: vec![],
            });
        }
        if p.clusters.iter().filter(|c| c.server.is_none()).count() > 1 {
            return Err(err(
                "only one cluster, the one kiny runs in, can be without a server",
            ));
        }
        let mut seen = std::collections::BTreeSet::new();
        for c in &p.clusters {
            if !valid_name(&c.name) || !seen.insert(&c.name) {
                return Err(err(format!(
                    "cluster name {:?}: invalid or used twice",
                    c.name
                )));
            }
            let Some(server) = &c.server else { continue };
            let u: hyper::Uri = server
                .parse()
                .map_err(|e| err(format!("cluster {}: server: {e}", c.name)))?;
            if u.scheme_str() != Some("https") || u.host().is_none() {
                return Err(err(format!("cluster {}: server must be https://", c.name)));
            }
        }
        for (name, r) in &p.roles {
            let bad = |m: &str| Err(err(format!("role {name}: {m}")));
            if !valid_name(name) {
                return bad("invalid name");
            }
            if r.kubernetes_groups.is_empty() || r.requesters.is_empty() {
                return bad("kubernetes_groups and requesters must not be empty");
            }
            if r.auto_approve != r.approvers.is_empty() {
                return bad("set either approvers or auto_approve");
            }
            // `*` is only meaningful for requesters; as an approver it
            // would let any colleague approve.
            if r.approvers.iter().any(|a| a == "*") {
                return bad("approvers must name groups");
            }
            if !(MIN_DURATION..=MAX_DURATION).contains(&r.max_duration) {
                return bad("max_duration must be between 1m and 30d");
            }
            let known = |n: &String| n == "*" || p.clusters.iter().any(|c| c.name == *n);
            if r.clusters.is_empty() || !r.clusters.iter().all(known) {
                return bad("clusters must name clusters of this policy");
            }
        }
        let granted = p.roles.values().flat_map(|r| &r.kubernetes_groups);
        for g in p.defaults.values().flatten().chain(granted) {
            if g.is_empty() || reserved(g) || g.chars().any(char::is_control) {
                return Err(err(format!("kubernetes group {g:?} is not allowed")));
            }
        }
        Ok(p)
    }

    /// Names of the clusters a role exists in, in the policy's order.
    pub fn clusters_of<'a>(&'a self, role: &'a Role) -> impl Iterator<Item = &'a str> + 'a {
        let all = self.clusters.iter().map(|c| c.name.as_str());
        all.filter(|n| role.clusters.iter().any(|c| c == "*" || c == n))
    }
}

// ----------------------------------------------------------------- requests

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Status {
    Pending,
    Approved,
    Denied,
    Cancelled,
    Revoked,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccessRequest {
    pub id: String,
    /// SCIM id: a re-created user with the same name inherits nothing.
    pub user_id: String,
    pub user: String,
    pub role: String,
    pub clusters: Vec<String>,
    pub reason: String,
    pub duration: u64,
    pub created_at: u64,
    pub status: Status,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approved_by: Option<String>,
    /// Their SCIM id: a name can change.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approver_id: Option<String>,
    /// Who gave the role to the user, when it wasn't asked for.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub given_by: Option<String>,
    /// Set on approval.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<u64>,
    /// Who made the latest status change, when, and why.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub changed_by: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub changed_at: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub comment: Option<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccessDoc {
    /// Oldest first.
    pub requests: Vec<AccessRequest>,
}

impl AccessRequest {
    pub fn is_pending(&self, now: u64) -> bool {
        self.status == Status::Pending && now < self.created_at.saturating_add(PENDING_TTL)
    }

    pub fn is_granted(&self, now: u64) -> bool {
        self.status == Status::Approved && self.expires_at.is_some_and(|e| now < e)
    }

    fn open(&self, now: u64) -> bool {
        self.is_pending(now) || self.is_granted(now)
    }

    fn change(&mut self, status: Status, by: &str, comment: Option<String>, now: u64) {
        self.status = status;
        self.changed_by = Some(by.to_owned());
        self.changed_at = Some(now);
        self.comment = comment;
    }

    pub fn to_json(&self, now: u64) -> Value {
        let mut v = json!(self);
        if !self.open(now) && matches!(self.status, Status::Pending | Status::Approved) {
            v["status"] = json!("expired");
        }
        v
    }
}

impl ScimStore {
    pub fn in_group(&self, user_id: &str, names: &[String]) -> bool {
        self.groups
            .values()
            .any(|g| names.iter().any(|n| **n == *g.display_name) && g.members.contains(user_id))
    }
}

/// May this user hold the role right now? Checked when a role is requested,
/// when it is approved and whenever grants are turned into headers.
pub fn eligible(store: &ScimStore, role: &Role, user_id: &str, given: bool) -> bool {
    let among = |names: &[String]| names.iter().any(|r| r == "*") || store.in_group(user_id, names);
    store.users.get(user_id).is_some_and(|u| u.active)
        && (among(&role.requesters) || given && among(&role.recipients))
}

impl AccessRequest {
    /// Is the user still someone who may hold this?
    pub fn holds(&self, store: &ScimStore, role: &Role) -> bool {
        eligible(store, role, &self.user_id, self.given_by.is_some())
    }
}

fn forbidden(detail: &str) -> ScimError {
    ScimError {
        status: StatusCode::FORBIDDEN,
        scim_type: None,
        detail: detail.to_owned(),
    }
}

fn conflict(detail: &str) -> ScimError {
    ScimError {
        status: StatusCode::CONFLICT,
        scim_type: None,
        detail: detail.to_owned(),
    }
}

fn bad(detail: &str) -> ScimError {
    ScimError::bad("invalidValue", detail)
}

fn actor<'a>(store: &'a ScimStore, user_id: &str) -> std::result::Result<&'a User, ScimError> {
    store
        .users
        .get(user_id)
        .filter(|u| u.active)
        .map(|u| &**u)
        .ok_or_else(|| forbidden("user is not provisioned or is deactivated"))
}

/// Free text that ends up in logs and in an approver's terminal.
fn text(v: Option<&Value>, what: &str) -> std::result::Result<Option<String>, ScimError> {
    match v {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => {
            let s = s.trim();
            if s.chars().count() > MAX_TEXT || s.chars().any(unprintable) {
                return Err(bad(&format!(
                    "{what} must be at most {MAX_TEXT} characters on one line"
                )));
            }
            Ok((!s.is_empty()).then(|| s.to_owned()))
        }
        _ => Err(bad(&format!("{what} must be a string"))),
    }
}

/// Control characters and the bidirectional overrides that can make text
/// read differently from what it says.
pub fn unprintable(c: char) -> bool {
    c.is_control()
        || matches!(c, '\u{2028}' | '\u{2029}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
}

/// The parts of a request or gift that are checked against the role.
struct Terms {
    clusters: Vec<String>,
    duration: u64,
    reason: String,
}

fn terms(policy: &Policy, role: &Role, body: &Value) -> std::result::Result<Terms, ScimError> {
    let names: Vec<&str> = policy.clusters_of(role).collect();
    let clusters = match body.get("clusters") {
        None | Some(Value::Null) if names.len() == 1 => {
            names.iter().map(|n| n.to_string()).collect()
        }
        Some(Value::Array(a)) if !a.is_empty() => {
            let known = |v: &Value| v.as_str().is_some_and(|s| s == "*" || names.contains(&s));
            if let Some(v) = a.iter().find(|v| !known(v)) {
                return Err(bad(&format!("the role does not exist in cluster {v}")));
            }
            // `*` is written out: a cluster added later isn't included.
            let picked = names
                .iter()
                .filter(|n| a.iter().any(|v| v == "*" || v == *n));
            picked.map(|n| n.to_string()).collect()
        }
        _ => return Err(bad(&format!("choose clusters: {}", names.join(", ")))),
    };
    let duration = match body.get("duration") {
        None | Some(Value::Null) => role.max_duration,
        Some(v) => v
            .as_str()
            .and_then(parse_duration)
            .ok_or_else(|| bad("duration must look like 30m, 4h or 1d"))?,
    };
    if !(MIN_DURATION..=role.max_duration).contains(&duration) {
        return Err(bad(&format!(
            "duration must be between {MIN_DURATION}s and {}s for this role",
            role.max_duration
        )));
    }
    let reason = text(body.get("reason"), "reason")?.ok_or_else(|| bad("reason is required"))?;
    Ok(Terms {
        clusters,
        duration,
        reason,
    })
}

/// Add an entry, unless the user has too many open ones already.
fn add(store: &mut ScimStore, r: AccessRequest, now: u64) -> OpResult {
    let mine = |o: &&AccessRequest| o.user_id == r.user_id && o.open(now);
    if store.access.requests.iter().filter(mine).count() >= MAX_PER_USER / 2 {
        return Err(conflict("too many open requests and grants for this user"));
    }
    let out = r.to_json(now);
    let uid = r.user_id.clone();
    let mut doc = store.access.clone();
    let d = std::sync::Arc::make_mut(&mut doc);
    d.requests.push(r);
    prune(d, &uid, now)?;
    store.access = doc;
    Ok(out)
}

/// `{"role": "...", "clusters": ["..."], "duration": "2h", "reason": "..."}`
pub fn create(
    store: &mut ScimStore,
    policy: &Policy,
    user_id: &str,
    body: &Value,
    id: &str,
    now: u64,
) -> OpResult {
    let user = actor(store, user_id)?.user_name.to_string();
    let name = body.get("role").and_then(Value::as_str).unwrap_or_default();
    // Same answer for "unknown" and "not for you".
    let role = policy
        .roles
        .get(name)
        .filter(|r| eligible(store, r, user_id, false))
        .ok_or_else(|| forbidden("no such role, or you may not request it"))?;
    let t = terms(policy, role, body)?;
    // A second request while a grant is running is how it gets extended.
    let same = |r: &&AccessRequest| {
        r.user_id == user_id
            && r.role == name
            && r.is_pending(now)
            && r.clusters.iter().any(|c| t.clusters.contains(c))
    };
    if store.access.requests.iter().any(|r| same(&r)) {
        return Err(conflict("you already have a pending request for this role"));
    }
    let mut r = AccessRequest {
        id: id.to_owned(),
        user_id: user_id.to_owned(),
        user,
        role: name.to_owned(),
        clusters: t.clusters,
        reason: t.reason,
        duration: t.duration,
        created_at: now,
        status: Status::Pending,
        approved_by: None,
        approver_id: None,
        given_by: None,
        expires_at: None,
        changed_by: None,
        changed_at: None,
        comment: None,
    };
    if role.auto_approve {
        r.change(Status::Approved, "policy", None, now);
        r.approved_by = Some("policy".into());
        r.expires_at = Some(now + t.duration);
    }
    add(store, r, now)
}

/// Who a role is to go to. Says the same for "unknown" and "not allowed".
fn recipient<'a>(
    store: &'a ScimStore,
    role: &Role,
    giver: &str,
    name: Option<&Value>,
) -> std::result::Result<&'a User, ScimError> {
    let u = name
        .and_then(Value::as_str)
        .and_then(|n| store.user_by_name(n))
        .filter(|u| eligible(store, role, &u.id, true))
        .ok_or_else(|| bad("no such user, or the policy doesn't let them have this role"))?;
    if *u.id == *giver {
        return Err(forbidden("you can't give a role to yourself"));
    }
    Ok(u)
}

/// May `giver` pass this role on: as an approver, or as someone who holds it
/// and may hand it over?
fn may_pass_on(store: &ScimStore, role: (&str, &Role), giver: &str, now: u64) -> bool {
    let holding = |r: &AccessRequest| r.user_id == giver && r.role == role.0 && r.is_granted(now);
    store.in_group(giver, &role.1.approvers)
        || role.1.transferable && store.access.requests.iter().any(holding)
}

/// People the caller could give a role to, by a part of their name.
pub fn people<'a>(
    store: &'a ScimStore,
    policy: &Policy,
    giver: &str,
    role: &str,
    query: &str,
    now: u64,
) -> std::result::Result<Vec<&'a User>, ScimError> {
    let r = policy
        .roles
        .get(role)
        .filter(|r| may_pass_on(store, (role, r), giver, now))
        .ok_or_else(|| forbidden("no such role, or it isn't yours to give"))?;
    let names: Vec<&String> = r.requesters.iter().chain(&r.recipients).collect();
    let groups = store.groups.values();
    let among: std::collections::HashSet<&str> = groups
        .filter(|g| names.iter().any(|n| ***n == *g.display_name))
        .flat_map(|g| g.members.iter().map(|m| &**m))
        .collect();
    let all = names.iter().any(|n| *n == "*");
    let query = query.to_lowercase();
    let hit = |s: &str| s.to_lowercase().contains(&query);
    let mut found: Vec<&User> = store
        .users
        .values()
        .map(|u| &**u)
        .filter(|u| u.active && *u.id != *giver && (all || among.contains(&*u.id)))
        .filter(|u| hit(&u.user_name) || u.display_name.as_ref().is_some_and(|d| hit(d)))
        .collect();
    found.sort_unstable_by(|a, b| a.user_name.cmp(&b.user_name));
    found.truncate(8);
    Ok(found)
}

/// An approver gives a role to someone who didn't ask, effective at once:
/// `{"user": "...", "role": "...", "clusters": [...], "duration", "reason"}`.
/// As with an approval, two people are involved.
pub fn give(
    store: &mut ScimStore,
    policy: &Policy,
    user_id: &str,
    body: &Value,
    id: &str,
    now: u64,
) -> OpResult {
    let who = actor(store, user_id)?.user_name.to_string();
    let name = body.get("role").and_then(Value::as_str).unwrap_or_default();
    let role = policy
        .roles
        .get(name)
        .filter(|r| store.in_group(user_id, &r.approvers))
        .ok_or_else(|| forbidden("no such role, or you are not an approver for it"))?;
    let t = terms(policy, role, body)?;
    let to = recipient(store, role, user_id, body.get("user"))?;
    let r = AccessRequest {
        id: id.to_owned(),
        user_id: to.id.to_string(),
        user: to.user_name.to_string(),
        role: name.to_owned(),
        clusters: t.clusters,
        reason: t.reason,
        duration: t.duration,
        created_at: now,
        status: Status::Approved,
        approved_by: Some(who.clone()),
        approver_id: Some(user_id.to_owned()),
        given_by: Some(who.clone()),
        expires_at: Some(now + t.duration),
        changed_by: Some(who),
        changed_at: Some(now),
        comment: None,
    };
    add(store, r, now)
}

/// The holder passes a grant on: `{"user": "..."}`. The colleague gets
/// exactly what is left of it, and the holder loses it in the same write.
pub fn handover(
    store: &mut ScimStore,
    policy: &Policy,
    user_id: &str,
    id: &str,
    body: &Value,
    new_id: &str,
    now: u64,
) -> OpResult {
    let who = actor(store, user_id)?.user_name.to_string();
    let own = |r: &AccessRequest| r.id == id && r.user_id == user_id;
    let pos = store.access.requests.iter().position(own);
    let pos = pos.ok_or_else(|| ScimError::not_found("no such grant of yours"))?;
    let old = &store.access.requests[pos];
    let role = policy
        .roles
        .get(&old.role)
        .filter(|r| r.transferable)
        .ok_or_else(|| forbidden("this role can't be handed over"))?;
    let end = match old.expires_at {
        Some(e) if old.is_granted(now) && old.holds(store, role) => e,
        _ => return Err(conflict("the grant is not active")),
    };
    let to = recipient(store, role, user_id, body.get("user"))?;
    // Otherwise an approval could come back to whoever made it.
    if old.approver_id.as_deref() == Some(&*to.id) {
        return Err(forbidden("that person approved this grant"));
    }
    let new = AccessRequest {
        id: new_id.to_owned(),
        user_id: to.id.to_string(),
        user: to.user_name.to_string(),
        duration: end - now,
        created_at: now,
        given_by: Some(who.clone()),
        changed_by: Some(who.clone()),
        changed_at: Some(now),
        comment: text(body.get("comment"), "comment")?,
        ..old.clone()
    };
    let note = format!("handed over to {}", new.user);
    // Work on a copy: an error must leave the store as it was.
    let mut next = store.clone();
    std::sync::Arc::make_mut(&mut next.access).requests[pos].change(
        Status::Revoked,
        &who,
        Some(note),
        now,
    );
    let out = add(&mut next, new, now)?;
    *store = next;
    Ok(out)
}

/// Drop the oldest finished entries. Open ones are never dropped.
fn prune(d: &mut AccessDoc, user_id: &str, now: u64) -> std::result::Result<(), ScimError> {
    let mut extra = d
        .requests
        .iter()
        .filter(|r| r.user_id == user_id)
        .count()
        .saturating_sub(MAX_PER_USER);
    d.requests.retain(|r| {
        let drop = extra > 0 && r.user_id == user_id && !r.open(now);
        extra -= usize::from(drop);
        !drop
    });
    if trim(d, now) > MAX_DOC_BYTES {
        return Err(ScimError::unavailable("too many open access requests"));
    }
    Ok(())
}

/// Drop the oldest finished entries beyond the size limit.
fn trim(d: &mut AccessDoc, now: u64) -> usize {
    let size = |r: &AccessRequest| serde_json::to_vec(r).map_or(0, |v| v.len() + 1);
    let mut total: usize = d.requests.iter().map(size).sum();
    d.requests.retain(|r| {
        let drop = total > MAX_DOC_BYTES && !r.open(now);
        if drop {
            total -= size(r);
        }
        !drop
    });
    total
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Action {
    Approve,
    Deny,
    Cancel,
    Revoke,
}

impl Action {
    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "approve" => Action::Approve,
            "deny" => Action::Deny,
            "cancel" => Action::Cancel,
            "revoke" => Action::Revoke,
            _ => return None,
        })
    }
}

pub fn can_see(store: &ScimStore, policy: &Policy, r: &AccessRequest, user_id: &str) -> bool {
    r.user_id == user_id
        || store.in_group(user_id, &policy.auditors)
        || store.in_group(user_id, &policy.admins)
        || policy
            .roles
            .get(&r.role)
            .is_some_and(|role| store.in_group(user_id, &role.approvers))
}

/// Actions this user could take on a request now (what the dashboard
/// offers; `act` decides).
pub fn allowed(
    store: &ScimStore,
    policy: &Policy,
    r: &AccessRequest,
    user_id: &str,
    now: u64,
) -> Vec<&'static str> {
    let own = r.user_id == user_id;
    let role = policy.roles.get(&r.role);
    let approver = !own && role.is_some_and(|role| store.in_group(user_id, &role.approvers));
    if r.is_pending(now) && own {
        vec!["cancel"]
    } else if r.is_pending(now) && approver {
        vec!["approve", "deny"]
    } else if r.is_granted(now) && own && role.is_some_and(|r| r.transferable) {
        vec!["handover", "revoke"]
    } else if r.is_granted(now) && (own || approver || store.in_group(user_id, &policy.admins)) {
        vec!["revoke"]
    } else {
        vec![]
    }
}

pub fn act(
    store: &mut ScimStore,
    policy: &Policy,
    user_id: &str,
    id: &str,
    action: Action,
    body: &Value,
    now: u64,
) -> OpResult {
    let who = actor(store, user_id)?.user_name.to_string();
    let comment = text(body.get("comment"), "comment")?;
    let pos = store
        .access
        .requests
        .iter()
        .position(|r| r.id == id && can_see(store, policy, r, user_id))
        .ok_or_else(|| ScimError::not_found("no such request"))?;
    let r = &store.access.requests[pos];
    let role = policy.roles.get(&r.role);
    let own = r.user_id == user_id;
    let approver = !own && role.is_some_and(|role| store.in_group(user_id, &role.approvers));
    let status = match action {
        Action::Approve | Action::Deny => {
            if own {
                return Err(forbidden("you can't decide on your own request"));
            }
            if !approver {
                return Err(forbidden("you are not an approver for this role"));
            }
            if !r.is_pending(now) {
                return Err(conflict("the request is no longer pending"));
            }
            if action == Action::Deny {
                Status::Denied
            } else {
                let role = role.expect("approver implies role");
                if !r.holds(store, role) {
                    return Err(conflict("the requester is no longer eligible"));
                }
                // The policy may have been tightened since the request.
                if r.duration > role.max_duration {
                    return Err(conflict("the request exceeds the role's max_duration"));
                }
                let there = |c: &String| policy.clusters_of(role).any(|n| n == c);
                if !r.clusters.iter().all(there) {
                    return Err(conflict(
                        "the role no longer exists in every cluster asked for",
                    ));
                }
                Status::Approved
            }
        }
        Action::Cancel if !own => return Err(forbidden("only the requester can cancel")),
        Action::Cancel if !r.is_pending(now) => {
            return Err(conflict("the request is no longer pending"))
        }
        Action::Cancel => Status::Cancelled,
        Action::Revoke if !own && !approver && !store.in_group(user_id, &policy.admins) => {
            return Err(forbidden("you are not an approver for this role"))
        }
        Action::Revoke if !r.is_granted(now) => return Err(conflict("the grant is not active")),
        Action::Revoke => Status::Revoked,
    };
    let doc = std::sync::Arc::make_mut(&mut store.access);
    // Before the change, so that the entry itself (still open) stays.
    trim(doc, now);
    let r = doc.requests.iter_mut().find(|r| r.id == id);
    let r = r.expect("open entries are kept");
    r.change(status, &who, comment, now);
    if status == Status::Approved {
        r.approved_by = Some(who);
        r.approver_id = Some(user_id.to_owned());
        r.expires_at = Some(now + r.duration);
    }
    Ok(r.to_json(now))
}

/// Close requests whose user was deactivated, deleted or lost eligibility.
/// Runs with every write, so it lands in the same commit as the SCIM change
/// that caused it, and re-activating a user does not bring a grant back.
pub fn settle(store: &mut ScimStore, policy: &Policy, now: u64) {
    let holds = |r: &AccessRequest| {
        let role = policy.roles.get(&r.role);
        role.is_some_and(|role| r.holds(store, role))
    };
    let all = store.access.requests.iter();
    let lost: Vec<String> = all
        .filter(|r| r.open(now) && !holds(r))
        .map(|r| r.id.clone())
        .collect();
    if lost.is_empty() {
        return;
    }
    let doc = std::sync::Arc::make_mut(&mut store.access);
    // Before the changes, so that each of them is still seen by `changes`.
    trim(doc, now);
    for r in doc.requests.iter_mut().filter(|r| lost.contains(&r.id)) {
        let status = match r.status {
            Status::Approved => Status::Revoked,
            _ => Status::Cancelled,
        };
        let why = "user deactivated or no longer eligible".to_owned();
        r.change(status, "kiny", Some(why), now);
    }
}

/// Requests that are new or changed status between two states.
pub fn changes<'a>(
    old: &'a ScimStore,
    new: &'a ScimStore,
) -> impl Iterator<Item = &'a AccessRequest> {
    let same = std::sync::Arc::ptr_eq(&old.access, &new.access);
    new.access.requests.iter().filter(move |r| {
        !same
            && !old
                .access
                .requests
                .iter()
                .any(|o| o.id == r.id && o.status == r.status)
    })
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use crate::state::{IdentityCfg, StateSnapshot};

    const NOW: u64 = 1_000_000;

    pub fn policy() -> Policy {
        Policy::parse(
            br#"{
              "defaults": {"dev": ["kiny:view"], "sre": ["kiny:view", "kiny:edit"]},
              "auditors": ["audit"],
              "admins": ["boss"],
              "clusters": [{"name": "dev"}, {"name": "prod", "server": "https://p", "groups": ["sre"]}],
              "roles": {
                "admin": {"kubernetes_groups": ["kiny:admin"], "requesters": ["dev", "sre"],
                          "approvers": ["sre"], "max_duration": "4h"},
                "oncall": {"kubernetes_groups": ["kiny:oncall"], "requesters": ["dev"],
                           "recipients": ["sre", "audit"], "approvers": ["sre"],
                           "transferable": true, "clusters": ["prod"], "max_duration": "4h"},
                "debug": {"kubernetes_groups": ["kiny:debug"], "requesters": ["*"],
                          "auto_approve": true, "max_duration": "30m"}
              }}"#,
        )
        .unwrap()
    }

    /// dev: ann, dan; sre: sam, sue; audit: aud; boss: max; none: bob.
    pub fn store() -> ScimStore {
        let mut s = ScimStore::default();
        for u in ["ann", "dan", "sam", "sue", "aud", "max", "bob"] {
            crate::scim::create_user(&mut s, &json!({"userName": format!("{u}@x.com")}), u)
                .unwrap();
        }
        for (g, m) in [
            ("dev", "ann dan"),
            ("sre", "sam sue"),
            ("audit", "aud"),
            ("boss", "max"),
        ] {
            let members: Vec<_> = m.split(' ').map(|m| json!({ "value": m })).collect();
            crate::scim::create_group(&mut s, &json!({"displayName": g, "members": members}), g)
                .unwrap();
        }
        s
    }

    fn ask(s: &mut ScimStore, who: &str, role: &str, id: &str, now: u64) -> OpResult {
        let b = json!({"role": role, "clusters": ["*"], "duration": "30m", "reason": "incident"});
        create(s, &policy(), who, &b, id, now)
    }

    fn doit(s: &mut ScimStore, who: &str, id: &str, a: Action, now: u64) -> OpResult {
        act(s, &policy(), who, id, a, &Value::Null, now)
    }

    fn groups(s: &ScimStore, who: &str, now: u64) -> Vec<String> {
        groups_in(s, who, "dev", now)
    }

    fn snap(s: &ScimStore, now: u64) -> StateSnapshot {
        let id = IdentityCfg {
            policy: policy(),
            ..Default::default()
        };
        StateSnapshot::build_at(None, s.clone(), "1".into(), &id, now)
    }

    fn groups_in(s: &ScimStore, who: &str, cluster: &str, now: u64) -> Vec<String> {
        let snap = snap(s, now);
        let a = snap.lookup(&format!("{who}@x.com")).unwrap();
        a.group_headers
            .iter()
            .chain(&snap.granted_groups(a, cluster))
            .map(|h| h.to_str().unwrap().to_owned())
            .collect()
    }

    fn pass(role: &str, to: &str, clusters: Value) -> Value {
        json!({"user": format!("{to}@X.com"), "role": role, "clusters": clusters,
               "duration": "1h", "reason": "incident"})
    }

    #[test]
    fn a_grant_counts_only_in_its_clusters() {
        let mut s = store();
        let mut b = json!({"role": "admin", "duration": "1h", "reason": "x"});
        // Two clusters are possible, so one must be named.
        assert_eq!(code(create(&mut s, &policy(), "ann", &b, "r", NOW)), 400);
        for wrong in [json!([]), json!(["nope"]), json!("prod"), json!([1])] {
            b["clusters"] = wrong;
            assert_eq!(code(create(&mut s, &policy(), "ann", &b, "r", NOW)), 400);
        }
        let p = policy();
        let prod = &p.clusters[1];
        assert!(!snap(&s, NOW).may_enter("ann", prod));
        b["clusters"] = json!(["prod"]);
        create(&mut s, &p, "ann", &b, "r1", NOW).unwrap();
        // Waiting for prod doesn't stop her from asking for dev.
        b["clusters"] = json!(["dev"]);
        create(&mut s, &p, "ann", &b, "r2", NOW).unwrap();
        assert!(!snap(&s, NOW).may_enter("ann", prod));
        doit(&mut s, "sam", "r1", Action::Approve, NOW).unwrap();
        assert!(snap(&s, NOW).may_enter("ann", prod));
        assert_eq!(groups_in(&s, "ann", "dev", NOW), ["dev", "kiny:view"]);
        let with = ["dev", "kiny:view", "kiny:admin"];
        assert_eq!(groups_in(&s, "ann", "prod", NOW), with);
        assert!(!snap(&s, NOW + 3600).may_enter("ann", prod));
    }

    #[test]
    fn an_extension_keeps_sessions_alive() {
        use crate::state::ended_grants;
        let mut s = store();
        ask(&mut s, "ann", "admin", "r1", NOW).unwrap();
        doit(&mut s, "sam", "r1", Action::Approve, NOW).unwrap();
        let mut b = pass("admin", "ann", json!(["prod"]));
        b["duration"] = json!("2h");
        create(&mut s, &policy(), "ann", &b, "r2", NOW + 60).unwrap();
        doit(&mut s, "sue", "r2", Action::Approve, NOW + 60).unwrap();
        let ended = ended_grants(&snap(&s, NOW + 1799), &snap(&s, NOW + 1800));
        assert_eq!(ended, [("ann".into(), "dev".into())]);
    }

    #[test]
    fn approvers_give_roles_to_others_at_once() {
        let mut s = store();
        let p = policy();
        let before = s.clone();
        let all = json!(["*"]);
        for (who, role, to, want) in [
            ("ann", "admin", "dan", 403),   // not an approver
            ("max", "admin", "dan", 403),   // neither is an administrator
            ("sam", "admin", "sam", 403),   // not to themselves
            ("sam", "admin", "bob", 400),   // may not have it
            ("sam", "admin", "ghost", 400), // nobody
            ("sam", "debug", "bob", 403),   // has no approvers
            ("sam", "nope", "bob", 403),
        ] {
            let r = give(&mut s, &p, who, &pass(role, to, all.clone()), "g", NOW);
            assert_eq!(code(r), want, "{who} {role} {to}");
        }
        assert_eq!(s, before);
        let v = give(&mut s, &p, "sam", &pass("admin", "ann", all), "g1", NOW).unwrap();
        assert_eq!(v["expires_at"], NOW + 3600);
        assert_eq!(
            (&v["given_by"], &v["approved_by"]),
            (&json!("sam@x.com"), &json!("sam@x.com"))
        );
        for c in ["dev", "prod"] {
            assert!(groups_in(&s, "ann", c, NOW).contains(&"kiny:admin".into()));
        }
        // `recipients` may be given a role they can't ask for.
        let b = pass("oncall", "aud", Value::Null);
        assert_eq!(code(create(&mut s, &p, "aud", &b, "x", NOW)), 403);
        give(&mut s, &p, "sam", &b, "g2", NOW).unwrap();
        assert_eq!(groups_in(&s, "aud", "prod", NOW), ["audit", "kiny:oncall"]);
        assert_eq!(groups_in(&s, "aud", "dev", NOW), ["audit"]);
        // It ends like any other when they leave the group.
        crate::scim::delete_group(&mut s, "audit").unwrap();
        settle(&mut s, &p, NOW);
        assert_eq!(s.access.requests[1].status, Status::Revoked);
    }

    #[test]
    fn handover_moves_what_is_left() {
        let mut s = store();
        let p = policy();
        let to = |who: &str| json!({"user": format!("{who}@x.com")});
        ask(&mut s, "ann", "oncall", "r1", NOW).unwrap();
        assert_eq!(
            code(handover(&mut s, &p, "ann", "r1", &to("dan"), "n", NOW)),
            409
        );
        doit(&mut s, "sam", "r1", Action::Approve, NOW).unwrap();
        ask(&mut s, "dan", "admin", "r2", NOW).unwrap();
        doit(&mut s, "sam", "r2", Action::Approve, NOW).unwrap();
        let before = s.clone();
        for (who, id, whom, want) in [
            ("dan", "r1", "sue", 404), // not theirs
            ("sue", "r1", "dan", 404),
            ("ann", "r1", "bob", 400), // may not have it
            ("ann", "r1", "ann", 403),
            ("ann", "r1", "sam", 403), // approved it
            ("dan", "r2", "ann", 403), // the role doesn't allow it
        ] {
            let r = handover(&mut s, &p, who, id, &to(whom), "n", NOW + 600);
            assert_eq!(code(r), want, "{who} {id} {whom}");
        }
        assert_eq!(
            code(handover(
                &mut s,
                &p,
                "ann",
                "r1",
                &to("dan"),
                "n",
                NOW + 1800
            )),
            409
        );
        assert_eq!(s, before);
        let v = handover(&mut s, &p, "ann", "r1", &to("dan"), "n", NOW + 600).unwrap();
        assert_eq!(
            (&v["expires_at"], &v["duration"]),
            (&json!(NOW + 1800), &json!(1200))
        );
        assert_eq!(
            (&v["approved_by"], &v["given_by"]),
            (&json!("sam@x.com"), &json!("ann@x.com"))
        );
        let has =
            |s: &ScimStore, w| groups_in(s, w, "prod", NOW + 600).contains(&"kiny:oncall".into());
        assert!(!has(&s, "ann") && has(&s, "dan"));
        // Two log entries: one person lost it, another got it.
        let log: Vec<_> = changes(&before, &s)
            .map(|r| (r.user.as_str(), r.status))
            .collect();
        assert_eq!(
            log,
            [
                ("ann@x.com", Status::Revoked),
                ("dan@x.com", Status::Approved)
            ]
        );
    }

    #[test]
    fn a_renamed_approver_is_still_the_approver() {
        let (mut s, p) = (store(), policy());
        ask(&mut s, "ann", "oncall", "r1", NOW).unwrap();
        doit(&mut s, "sam", "r1", Action::Approve, NOW).unwrap();
        crate::scim::replace_user(&mut s, "sam", &json!({"userName": "samuel@x.com"})).unwrap();
        let to = json!({"user": "samuel@x.com"});
        assert_eq!(code(handover(&mut s, &p, "ann", "r1", &to, "n", NOW)), 403);
    }

    #[test]
    fn the_document_stays_within_its_part_of_the_secret() {
        let (mut s, p) = (store(), policy());
        let long = "\u{d55c}".repeat(MAX_TEXT);
        let b = json!({"role": "debug", "clusters": ["*"], "reason": long});
        let (mut full, mut n) = (0, 0);
        for u in 0..200 {
            if full > 0 {
                break;
            }
            let u = format!("user{u}");
            let name = json!({ "userName": format!("{u}@x.com") });
            crate::scim::create_user(&mut s, &name, &u).unwrap();
            for _ in 0..MAX_PER_USER / 2 {
                n += 1;
                let r = create(&mut s, &p, &u, &b, &format!("r{n}"), NOW);
                full += usize::from(r.is_err());
            }
        }
        let size = |s: &ScimStore| serde_json::to_vec(&*s.access).unwrap().len();
        assert!(full > 0 && size(&s) < MAX_DOC_BYTES + 100);
        // Every grant ends in one write, and each is still reported.
        let (before, open) = (s.clone(), s.access.requests.len());
        for u in s.users.values_mut() {
            std::sync::Arc::make_mut(u).active = false;
        }
        settle(&mut s, &p, NOW);
        assert_eq!(changes(&before, &s).count(), open);
        assert!(size(&s) < RESERVED_BYTES, "{}", size(&s));
    }

    #[test]
    fn only_those_who_can_pass_a_role_on_may_search() {
        let mut s = store();
        let p = policy();
        let find = |s: &ScimStore, who: &str, role: &str, q: &str| {
            let v = people(s, &p, who, role, q, NOW);
            v.map(|v| v.iter().map(|u| u.id.to_string()).collect::<Vec<_>>())
                .map_err(|e| e.status.as_u16())
        };
        assert_eq!(find(&s, "sam", "admin", "").unwrap(), ["ann", "dan", "sue"]);
        assert_eq!(find(&s, "sam", "oncall", "AUD").unwrap(), ["aud"]);
        assert_eq!(find(&s, "ann", "oncall", ""), Err(403));
        assert_eq!(find(&s, "bob", "debug", ""), Err(403));
        assert_eq!(find(&s, "max", "admin", ""), Err(403));
        ask(&mut s, "ann", "oncall", "r1", NOW).unwrap();
        assert_eq!(find(&s, "ann", "oncall", ""), Err(403));
        doit(&mut s, "sam", "r1", Action::Approve, NOW).unwrap();
        assert_eq!(
            find(&s, "ann", "oncall", "").unwrap(),
            ["aud", "dan", "sam", "sue"]
        );
    }

    fn code(r: OpResult) -> u16 {
        r.unwrap_err().status.as_u16()
    }

    #[test]
    fn grant_lives_from_approval_to_expiry() {
        let mut s = store();
        assert_eq!(groups(&s, "ann", NOW), ["dev", "kiny:view"]);
        ask(&mut s, "ann", "admin", "r1", NOW).unwrap();
        assert_eq!(groups(&s, "ann", NOW), ["dev", "kiny:view"]);
        let later = NOW + 600;
        let v = doit(&mut s, "sam", "r1", Action::Approve, later).unwrap();
        assert_eq!(v["expires_at"], later + 1800);
        assert_eq!(v["approved_by"], "sam@x.com");
        let with = ["dev", "kiny:view", "kiny:admin"];
        assert_eq!(groups(&s, "ann", later), with);
        assert_eq!(groups(&s, "ann", later + 1799), with);
        assert_eq!(groups(&s, "ann", later + 1800), ["dev", "kiny:view"]);
        // Nobody else gained anything.
        assert_eq!(groups(&s, "dan", later), ["dev", "kiny:view"]);
    }

    #[test]
    fn a_scim_group_can_not_pose_as_a_policy_group() {
        let mut s = store();
        let g = json!({"displayName": "kiny:admin", "members": [{"value": "ann"}]});
        crate::scim::create_group(&mut s, &g, "g9").unwrap();
        assert_eq!(groups(&s, "ann", NOW), ["dev", "kiny:view"]);
    }

    #[test]
    fn who_may_decide() {
        let mut s = store();
        ask(&mut s, "sam", "admin", "r1", NOW).unwrap();
        for a in [Action::Approve, Action::Deny] {
            assert_eq!(code(doit(&mut s, "sam", "r1", a, NOW)), 403); // own
            assert_eq!(code(doit(&mut s, "ann", "r1", a, NOW)), 404); // can't see it
            assert_eq!(code(doit(&mut s, "aud", "r1", a, NOW)), 403); // may only read
            assert_eq!(code(doit(&mut s, "sue", "nope", a, NOW)), 404);
        }
        assert_eq!(code(doit(&mut s, "sue", "r1", Action::Cancel, NOW)), 403);
        doit(&mut s, "sue", "r1", Action::Deny, NOW).unwrap();
        assert_eq!(code(doit(&mut s, "sue", "r1", Action::Approve, NOW)), 409);
        assert_eq!(groups(&s, "sam", NOW), ["sre", "kiny:view", "kiny:edit"]);
    }

    #[test]
    fn deactivated_approver_or_requester_is_refused() {
        let mut s = store();
        ask(&mut s, "ann", "admin", "r1", NOW).unwrap();
        let off = json!({"Operations": [{"op": "replace", "path": "active", "value": false}]});
        crate::scim::patch_user(&mut s, "sam", &off).unwrap();
        assert_eq!(code(doit(&mut s, "sam", "r1", Action::Approve, NOW)), 403);
        crate::scim::patch_user(&mut s, "ann", &off).unwrap();
        assert_eq!(code(doit(&mut s, "sue", "r1", Action::Approve, NOW)), 409);
        assert_eq!(code(ask(&mut s, "ann", "debug", "r2", NOW)), 403);
    }

    #[test]
    fn request_validation() {
        let mut s = store();
        let before = s.clone();
        assert_eq!(code(ask(&mut s, "bob", "admin", "r", NOW)), 403);
        assert_eq!(code(ask(&mut s, "ann", "nope", "r", NOW)), 403);
        assert_eq!(code(ask(&mut s, "ghost", "debug", "r", NOW)), 403);
        for b in [
            json!({"role": "admin", "duration": "5h", "reason": "x"}),
            json!({"role": "admin", "duration": "1s", "reason": "x"}),
            json!({"role": "admin", "duration": "99999999999999999999d", "reason": "x"}),
            json!({"role": "admin", "duration": 60, "reason": "x"}),
            json!({"role": "admin", "duration": "1h"}),
            json!({"role": "admin", "duration": "1h", "reason": "  "}),
            json!({"role": "admin", "duration": "1h", "reason": "a\u{1b}[2Jb"}),
            json!({"role": "admin", "duration": "1h", "reason": "a\u{202e}b"}),
            json!({"role": "admin", "duration": "1h", "reason": "x".repeat(257)}),
        ] {
            assert_eq!(
                code(create(&mut s, &policy(), "ann", &b, "r", NOW)),
                400,
                "{b}"
            );
        }
        assert_eq!(s, before);
        ask(&mut s, "ann", "admin", "r1", NOW).unwrap();
        assert_eq!(code(ask(&mut s, "ann", "admin", "r2", NOW)), 409);
        // An undecided request lapses and can be asked again.
        let next = NOW + PENDING_TTL;
        assert_eq!(code(doit(&mut s, "sam", "r1", Action::Approve, next)), 409);
        ask(&mut s, "ann", "admin", "r2", next).unwrap();
    }

    #[test]
    fn auto_approved_role_and_revoke() {
        let mut s = store();
        let v = ask(&mut s, "bob", "debug", "r1", NOW).unwrap();
        assert_eq!(v["approved_by"], "policy");
        assert_eq!(groups(&s, "bob", NOW), ["kiny:debug"]);
        assert_eq!(code(doit(&mut s, "ann", "r1", Action::Revoke, NOW)), 404);
        doit(&mut s, "bob", "r1", Action::Revoke, NOW).unwrap();
        assert!(groups(&s, "bob", NOW).is_empty());
        ask(&mut s, "ann", "admin", "r2", NOW).unwrap();
        doit(&mut s, "sam", "r2", Action::Approve, NOW).unwrap();
        doit(&mut s, "sue", "r2", Action::Revoke, NOW).unwrap();
        let r = s.access.requests.last().unwrap();
        assert_eq!(r.approved_by.as_deref(), Some("sam@x.com"));
        assert_eq!(r.changed_by.as_deref(), Some("sue@x.com"));
    }

    #[test]
    fn admins_revoke_but_never_approve() {
        let mut s = store();
        ask(&mut s, "ann", "admin", "r1", NOW).unwrap();
        assert_eq!(code(doit(&mut s, "max", "r1", Action::Approve, NOW)), 403);
        doit(&mut s, "sam", "r1", Action::Approve, NOW).unwrap();
        assert_eq!(code(doit(&mut s, "aud", "r1", Action::Revoke, NOW)), 403);
        doit(&mut s, "max", "r1", Action::Revoke, NOW).unwrap();
    }

    /// What the dashboard offers is exactly what the server accepts.
    #[test]
    fn offered_actions_match_accepted_actions() {
        let mut s = store();
        ask(&mut s, "ann", "admin", "pending", NOW).unwrap();
        ask(&mut s, "dan", "admin", "granted", NOW).unwrap();
        doit(&mut s, "sam", "granted", Action::Approve, NOW).unwrap();
        ask(&mut s, "sue", "admin", "denied", NOW).unwrap();
        doit(&mut s, "sam", "denied", Action::Deny, NOW).unwrap();
        for now in [NOW, NOW + PENDING_TTL] {
            for r in s.access.requests.clone() {
                for who in ["ann", "dan", "sam", "sue", "aud", "max", "bob"] {
                    let offered = allowed(&s, &policy(), &r, who, now);
                    for a in ["approve", "deny", "cancel", "revoke"] {
                        let ok = doit(&mut s.clone(), who, &r.id, Action::parse(a).unwrap(), now);
                        assert_eq!(ok.is_ok(), offered.contains(&a), "{who} {a} {}", r.id);
                    }
                }
            }
        }
    }

    #[test]
    fn losing_eligibility_ends_the_grant_for_good() {
        let on = |v: bool| json!({"Operations": [{"op": "replace", "path": "active", "value": v}]});
        let mut s = store();
        ask(&mut s, "ann", "admin", "r1", NOW).unwrap();
        doit(&mut s, "sam", "r1", Action::Approve, NOW).unwrap();
        ask(&mut s, "dan", "admin", "r2", NOW).unwrap();

        // Before settling, a lost group already takes the grant away.
        let mut moved = s.clone();
        crate::scim::delete_group(&mut moved, "dev").unwrap();
        assert!(groups(&moved, "ann", NOW).is_empty());

        let before = s.clone();
        crate::scim::patch_user(&mut s, "ann", &on(false)).unwrap();
        settle(&mut s, &policy(), NOW);
        crate::scim::patch_user(&mut s, "ann", &on(true)).unwrap();
        settle(&mut s, &policy(), NOW);
        assert_eq!(groups(&s, "ann", NOW), ["dev", "kiny:view"]);
        let changed: Vec<_> = changes(&before, &s).collect();
        assert_eq!(changed.len(), 1);
        assert_eq!(
            (changed[0].id.as_str(), changed[0].status),
            ("r1", Status::Revoked)
        );
        // A re-created user with the same name has another id.
        crate::scim::delete_user(&mut s, "dan").unwrap();
        settle(&mut s, &policy(), NOW);
        assert_eq!(s.access.requests[1].status, Status::Cancelled);
    }

    #[test]
    fn history_is_bounded_per_user_and_keeps_open_entries() {
        let mut s = store();
        ask(&mut s, "ann", "admin", "open", NOW).unwrap();
        ask(&mut s, "dan", "admin", "other", NOW).unwrap();
        doit(&mut s, "dan", "other", Action::Cancel, NOW).unwrap();
        for i in 0..100 {
            let id = format!("r{i}");
            ask(&mut s, "ann", "debug", &id, NOW).unwrap();
            doit(&mut s, "ann", &id, Action::Revoke, NOW).unwrap();
        }
        let ids: Vec<&str> = s.access.requests.iter().map(|r| r.id.as_str()).collect();
        assert_eq!(ids.len(), MAX_PER_USER + 1);
        assert!(ids.contains(&"open") && ids.contains(&"other") && ids.contains(&"r99"));
    }

    #[test]
    fn bad_policies_are_refused() {
        let role = |extra: &str| {
            format!(
                r#"{{"roles":{{"r":{{"kubernetes_groups":["g"],"requesters":["a"],{extra}}}}}}}"#
            )
        };
        assert!(Policy::parse(role(r#""approvers":["b"],"max_duration":"1h""#).as_bytes()).is_ok());
        for p in [
            role(r#""max_duration":"1h""#),
            role(r#""approvers":["b"],"auto_approve":true,"max_duration":"1h""#),
            role(r#""approvers":["*"],"max_duration":"1h""#),
            role(r#""approvers":["b"],"max_duration":"forever""#),
            role(r#""approvers":["b"],"max_duration":"31d""#),
            role(r#""approvers":["b"],"max_duration":"1h","typo":1"#),
            r#"{"defaults":{"dev":["system:masters"]}}"#.into(),
            r#"{"defaults":{"dev":["KUBEADM:cluster-admins"]}}"#.into(),
            r#"{"defaults":{"dev":["a\nb"]}}"#.into(),
            r#"{"clusters":[{"name":"a","server":"http://x"}]}"#.into(),
            r#"{"clusters":[{"name":"a"},{"name":"b"}]}"#.into(),
            role(r#""approvers":["b"],"max_duration":"1h","clusters":["nope"]"#),
            role(r#""approvers":["b"],"max_duration":"1h","clusters":[]"#),
            r#"{"clusters":[{"name":"--x","server":"https://x"}]}"#.into(),
            r#"{"clusters":[{"name":"a","server":"https://x"},{"name":"a","server":"https://y"}]}"#
                .into(),
        ] {
            assert!(Policy::parse(p.as_bytes()).is_err(), "{p}");
        }
    }

    #[test]
    fn durations() {
        for (s, v) in [("90s", 90), ("30m", 1800), ("4h", 14400), ("2d", 172800)] {
            assert_eq!(parse_duration(s), Some(v));
        }
        for s in ["", "h", "1", "-1h", "+1h", "1.5h", "1é", "é", "1 h"] {
            assert_eq!(parse_duration(s), None, "{s}");
        }
    }
}
