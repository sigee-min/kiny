//! Persistent data model (stored in the K8s Secret), the immutable read
//! snapshot used on the hot path, and per-user session cancellation.
//!
//! Memory layout notes: strings that are shared between the store, the
//! group member sets and the lookup index are `Arc<str>` (one allocation,
//! many owners); users and groups are `Arc`ed so cloning the store for a
//! write copies tree nodes, not records; opaque SCIM attributes (`name`,
//! `emails`) are kept as their JSON text instead of a `Value` tree.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::{Arc, Mutex};

use hyper::header::HeaderValue;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use serde_json::value::RawValue;
use serde_json::Value;
use tokio_util::sync::CancellationToken;

use crate::access::{AccessDoc, Cluster, Policy};

/// Shared immutable string.
pub type Str = Arc<str>;

fn yes() -> bool {
    true
}

/// Kubernetes groups starting with this only come from the policy. A SCIM
/// group of that name is ignored: whoever can name groups in the IdP could
/// otherwise take a role's access without asking for it.
pub const POLICY_PREFIX: &str = "kiny:";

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

/// Opaque JSON kept as compact text (one allocation instead of a tree).
#[derive(Clone, Debug)]
pub struct Raw(Box<RawValue>);

impl Raw {
    pub fn from_value(v: &Value) -> Option<Self> {
        serde_json::value::to_raw_value(v).ok().map(Raw)
    }
    pub fn to_value(&self) -> Value {
        serde_json::from_str(self.0.get()).unwrap_or(Value::Null)
    }
}

impl PartialEq for Raw {
    fn eq(&self, o: &Self) -> bool {
        self.0.get() == o.0.get()
    }
}
impl Eq for Raw {}

impl Serialize for Raw {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        self.0.serialize(s)
    }
}

impl<'de> Deserialize<'de> for Raw {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        Box::<RawValue>::deserialize(d).map(Raw)
    }
}

/// Everything persisted in `data["state.json"]`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScimStore {
    #[serde(default)]
    pub users: BTreeMap<Str, Arc<User>>,
    #[serde(default)]
    pub groups: BTreeMap<Str, Arc<Group>>,
    /// Access requests and grants. Stored under their own key of the same
    /// Secret (see `kube`), so `state.json` does not change shape.
    #[serde(skip)]
    pub access: Arc<AccessDoc>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct User {
    pub id: Str,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub external_id: Option<Box<str>>,
    pub user_name: Str,
    #[serde(default = "yes")]
    pub active: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_name: Option<Box<str>>,
    /// Opaque SCIM `name` complex attribute, echoed back to the IdP.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<Raw>,
    /// Opaque SCIM `emails` multi-valued attribute, echoed back to the IdP.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub emails: Option<Raw>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Group<M = BTreeSet<Str>> {
    pub id: Str,
    pub display_name: Str,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub external_id: Option<Box<str>>,
    #[serde(default)]
    pub members: M,
}

impl<M> Group<M> {
    /// The same group with its members in another representation.
    pub fn with_members<N>(&self, members: N) -> Group<N> {
        Group {
            id: self.id.clone(),
            display_name: self.display_name.clone(),
            external_id: self.external_id.clone(),
            members,
        }
    }
}

impl ScimStore {
    pub fn user_by_name(&self, user_name: &str) -> Option<&User> {
        self.users
            .values()
            .find(|u| u.user_name.eq_ignore_ascii_case(user_name))
            .map(|u| &**u)
    }

    pub fn group_by_name(&self, display_name: &str) -> Option<&Group> {
        self.groups
            .values()
            .find(|g| g.display_name.eq_ignore_ascii_case(display_name))
            .map(|g| &**g)
    }

    /// The store's own `Arc` for a user id (so group member sets share it).
    pub fn user_key(&self, id: &str) -> Option<Str> {
        self.users.get_key_value(id).map(|(k, _)| k.clone())
    }

    /// After deserialising: make ids and member references point at the
    /// map keys (one allocation per id instead of one per reference), and
    /// drop member references to users that do not exist. Records that are
    /// already linked are left alone (not copied).
    pub fn intern(&mut self) {
        let ScimStore { users, groups, .. } = self;
        for (k, u) in users.iter_mut() {
            if !Arc::ptr_eq(&u.id, k) {
                Arc::make_mut(u).id = k.clone();
            }
        }
        for (k, g) in groups.iter_mut() {
            let linked = Arc::ptr_eq(&g.id, k)
                && g.members.iter().all(|m| {
                    users
                        .get_key_value(&**m)
                        .is_some_and(|(uk, _)| Arc::ptr_eq(uk, m))
                });
            if linked {
                continue;
            }
            let g = Arc::make_mut(g);
            g.id = k.clone();
            g.members = g
                .members
                .iter()
                .filter_map(|m| users.get_key_value(&**m).map(|(k, _)| k.clone()))
                .collect();
        }
    }

    /// Swap every record equal to one in `prev` for `prev`'s copy, so a
    /// state re-read from the Secret holds unchanged records once and the
    /// fresh duplicates are freed right away.
    pub fn share_with(&mut self, prev: &ScimStore) {
        fn share<T: Eq>(map: &mut BTreeMap<Str, Arc<T>>, prev: &BTreeMap<Str, Arc<T>>) {
            *map = std::mem::take(map)
                .into_iter()
                .map(|(k, v)| match prev.get_key_value(&*k) {
                    Some((pk, pv)) if *pv == v => (pk.clone(), pv.clone()),
                    _ => (k, v),
                })
                .collect();
        }
        share(&mut self.users, &prev.users);
        share(&mut self.groups, &prev.groups);
        self.intern();
    }
}

/// How SCIM identities are rendered into impersonation headers.
#[derive(Clone, Debug, Default)]
pub struct IdentityCfg {
    pub group_prefix: String,
    pub system_authenticated: bool,
    pub policy: Policy,
}

/// Everything the proxy needs per request, pre-rendered as header values so
/// the hot path only bumps reference counts.
#[derive(Debug)]
pub struct UserAccess {
    pub user_id: Str,
    /// Canonical SCIM userName.
    pub user_name: Str,
    pub active: bool,
    /// `Impersonate-User`; `None` if the name can't be sent (reserved or
    /// not a valid header value): such users get 403.
    pub user_header: Option<HeaderValue>,
    /// `Impersonate-Group` values, prefixed, without reserved groups,
    /// sorted, plus `system:authenticated` when configured.
    pub group_headers: Box<[HeaderValue]>,
}

/// A temporary grant, ready to be added to a request to one of its clusters.
#[derive(Clone, Debug)]
pub struct Grant {
    pub user_id: Str,
    pub request_id: String,
    pub clusters: Vec<Str>,
    pub groups: Vec<HeaderValue>,
}

/// Immutable, read-optimised view of the state. Swapped atomically.
#[derive(Debug, Default)]
pub struct StateSnapshot {
    /// ASCII-lowercased userName -> access. Must fold exactly like
    /// `ScimStore::user_by_name` (the uniqueness check), or two distinct
    /// users could collide here (e.g. "\u{212A}" lowercases to "k").
    pub by_login: HashMap<Str, Arc<UserAccess>>,
    pub raw: ScimStore,
    pub resource_version: String,
    /// Every temporary grant in force.
    pub grants: Vec<Grant>,
    /// When the first of them ends and the snapshot must be rebuilt.
    pub next_expiry: Option<u64>,
}

const STACK_LOGIN: usize = 256;

fn login_key(user_name: &Str) -> Str {
    if user_name.bytes().any(|b| b.is_ascii_uppercase()) {
        user_name.to_ascii_lowercase().into()
    } else {
        user_name.clone()
    }
}

impl StateSnapshot {
    #[cfg(test)]
    pub fn build(raw: ScimStore, resource_version: String, id: &IdentityCfg) -> Self {
        Self::build_from(None, raw, resource_version, id)
    }

    /// Like `build`, reusing unchanged entries of `prev` (no allocation for
    /// users whose record and groups did not change).
    pub fn build_from(
        prev: Option<&StateSnapshot>,
        raw: ScimStore,
        resource_version: String,
        id: &IdentityCfg,
    ) -> Self {
        Self::build_at(prev, raw, resource_version, id, crate::util::unix_now())
    }

    /// `build_from` with the grants in force at `now`.
    pub fn build_at(
        prev: Option<&StateSnapshot>,
        raw: ScimStore,
        resource_version: String,
        id: &IdentityCfg,
        now: u64,
    ) -> Self {
        // One header value per usable group, sorted by name.
        let mut named: Vec<(&Str, &Group)> = raw
            .groups
            .values()
            .map(|g| (&g.display_name, &**g))
            .collect();
        named.sort_unstable_by(|a, b| a.0.cmp(b.0));
        let mut headers: Vec<HeaderValue> = Vec::with_capacity(named.len());
        // (member id, header index), merged with the users below.
        let mut pairs: Vec<(&str, u32)> = Vec::new();
        let mut buf = String::new();
        for (name, g) in &named {
            buf.clear();
            buf.push_str(&id.group_prefix);
            buf.push_str(name);
            if reserved(&buf) || buf.starts_with(POLICY_PREFIX) {
                continue;
            }
            let Ok(hv) = HeaderValue::from_bytes(buf.as_bytes()) else {
                continue;
            };
            let idx = headers.len() as u32;
            headers.push(hv);
            pairs.extend(g.members.iter().map(|m| (&**m, idx)));
        }
        // Groups the policy adds for members of a SCIM group.
        let add = |headers: &mut Vec<HeaderValue>, name: &str| {
            let hv = HeaderValue::from_bytes(name.as_bytes()).ok()?;
            let idx = headers.iter().position(|h| *h == hv).unwrap_or_else(|| {
                headers.push(hv);
                headers.len() - 1
            });
            Some(idx as u32)
        };
        for (name, g) in &named {
            for extra in id.policy.defaults.get(&***name).into_iter().flatten() {
                if let Some(idx) = add(&mut headers, extra) {
                    pairs.extend(g.members.iter().map(|m| (&**m, idx)));
                }
            }
        }
        let mut grants = Vec::new();
        let mut next_expiry: Option<u64> = None;
        for r in raw.access.requests.iter().filter(|r| r.is_granted(now)) {
            let Some(role) = id.policy.roles.get(&r.role) else {
                continue;
            };
            if !r.holds(&raw, role) {
                continue;
            }
            let there = id.policy.clusters_of(role);
            let header = |g: &String| HeaderValue::from_bytes(g.as_bytes()).ok();
            grants.push(Grant {
                user_id: r.user_id.as_str().into(),
                request_id: r.id.clone(),
                clusters: there
                    .filter(|n| r.clusters.iter().any(|c| c == n))
                    .map(Str::from)
                    .collect(),
                groups: role.kubernetes_groups.iter().filter_map(header).collect(),
            });
            next_expiry = next_expiry.into_iter().chain(r.expires_at).min();
        }
        pairs.sort_unstable();
        pairs.dedup();
        let sys = id
            .system_authenticated
            .then(|| HeaderValue::from_static("system:authenticated"));

        let mut by_login: HashMap<Str, Arc<UserAccess>> = HashMap::with_capacity(raw.users.len());
        let mut ambiguous: Vec<Str> = Vec::new();
        let mut cur = 0;
        let mut mine: Vec<u32> = Vec::new();
        for (uid, u) in &raw.users {
            // Users are iterated in id order and `pairs` is sorted by id.
            while cur < pairs.len() && pairs[cur].0 < &**uid {
                cur += 1;
            }
            mine.clear();
            while cur < pairs.len() && pairs[cur].0 == &**uid {
                mine.push(pairs[cur].1);
                cur += 1;
            }
            let groups = || mine.iter().map(|&i| &headers[i as usize]).chain(sys.iter());
            let key = login_key(&u.user_name);

            let reuse = prev
                .and_then(|p| p.by_login.get(&key))
                .filter(|o| {
                    o.user_id == *uid
                        && o.user_name == u.user_name
                        && o.active == u.active
                        && o.group_headers.iter().eq(groups())
                })
                .cloned();
            let access = reuse.unwrap_or_else(|| {
                Arc::new(UserAccess {
                    user_id: uid.clone(),
                    user_name: u.user_name.clone(),
                    active: u.active,
                    user_header: (!reserved(&u.user_name))
                        .then(|| HeaderValue::from_bytes(u.user_name.as_bytes()).ok())
                        .flatten(),
                    group_headers: groups().cloned().collect(),
                })
            });
            if by_login.insert(key.clone(), access).is_some() {
                ambiguous.push(key);
            }
        }
        // Two users that fold to the same login (only possible if the Secret
        // was edited by hand): fail closed rather than pick one at random.
        for key in ambiguous {
            if let Some(a) = by_login.get_mut(&key) {
                *a = Arc::new(UserAccess {
                    user_id: a.user_id.clone(),
                    user_name: a.user_name.clone(),
                    active: false,
                    user_header: None,
                    group_headers: Box::new([]),
                });
            }
        }
        StateSnapshot {
            by_login,
            raw,
            resource_version,
            grants,
            next_expiry,
        }
    }

    /// The user's grants that count in this cluster.
    pub fn grants_in<'a>(
        &'a self,
        user_id: &'a str,
        cluster: &'a str,
    ) -> impl Iterator<Item = &'a Grant> + Clone {
        self.grants
            .iter()
            .filter(move |g| *g.user_id == *user_id && g.clusters.iter().any(|c| **c == *cluster))
    }

    /// What grants add to the user's own groups in this cluster.
    pub fn granted_groups(&self, a: &UserAccess, cluster: &str) -> Vec<HeaderValue> {
        let mut v = Vec::new();
        for g in self.grants_in(&a.user_id, cluster).flat_map(|g| &g.groups) {
            if !v.contains(g) && !a.group_headers.contains(g) {
                v.push(g.clone());
            }
        }
        v
    }

    /// May the user connect to this cluster at all?
    pub fn may_enter(&self, user_id: &str, c: &Cluster) -> bool {
        c.groups.is_empty()
            || self.raw.in_group(user_id, &c.groups)
            || self.grants_in(user_id, &c.name).next().is_some()
    }

    /// Case-insensitive (ASCII) lookup without allocating for typical names.
    pub fn lookup(&self, user_name: &str) -> Option<&Arc<UserAccess>> {
        if !user_name.bytes().any(|b| b.is_ascii_uppercase()) {
            return self.by_login.get(user_name);
        }
        if user_name.len() > STACK_LOGIN {
            return self.by_login.get(user_name.to_ascii_lowercase().as_str());
        }
        let mut buf = [0u8; STACK_LOGIN];
        let b = &mut buf[..user_name.len()];
        b.copy_from_slice(user_name.as_bytes());
        b.make_ascii_lowercase();
        // ASCII lowercasing keeps UTF-8 valid.
        self.by_login.get(std::str::from_utf8(b).ok()?)
    }
}

/// User ids whose live sessions must be terminated when moving from `old`
/// to `new`: deleted, deactivated, renamed, or lost any group membership.
pub fn revoked_users(old: &StateSnapshot, new: &StateSnapshot) -> Vec<Str> {
    old.by_login
        .iter()
        .filter(|(_, o)| o.active)
        .filter(|(key, o)| match new.by_login.get(*key) {
            Some(n) if Arc::ptr_eq(n, o) => false,
            Some(n) if n.user_id == o.user_id => {
                !n.active
                    || n.user_name != o.user_name
                    || o.group_headers.iter().any(|g| !n.group_headers.contains(g))
            }
            // Deleted, renamed, or the login now belongs to someone else.
            _ => true,
        })
        .map(|(_, o)| o.user_id.clone())
        .collect()
}

/// (user, cluster) pairs where a grant ended and took something away. An
/// overlapping grant that gives the same keeps the sessions alive.
pub fn ended_grants(old: &StateSnapshot, new: &StateSnapshot) -> Vec<(Str, Str)> {
    let mut lost = Vec::new();
    for g in &old.grants {
        let user = old.raw.users.get(&*g.user_id).map(|u| &u.user_name);
        let access = user.and_then(|n| new.lookup(n));
        for c in &g.clusters {
            let kept = access.is_some_and(|a| {
                let granted = new.granted_groups(a, c);
                let has = |h| granted.contains(h) || a.group_headers.contains(h);
                g.groups.iter().all(has)
            });
            if !kept {
                lost.push((g.user_id.clone(), c.clone()));
            }
        }
    }
    lost
}

/// Kubernetes resourceVersions are opaque, but in practice etcd revisions.
/// Compare numerically when possible to drop stale watch events that race
/// with our own writes; otherwise treat any difference as newer.
pub fn rv_is_newer(candidate: &str, current: &str) -> bool {
    match (candidate.parse::<u64>(), current.parse::<u64>()) {
        (Ok(a), Ok(b)) => a > b,
        _ => candidate != current,
    }
}

/// One `CancellationToken` per user and cluster, shared by every request and
/// stream there (a clone is a reference-count bump). Revoking cancels it and
/// removes it, so later sessions get a fresh token.
#[derive(Default)]
pub struct SessionTracker {
    users: Mutex<HashMap<Str, Vec<(Str, CancellationToken)>>>,
}

impl SessionTracker {
    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<Str, Vec<(Str, CancellationToken)>>> {
        self.users.lock().unwrap_or_else(|p| p.into_inner())
    }

    pub fn session_token(&self, user_id: &Str, cluster: &Str) -> CancellationToken {
        let mut m = self.lock();
        if let Some(v) = m.get_mut(&**user_id) {
            if let Some((_, t)) = v.iter().find(|(c, _)| c == cluster) {
                return t.clone();
            }
            let t = CancellationToken::new();
            v.push((cluster.clone(), t.clone()));
            return t;
        }
        let t = CancellationToken::new();
        m.insert(user_id.clone(), vec![(cluster.clone(), t.clone())]);
        t
    }

    /// Cancel every live session (used when the state can't be read).
    pub fn revoke_all(&self) -> usize {
        let all: Vec<_> = self.lock().drain().flat_map(|(_, v)| v).collect();
        all.iter().for_each(|(_, t)| t.cancel());
        all.len()
    }

    /// Cancel the sessions `allowed(user id, cluster)` is false for.
    pub fn keep(&self, allowed: impl Fn(&str, &str) -> bool) {
        self.lock().retain(|user, v| {
            v.retain(|(c, t)| {
                let ok = allowed(user, c);
                if !ok {
                    t.cancel();
                }
                ok
            });
            !v.is_empty()
        });
    }

    /// Cancel the user's sessions, in one cluster or everywhere.
    pub fn revoke(&self, user_id: &str, cluster: Option<&str>) -> bool {
        let mut m = self.lock();
        let Some(v) = m.get_mut(user_id) else {
            return false;
        };
        let before = v.len();
        v.retain(|(c, t)| {
            let hit = cluster.is_none_or(|x| *x == **c);
            if hit {
                t.cancel();
            }
            !hit
        });
        let hit = v.len() < before;
        if v.is_empty() {
            m.remove(user_id);
        }
        hit
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn user(id: &str, name: &str, active: bool) -> Arc<User> {
        Arc::new(User {
            id: id.into(),
            external_id: None,
            user_name: name.into(),
            active,
            display_name: None,
            name: None,
            emails: None,
        })
    }

    fn group(id: &str, name: &str, members: &[&str]) -> Arc<Group> {
        Arc::new(Group {
            id: id.into(),
            display_name: name.into(),
            external_id: None,
            members: members.iter().map(|m| Str::from(*m)).collect(),
        })
    }

    fn store(active: bool, groups: &[&str]) -> ScimStore {
        let mut s = ScimStore::default();
        s.users
            .insert("u1".into(), user("u1", "Alice@Example.com", active));
        for (i, g) in groups.iter().enumerate() {
            let id = format!("g{i}");
            s.groups.insert(id.as_str().into(), group(&id, g, &["u1"]));
        }
        s
    }

    fn snap(s: ScimStore) -> StateSnapshot {
        StateSnapshot::build(s, "1".into(), &IdentityCfg::default())
    }

    fn names(a: &UserAccess) -> Vec<&str> {
        a.group_headers
            .iter()
            .map(|h| h.to_str().unwrap())
            .collect()
    }

    #[test]
    fn lookup_is_case_insensitive() {
        let s = snap(store(true, &["ops", "dev", "system:masters", "Kubeadm:x"]));
        let a = s.lookup("alice@example.COM").unwrap();
        assert_eq!(&*a.user_name, "Alice@Example.com");
        assert_eq!(a.user_header.as_ref().unwrap(), "Alice@Example.com");
        assert_eq!(names(a), vec!["dev", "ops"]);
        assert!(s.lookup(&"A".repeat(300)).is_none());
    }

    #[test]
    fn prefix_and_system_authenticated() {
        let id = IdentityCfg {
            group_prefix: "idp:".into(),
            system_authenticated: true,
            ..Default::default()
        };
        let s = StateSnapshot::build(store(true, &["system:masters", "dev"]), "1".into(), &id);
        let a = s.lookup("alice@example.com").unwrap();
        assert_eq!(
            names(a),
            vec!["idp:dev", "idp:system:masters", "system:authenticated"]
        );
    }

    #[test]
    fn reserved_user_gets_no_header() {
        let mut s = ScimStore::default();
        s.users.insert("u".into(), user("u", "System:Admin", true));
        let s = snap(s);
        assert!(s.lookup("system:admin").unwrap().user_header.is_none());
    }

    #[test]
    fn unicode_case_folding_cannot_alias_users() {
        // "\u{212A}" (KELVIN SIGN) lowercases to ASCII 'k' with Unicode rules
        // but is not an ASCII case variant, so SCIM treats these as distinct.
        let mut s = ScimStore::default();
        s.users
            .insert("u1".into(), user("u1", "\u{212A}im@example.com", true));
        s.users
            .insert("u2".into(), user("u2", "kim@example.com", true));
        s.groups.insert("g".into(), group("g", "admins", &["u2"]));
        let snap = snap(s);
        assert_eq!(&*snap.lookup("kim@example.com").unwrap().user_id, "u2");
        assert_eq!(&*snap.lookup("KIM@example.com").unwrap().user_id, "u2");
        let kelvin = snap.lookup("\u{212A}im@example.com").unwrap();
        assert_eq!(&*kelvin.user_id, "u1");
        assert!(kelvin.group_headers.is_empty());
    }

    #[test]
    fn colliding_logins_fail_closed() {
        let mut s = store(true, &["dev"]);
        s.users
            .insert("u0".into(), user("u0", "alice@example.com", true));
        let snap = snap(s);
        let a = snap.lookup("alice@example.com").unwrap();
        assert!(!a.active && a.group_headers.is_empty() && a.user_header.is_none());
    }

    #[test]
    fn revocation_diff() {
        let base = snap(store(true, &["dev", "ops"]));
        let same = snap(store(true, &["dev", "ops", "new"]));
        assert!(revoked_users(&base, &same).is_empty());
        let off = snap(store(false, &["dev", "ops"]));
        assert_eq!(revoked_users(&base, &off), vec![Str::from("u1")]);
        let lost = snap(store(true, &["dev"]));
        assert_eq!(revoked_users(&base, &lost), vec![Str::from("u1")]);
        let gone = snap(ScimStore::default());
        assert_eq!(revoked_users(&base, &gone), vec![Str::from("u1")]);
        let mut renamed = store(true, &["dev", "ops"]);
        Arc::make_mut(renamed.users.get_mut("u1").unwrap()).user_name = "alice@example.com".into();
        assert_eq!(revoked_users(&base, &snap(renamed)), vec![Str::from("u1")]);
    }

    #[test]
    fn incremental_build_reuses_unchanged_users() {
        let mut s = store(true, &["dev"]);
        s.users.insert("u2".into(), user("u2", "bob@x.com", true));
        let a = snap(s.clone());
        Arc::make_mut(s.users.get_mut("u2").unwrap()).active = false;
        let b = StateSnapshot::build_from(Some(&a), s, "2".into(), &IdentityCfg::default());
        let a1 = a.lookup("alice@example.com").unwrap();
        let b1 = b.lookup("alice@example.com").unwrap();
        assert!(Arc::ptr_eq(a1, b1));
        assert!(!Arc::ptr_eq(
            a.lookup("bob@x.com").unwrap(),
            b.lookup("bob@x.com").unwrap()
        ));
        assert_eq!(revoked_users(&a, &b), vec![Str::from("u2")]);
    }

    #[test]
    fn share_with_reuses_unchanged_records() {
        let mut prev = store(true, &["dev", "ops"]);
        prev.intern();
        let mut next: ScimStore =
            serde_json::from_slice(&serde_json::to_vec(&prev).unwrap()).unwrap();
        next.intern();
        Arc::make_mut(next.groups.get_mut("g1").unwrap()).display_name = "sre".into();
        next.share_with(&prev);
        assert!(Arc::ptr_eq(&next.users["u1"], &prev.users["u1"]));
        assert!(Arc::ptr_eq(&next.groups["g0"], &prev.groups["g0"]));
        assert!(!Arc::ptr_eq(&next.groups["g1"], &prev.groups["g1"]));
        let (uk, _) = next.users.get_key_value("u1").unwrap();
        assert!(next.groups["g1"].members.iter().all(|m| Arc::ptr_eq(m, uk)));
        assert_eq!(&*next.groups["g1"].display_name, "sre");
    }

    #[test]
    fn intern_shares_ids_and_drops_dangling_members() {
        let json = r#"{"users":{"u1":{"id":"u1","user_name":"a@x.com","name":{"givenName":"A"}}},
                       "groups":{"g":{"id":"g","display_name":"dev","members":["u1","ghost"]}}}"#;
        let mut s: ScimStore = serde_json::from_str(json).unwrap();
        s.intern();
        let key = s.users.get_key_value("u1").unwrap().0;
        assert!(Arc::ptr_eq(key, &s.users["u1"].id));
        let m = s.groups["g"].members.iter().next().unwrap();
        assert!(Arc::ptr_eq(key, m));
        assert_eq!(s.groups["g"].members.len(), 1);
        assert_eq!(
            s.users["u1"].name.as_ref().unwrap().0.get(),
            r#"{"givenName":"A"}"#
        );
        // round-trips in the same on-disk format
        let back: ScimStore = serde_json::from_slice(&serde_json::to_vec(&s).unwrap()).unwrap();
        assert_eq!(back, s);
    }

    #[test]
    fn tracker_shares_and_revokes() {
        let t = SessionTracker::default();
        let (u1, u2) = (Str::from("u1"), Str::from("u2"));
        let (c, d) = (Str::from("c"), Str::from("d"));
        let elsewhere = t.session_token(&u1, &d);
        let a = t.session_token(&u1, &c);
        let b = t.session_token(&u1, &c);
        let other = t.session_token(&u2, &c);
        assert!(t.revoke("u1", Some("c")));
        assert!(!elsewhere.is_cancelled());
        assert!(a.is_cancelled() && b.is_cancelled());
        assert!(!other.is_cancelled());
        // a fresh session after revocation is not pre-cancelled
        let fresh = t.session_token(&u1, &c);
        assert!(!fresh.is_cancelled());
        assert!(t.revoke("u1", None));
        assert!(fresh.is_cancelled() && elsewhere.is_cancelled());
        assert!(!t.revoke("u1", None));
    }

    #[test]
    fn rv_compare() {
        assert!(rv_is_newer("10", "9"));
        assert!(!rv_is_newer("9", "10"));
        assert!(rv_is_newer("abc", ""));
    }
}
