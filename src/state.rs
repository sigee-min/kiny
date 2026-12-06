//! Persistent data model (stored in the K8s Secret), the immutable read
//! snapshot used on the hot path, and per-user session cancellation.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::Mutex;

use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio_util::sync::CancellationToken;

fn yes() -> bool {
    true
}

/// Everything persisted in `data["state.json"]`.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct ScimStore {
    #[serde(default)]
    pub users: BTreeMap<String, User>,
    #[serde(default)]
    pub groups: BTreeMap<String, Group>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct User {
    pub id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub external_id: Option<String>,
    pub user_name: String,
    #[serde(default = "yes")]
    pub active: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    /// Opaque SCIM `name` complex attribute, echoed back to the IdP.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<Value>,
    /// Opaque SCIM `emails` multi-valued attribute, echoed back to the IdP.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub emails: Option<Value>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Group {
    pub id: String,
    pub display_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub external_id: Option<String>,
    #[serde(default)]
    pub members: BTreeSet<String>,
}

impl ScimStore {
    pub fn user_by_name(&self, user_name: &str) -> Option<&User> {
        self.users
            .values()
            .find(|u| u.user_name.eq_ignore_ascii_case(user_name))
    }

    pub fn group_by_name(&self, display_name: &str) -> Option<&Group> {
        self.groups
            .values()
            .find(|g| g.display_name.eq_ignore_ascii_case(display_name))
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct UserAccess {
    pub user_id: String,
    /// Canonical SCIM userName (sent as `Impersonate-User`).
    pub user_name: String,
    pub active: bool,
    pub groups: Vec<String>,
}

/// Immutable, read-optimised view of the state. Swapped atomically.
#[derive(Debug, Default)]
pub struct StateSnapshot {
    /// ASCII-lowercased userName -> access info. Must fold exactly like
    /// `ScimStore::user_by_name` (the uniqueness check), or two distinct
    /// users could collide here (e.g. "\u{212A}" lowercases to "k").
    pub by_username: HashMap<String, UserAccess>,
    pub raw: ScimStore,
    pub resource_version: String,
}

impl StateSnapshot {
    pub fn build(raw: ScimStore, resource_version: String) -> Self {
        let mut groups_of: HashMap<&str, Vec<String>> = HashMap::new();
        for g in raw.groups.values() {
            for m in &g.members {
                groups_of
                    .entry(m.as_str())
                    .or_default()
                    .push(g.display_name.clone());
            }
        }
        let mut by_username: HashMap<String, UserAccess> = HashMap::with_capacity(raw.users.len());
        let mut ambiguous: Vec<String> = Vec::new();
        for u in raw.users.values() {
            let mut groups = groups_of.remove(u.id.as_str()).unwrap_or_default();
            groups.sort();
            groups.dedup();
            let key = u.user_name.to_ascii_lowercase();
            let access = UserAccess {
                user_id: u.id.clone(),
                user_name: u.user_name.clone(),
                active: u.active,
                groups,
            };
            if by_username.insert(key.clone(), access).is_some() {
                ambiguous.push(key);
            }
        }
        // Two users that fold to the same login (only possible if the Secret
        // was edited by hand): fail closed rather than pick one at random.
        for key in ambiguous {
            if let Some(a) = by_username.get_mut(&key) {
                a.active = false;
                a.groups.clear();
            }
        }
        StateSnapshot {
            by_username,
            raw,
            resource_version,
        }
    }

    pub fn lookup(&self, user_name: &str) -> Option<&UserAccess> {
        self.by_username.get(&user_name.to_ascii_lowercase())
    }
}

/// User ids whose live sessions must be terminated when moving from `old`
/// to `new`: deleted, deactivated, renamed, or lost any group membership.
pub fn revoked_users(old: &StateSnapshot, new: &StateSnapshot) -> Vec<String> {
    let new_by_id: HashMap<&str, &UserAccess> = new
        .by_username
        .values()
        .map(|a| (a.user_id.as_str(), a))
        .collect();
    old.by_username
        .values()
        .filter(|o| o.active)
        .filter(|o| match new_by_id.get(o.user_id.as_str()) {
            None => true,
            Some(n) => {
                !n.active
                    || n.user_name != o.user_name
                    || o.groups.iter().any(|g| !n.groups.contains(g))
            }
        })
        .map(|o| o.user_id.clone())
        .collect()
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

/// One parent `CancellationToken` per user; each proxied request/stream
/// holds a child token. Revoking cancels every child at once.
#[derive(Default)]
pub struct SessionTracker {
    parents: Mutex<HashMap<String, CancellationToken>>,
}

impl SessionTracker {
    pub fn session_token(&self, user_id: &str) -> CancellationToken {
        let mut m = self.parents.lock().unwrap_or_else(|p| p.into_inner());
        m.entry(user_id.to_owned()).or_default().child_token()
    }

    pub fn revoke(&self, user_id: &str) -> bool {
        let mut m = self.parents.lock().unwrap_or_else(|p| p.into_inner());
        match m.remove(user_id) {
            Some(t) => {
                t.cancel();
                true
            }
            None => false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn store(active: bool, groups: &[&str]) -> ScimStore {
        let mut s = ScimStore::default();
        s.users.insert(
            "u1".into(),
            User {
                id: "u1".into(),
                external_id: None,
                user_name: "Alice@Example.com".into(),
                active,
                display_name: None,
                name: None,
                emails: None,
            },
        );
        for (i, g) in groups.iter().enumerate() {
            s.groups.insert(
                format!("g{i}"),
                Group {
                    id: format!("g{i}"),
                    display_name: g.to_string(),
                    external_id: None,
                    members: ["u1".to_string()].into(),
                },
            );
        }
        s
    }

    #[test]
    fn lookup_is_case_insensitive() {
        let s = StateSnapshot::build(store(true, &["dev", "ops"]), "1".into());
        let a = s.lookup("alice@example.COM").unwrap();
        assert_eq!(a.user_name, "Alice@Example.com");
        assert_eq!(a.groups, vec!["dev", "ops"]);
    }

    #[test]
    fn unicode_case_folding_cannot_alias_users() {
        // "\u{212A}" (KELVIN SIGN) lowercases to ASCII 'k' with Unicode rules
        // but is not an ASCII case variant, so SCIM treats these as distinct.
        let mut s = store(true, &[]);
        let mut admin = s.users["u1"].clone();
        admin.id = "u2".into();
        admin.user_name = "kim@example.com".into();
        s.users.insert("u2".into(), admin);
        s.users.get_mut("u1").unwrap().user_name = "\u{212A}im@example.com".into();
        s.groups.insert(
            "g".into(),
            Group {
                id: "g".into(),
                display_name: "admins".into(),
                external_id: None,
                members: ["u2".to_string()].into(),
            },
        );
        let snap = StateSnapshot::build(s, "1".into());
        assert_eq!(snap.lookup("kim@example.com").unwrap().user_id, "u2");
        assert_eq!(snap.lookup("KIM@example.com").unwrap().user_id, "u2");
        let kelvin = snap.lookup("\u{212A}im@example.com").unwrap();
        assert_eq!(kelvin.user_id, "u1");
        assert!(kelvin.groups.is_empty());
    }

    #[test]
    fn colliding_logins_fail_closed() {
        let mut s = store(true, &["dev"]);
        let mut dup = s.users["u1"].clone();
        dup.id = "u0".into();
        dup.user_name = "alice@example.com".into();
        s.users.insert("u0".into(), dup);
        let snap = StateSnapshot::build(s, "1".into());
        let a = snap.lookup("alice@example.com").unwrap();
        assert!(!a.active && a.groups.is_empty());
    }

    #[test]
    fn revocation_diff() {
        let base = StateSnapshot::build(store(true, &["dev", "ops"]), "1".into());
        let same = StateSnapshot::build(store(true, &["dev", "ops", "new"]), "2".into());
        assert!(revoked_users(&base, &same).is_empty());
        let off = StateSnapshot::build(store(false, &["dev", "ops"]), "3".into());
        assert_eq!(revoked_users(&base, &off), vec!["u1"]);
        let lost = StateSnapshot::build(store(true, &["dev"]), "4".into());
        assert_eq!(revoked_users(&base, &lost), vec!["u1"]);
        let gone = StateSnapshot::build(ScimStore::default(), "5".into());
        assert_eq!(revoked_users(&base, &gone), vec!["u1"]);
    }

    #[test]
    fn tracker_cancels_children() {
        let t = SessionTracker::default();
        let a = t.session_token("u1");
        let b = t.session_token("u1");
        let other = t.session_token("u2");
        assert!(t.revoke("u1"));
        assert!(a.is_cancelled() && b.is_cancelled());
        assert!(!other.is_cancelled());
        // a fresh session after revocation is not pre-cancelled
        assert!(!t.session_token("u1").is_cancelled());
    }

    #[test]
    fn rv_compare() {
        assert!(rv_is_newer("10", "9"));
        assert!(!rv_is_newer("9", "10"));
        assert!(rv_is_newer("abc", ""));
    }
}
