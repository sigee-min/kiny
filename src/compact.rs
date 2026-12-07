//! Compact form of the state, used once plain JSON no longer fits.
//!
//! Plain JSON repeats a random 36-byte user id for every group membership,
//! and gzip only finds repeats within 32 KiB, so memberships were about
//! half of a large compressed state. A membership carries far less
//! information than that: here a group's members are positions in the
//! sorted list of user ids, each stored as the distance from the previous
//! one (`[3,17,20]` is users 3, 20 and 40), which is about one byte each
//! after gzip.
//!
//! Positions only mean something next to the exact id list they were
//! computed from: with one user removed by hand, every later position
//! would name someone else and hand them the wrong groups. `ids_sha256`
//! pins that list, and any mismatch makes the state unreadable, which
//! fails closed. The numbers also replace strings under the same key, so a
//! reader that expects ids rejects them instead of seeing empty groups.

use std::collections::BTreeMap;
use std::sync::Arc;

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use serde::{Deserialize, Serialize};

use crate::state::{Group, ScimStore, Str, User};
use crate::util::{err, Result};

type Users = BTreeMap<Str, Arc<User>>;

#[derive(Serialize, Deserialize)]
struct Compact<U> {
    users: U,
    ids_sha256: String,
    groups: BTreeMap<Str, Group<Vec<u32>>>,
}

fn ids_digest(users: &Users) -> String {
    let mut h = ring::digest::Context::new(&ring::digest::SHA256);
    for id in users.keys() {
        h.update(&(id.len() as u64).to_le_bytes());
        h.update(id.as_bytes());
    }
    URL_SAFE_NO_PAD.encode(h.finish())
}

/// Members without a user record are left out, as `ScimStore::intern` does.
fn to_gaps<'a>(ids: &[&str], members: impl Iterator<Item = &'a Str>) -> Vec<u32> {
    let mut gaps = Vec::new();
    // Both sides are sorted, so each search starts after the last hit.
    let (mut from, mut last) = (0, 0);
    for m in members {
        match ids[from..].binary_search(&&**m) {
            Ok(i) => {
                let pos = from + i;
                gaps.push((pos - last) as u32);
                last = pos;
                from = pos + 1;
            }
            Err(i) => from += i,
        }
    }
    gaps
}

fn from_gaps(ids: &[&Str], gaps: &[u32]) -> Result<std::collections::BTreeSet<Str>> {
    let mut pos = 0usize;
    gaps.iter()
        .enumerate()
        .map(|(i, &gap)| {
            if i > 0 && gap == 0 {
                return Err(err("compact state: repeated group member"));
            }
            pos = pos.saturating_add(gap as usize);
            ids.get(pos)
                .map(|id| Str::clone(id))
                .ok_or_else(|| err("compact state: group member out of range"))
        })
        .collect()
}

pub fn to_vec(store: &ScimStore) -> Result<Vec<u8>> {
    let ids: Vec<&str> = store.users.keys().map(|k| &**k).collect();
    let groups = store
        .groups
        .iter()
        .map(|(k, g)| (k.clone(), g.with_members(to_gaps(&ids, g.members.iter()))))
        .collect();
    Ok(serde_json::to_vec(&Compact {
        users: &store.users,
        ids_sha256: ids_digest(&store.users),
        groups,
    })?)
}

pub fn from_slice(json: &[u8]) -> Result<ScimStore> {
    let c: Compact<Users> = serde_json::from_slice(json)?;
    if c.ids_sha256 != ids_digest(&c.users) {
        return Err(err(
            "compact state: user ids do not match ids_sha256 (edited by hand?)",
        ));
    }
    let ids: Vec<&Str> = c.users.keys().collect();
    let groups = c
        .groups
        .into_iter()
        .map(|(k, g)| {
            let members = from_gaps(&ids, &g.members)?;
            Ok((k, Arc::new(g.with_members(members))))
        })
        .collect::<Result<_>>()?;
    Ok(ScimStore {
        users: c.users,
        groups,
        access: Default::default(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{json, Value};

    /// `n` users u000.., and one group per entry of `groups`.
    fn store(n: usize, groups: &[&[usize]]) -> ScimStore {
        let mut s = ScimStore::default();
        for i in 0..n {
            let body = json!({"userName": format!("{i}@x.com"), "externalId": format!("e{i}")});
            crate::scim::create_user(&mut s, &body, &format!("u{i:03}")).unwrap();
        }
        for (g, members) in groups.iter().enumerate() {
            let members: Vec<_> = members
                .iter()
                .map(|i| json!({"value": format!("u{i:03}")}))
                .collect();
            let body =
                json!({"displayName": format!("g{g}"), "externalId": "x", "members": members});
            crate::scim::create_group(&mut s, &body, &format!("g{g}")).unwrap();
        }
        s
    }

    fn edited(s: &ScimStore, f: impl FnOnce(&mut Value)) -> Result<ScimStore> {
        let mut v: Value = serde_json::from_slice(&to_vec(s).unwrap()).unwrap();
        f(&mut v);
        from_slice(&serde_json::to_vec(&v).unwrap())
    }

    #[test]
    fn roundtrips_every_membership_shape() {
        let all: Vec<usize> = (0..300).collect();
        for s in [
            store(0, &[&[]]),
            store(1, &[&[0], &[]]),
            store(300, &[&[], &[0], &[299], &[0, 299], &[3, 20, 40], &all]),
        ] {
            assert_eq!(from_slice(&to_vec(&s).unwrap()).unwrap(), s);
        }
        let v: Value =
            serde_json::from_slice(&to_vec(&store(50, &[&[3, 20, 40]])).unwrap()).unwrap();
        assert_eq!(v["groups"]["g0"]["members"], json!([3, 17, 20]));
    }

    #[test]
    fn every_subset_roundtrips() {
        for mask in 0u32..1 << 8 {
            let m: Vec<usize> = (0..8).filter(|i| mask >> i & 1 == 1).collect();
            let s = store(8, &[&m]);
            assert_eq!(from_slice(&to_vec(&s).unwrap()).unwrap(), s);
        }
    }

    #[test]
    fn members_without_a_user_are_dropped() {
        let mut s = store(5, &[&[1, 3]]);
        let want = s.clone();
        let g = Arc::make_mut(s.groups.values_mut().next().unwrap());
        for ghost in ["a", "u002x", "z"] {
            g.members.insert(ghost.into());
        }
        assert_eq!(from_slice(&to_vec(&s).unwrap()).unwrap(), want);
    }

    /// A changed id list must never shift a membership onto another user.
    #[test]
    fn changed_user_list_is_rejected() {
        let s = store(10, &[&[4, 7]]);
        assert!(edited(&s, |_| {}).is_ok());
        let remove = |v: &mut Value, id: &str| v["users"].as_object_mut().unwrap().remove(id);
        assert!(edited(&s, |v| drop(remove(v, "u002"))).is_err());
        assert!(edited(&s, |v| {
            let u = remove(v, "u002").unwrap();
            v["users"]["u999"] = u;
        })
        .is_err());
        assert!(edited(&s, |v| drop(
            v.as_object_mut().unwrap().remove("ids_sha256")
        ))
        .is_err());
    }

    #[test]
    fn corrupt_members_are_rejected() {
        let s = store(10, &[&[4, 7]]);
        for bad in [
            json!([10]),
            json!([4, 6]),
            json!([4, 0]),
            json!([u32::MAX, u32::MAX]),
            json!([-1]),
            json!([4294967296u64]),
            json!(["u004"]),
        ] {
            let r = edited(&s, |v| v["groups"]["g0"]["members"] = bad.clone());
            assert!(r.is_err(), "{bad}");
        }
        // A reader that expects ids refuses the numbers.
        assert!(serde_json::from_slice::<ScimStore>(&to_vec(&s).unwrap()).is_err());
    }
}
