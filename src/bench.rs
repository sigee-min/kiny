//! Allocation and timing benchmarks for the hot paths. Not run by default:
//!
//! ```text
//! cargo test --release bench -- --ignored --nocapture --test-threads=1
//! ```

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::hint::black_box;
use std::time::Instant;

use base64::{engine::general_purpose::STANDARD as B64, Engine};
use hyper::header::{HeaderMap, HeaderValue};
use serde_json::json;

use crate::state::{ScimStore, SessionTracker, StateSnapshot};

// ------------------------------------------------ counting allocator

struct Counting;

thread_local! {
    static ALLOCS: Cell<u64> = const { Cell::new(0) };
    static LIVE: Cell<i64> = const { Cell::new(0) };
    static PEAK: Cell<i64> = const { Cell::new(0) };
}

fn bump_peak() {
    let l = LIVE.try_with(Cell::get).unwrap_or(0);
    let _ = PEAK.try_with(|p| p.set(p.get().max(l)));
}

unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        let _ = ALLOCS.try_with(|c| c.set(c.get() + 1));
        let _ = LIVE.try_with(|c| c.set(c.get() + l.size() as i64));
        bump_peak();
        System.alloc(l)
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        let _ = LIVE.try_with(|c| c.set(c.get() - l.size() as i64));
        System.dealloc(p, l)
    }
    unsafe fn realloc(&self, p: *mut u8, l: Layout, n: usize) -> *mut u8 {
        let _ = ALLOCS.try_with(|c| c.set(c.get() + 1));
        let _ = LIVE.try_with(|c| c.set(c.get() + n as i64 - l.size() as i64));
        bump_peak();
        System.realloc(p, l, n)
    }
}

#[global_allocator]
static GLOBAL: Counting = Counting;

fn allocs() -> u64 {
    ALLOCS.with(Cell::get)
}
fn live() -> i64 {
    LIVE.with(Cell::get)
}

// ------------------------------------------------ fixtures

pub const USERS: usize = 3000;
const GROUPS: usize = 60;

/// Okta-shaped store: every user has name + one email and is in 3 groups.
pub fn big_store() -> ScimStore {
    let mut s = ScimStore::default();
    for i in 0..USERS {
        let body = json!({
            "userName": format!("user{i}@company.com"),
            "externalId": format!("00u{i:016}"),
            "displayName": format!("User Number{i}"),
            "name": {"givenName": "User", "familyName": format!("Number{i}"), "formatted": format!("User Number{i}")},
            "emails": [{"value": format!("user{i}@company.com"), "type": "work", "primary": true}],
            "active": true,
        });
        crate::scim::create_user(
            &mut s,
            &body,
            &format!("{i:08x}-0000-4000-8000-000000000000"),
        )
        .unwrap();
    }
    let ids: Vec<crate::state::Str> = s.users.keys().cloned().collect();
    for g in 0..GROUPS {
        let members: Vec<_> = ids
            .iter()
            .enumerate()
            .filter(|(i, _)| i % (GROUPS / 3) == g % (GROUPS / 3))
            .map(|(_, id)| json!({"value": &**id}))
            .collect();
        crate::scim::create_group(
            &mut s,
            &json!({"displayName": format!("team-{g:02}"), "members": members}),
            &format!("g{g:03}"),
        )
        .unwrap();
    }
    s
}

fn request_headers() -> HeaderMap {
    let mut h = HeaderMap::new();
    h.insert("host", HeaderValue::from_static("kiny.example.com"));
    h.insert(
        "user-agent",
        HeaderValue::from_static("kubectl/v1.34.0 (linux/amd64) kubernetes/abcdef"),
    );
    h.insert(
        "accept",
        HeaderValue::from_static("application/json;as=Table;v=v1;g=meta.k8s.io,application/json"),
    );
    h.insert(
        "authorization",
        HeaderValue::from_static("Bearer eyJhbGciOiJSUzI1NiJ9.payload.signature"),
    );
    h.insert("kubectl-command", HeaderValue::from_static("kubectl get"));
    h.insert(
        "kubectl-session",
        HeaderValue::from_static("0d7d3c2e-1b7a-4f37-9a8a-2c1f8c9b7e11"),
    );
    h.insert("accept-encoding", HeaderValue::from_static("gzip"));
    h
}

fn report(name: &str, iters: u32, t: Instant, a0: u64) {
    let ns = t.elapsed().as_nanos() as f64 / f64::from(iters);
    let a = (allocs() - a0) as f64 / f64::from(iters);
    println!("{name:<38} {ns:>10.0} ns/op {a:>8.1} allocs/op");
}

// ------------------------------------------------ benchmarks

#[test]
#[ignore]
fn bench_snapshot_memory() {
    // Measure what a replica holds after loading the Secret: decode + intern.
    let big = big_store();
    let json = serde_json::to_vec(&big).unwrap();
    let gz = crate::kube::encode_state(&big).unwrap();
    println!(
        "stored state: {} KiB JSON -> {} KiB gzip",
        json.len() / 1024,
        gz.len() / 1024
    );
    let secret = format!(
        r#"{{"metadata":{{"resourceVersion":"1"}},"data":{{"state.json":"{}"}}}}"#,
        B64.encode(&gz)
    );
    let l0 = live();
    let (store, rv) = crate::kube::decode_secret(secret.as_bytes()).unwrap();
    let store_bytes = live() - l0;
    let snap = StateSnapshot::build(store, rv, &Default::default());
    let total = live() - l0;
    println!(
        "snapshot {USERS} users ({} KiB JSON): store {} KiB, index {} KiB, total {} KiB",
        json.len() / 1024,
        store_bytes / 1024,
        (total - store_bytes) / 1024,
        total / 1024
    );
    black_box(snap);
}

#[test]
#[ignore]
fn bench_request_path() {
    let snap = StateSnapshot::build(big_store(), "1".into(), &Default::default());
    let sessions = SessionTracker::default();
    let up = crate::proxy::Upstream::parse("https://10.96.0.1:443").unwrap();
    let auth = HeaderValue::from_static("Bearer sa-token-value");
    let snap = arc_swap::ArcSwap::from_pointee(snap);
    let uri: hyper::Uri = "/api/v1/namespaces/default/pods?limit=500".parse().unwrap();
    let base = request_headers();
    let iters = 200_000u32;
    // Warm up the session map so the steady state is measured.
    let policy = crate::access::Policy::parse(b"{}").unwrap();
    let (cluster, key) = (&policy.clusters[0], "local".into());
    let authorize = |name: &str| {
        crate::proxy::authorize(|| snap.load_full(), &sessions, name, cluster, &key).unwrap()
    };
    authorize("USER1234@company.com");
    let (t, a0) = (Instant::now(), allocs());
    for i in 0..iters {
        let name = if i % 2 == 0 {
            "USER1234@company.com"
        } else {
            "user1234@company.com"
        };
        let (now, access, cancel) = authorize(black_box(name));
        let mut h = base.clone();
        crate::proxy::sanitize_request_headers(&mut h, false);
        crate::proxy::inject_identity(
            &mut h,
            &access,
            now.granted_groups(&access, "local"),
            auth.clone(),
        )
        .unwrap();
        let u = up.uri(uri.path_and_query().unwrap(), 0).unwrap();
        black_box((h, u, cancel));
    }
    report("request path (lookup..upstream uri)", iters, t, a0);
    let (t, a0) = (Instant::now(), allocs());
    for _ in 0..iters {
        black_box(base.clone());
    }
    report("  of which HeaderMap clone (scaffold)", iters, t, a0);
    let tok = "x".repeat(900);
    let (t, a0) = (Instant::now(), allocs());
    for _ in 0..iters {
        black_box(ring::digest::digest(
            &ring::digest::SHA256,
            black_box(tok.as_bytes()),
        ));
    }
    report("token cache key (sha256, 900 B)", iters, t, a0);
}

#[test]
#[ignore]
fn bench_write_path() {
    let snap = StateSnapshot::build(big_store(), "1".into(), &Default::default());
    let iters = 20u32;
    // apiserver echoes the whole object back; we only need its resourceVersion
    let echoed = format!(
        r#"{{"kind":"Secret","metadata":{{"name":"kiny-state","resourceVersion":"12346"}},"data":{{"state.json":"{}"}}}}"#,
        B64.encode(crate::kube::encode_state(&snap.raw).unwrap())
    );
    let icfg = crate::state::IdentityCfg::default();
    let (t, a0) = (Instant::now(), allocs());
    for i in 0..iters {
        // what the writer does for one SCIM PATCH
        let mut next = snap.raw.clone();
        let id = format!("{:08x}-0000-4000-8000-000000000000", i);
        crate::scim::patch_user(
            &mut next,
            &id,
            &json!({"Operations": [{"op": "replace", "path": "active", "value": false}]}),
        )
        .unwrap();
        black_box(next == snap.raw);
        let body = crate::kube::patch_body(&next, &snap.raw, "12345").unwrap();
        let rv = crate::kube::patched_rv(echoed.as_bytes()).unwrap();
        let new = StateSnapshot::build_from(Some(&snap), next, rv, &icfg);
        black_box(crate::state::revoked_users(&snap, &new));
        black_box(body.len());
    }
    report("SCIM write (3000 users)", iters, t, a0);

    // Another replica's write arriving over the watch.
    let (t, a0) = (Instant::now(), allocs());
    for _ in 0..iters {
        let (store, rv) = crate::kube::decode_secret(echoed.as_bytes()).unwrap();
        black_box(StateSnapshot::build_from(Some(&snap), store, rv, &icfg));
    }
    report("watch event decode + rebuild", iters, t, a0);

    // Transient memory on top of the live snapshot.
    let base = live();
    PEAK.with(|p| p.set(base));
    let mut next = snap.raw.clone();
    crate::scim::patch_user(
        &mut next,
        "00000001-0000-4000-8000-000000000000",
        &json!({"Operations": [{"op": "replace", "path": "active", "value": false}]}),
    )
    .unwrap();
    let body = crate::kube::patch_body(&next, &snap.raw, "1").unwrap();
    drop(next);
    black_box(body);
    println!(
        "peak extra for one write: {} KiB",
        (PEAK.with(Cell::get) - base) / 1024
    );
    let base = live();
    PEAK.with(|p| p.set(base));
    let (store, rv) = crate::kube::decode_secret(echoed.as_bytes()).unwrap();
    black_box(StateSnapshot::build_from(Some(&snap), store, rv, &icfg));
    println!(
        "peak extra for one watch event: {} KiB",
        (PEAK.with(Cell::get) - base) / 1024
    );
}

/// Random v4-style ids (incompressible, like a real IdP) at `BENCH_USERS`
/// (default 6000) users, 60 groups of 5% each: steady-state and transient heap.
#[test]
#[ignore]
fn bench_realistic_heap() {
    use ring::rand::SecureRandom;
    let rng = ring::rand::SystemRandom::new();
    let uuid = || {
        let mut b = [0u8; 16];
        rng.fill(&mut b).unwrap();
        let h: String = b.iter().map(|x| format!("{x:02x}")).collect();
        format!(
            "{}-{}-{}-{}-{}",
            &h[..8],
            &h[8..12],
            &h[12..16],
            &h[16..20],
            &h[20..]
        )
    };
    let n: usize = std::env::var("BENCH_USERS").map_or(6000, |v| v.parse().unwrap());
    let mut s = ScimStore::default();
    let mut ids = Vec::new();
    for i in 0..n {
        let id = uuid();
        let body = json!({
            "userName": format!("first.last{i}@company.com"),
            "externalId": format!("00u{}", &uuid()[..17]),
            "displayName": format!("First Last{i}"),
            "name": {"givenName": "First", "familyName": format!("Last{i}"), "formatted": format!("First Last{i}")},
            "emails": [{"value": format!("first.last{i}@company.com"), "type": "work", "primary": true}],
            "active": true,
        });
        crate::scim::create_user(&mut s, &body, &id).unwrap();
        ids.push(id);
    }
    for g in 0..60 {
        // Random members: evenly spaced ones would flatter the gap encoding.
        let mut picked = std::collections::BTreeSet::new();
        while picked.len() < n / 20 {
            let mut b = [0u8; 4];
            rng.fill(&mut b).unwrap();
            picked.insert(u32::from_le_bytes(b) as usize % n);
        }
        let members: Vec<_> = picked.iter().map(|&i| json!({"value": ids[i]})).collect();
        crate::scim::create_group(
            &mut s,
            &json!({"displayName": format!("team-{g:02}"), "members": members}),
            &uuid(),
        )
        .unwrap();
    }
    let gz = crate::kube::encode_state(&s).unwrap();
    let secret = format!(
        r#"{{"metadata":{{"resourceVersion":"1"}},"data":{{"state.json":"{}"}}}}"#,
        B64.encode(&gz)
    );
    let t = Instant::now();
    for _ in 0..5 {
        black_box(serde_json::to_vec(&s).unwrap());
    }
    println!("  serialize: {:?}", t.elapsed() / 5);
    let t = Instant::now();
    for _ in 0..5 {
        black_box(crate::kube::encode_state(&s).unwrap());
    }
    println!("  serialize+gzip: {:?}", t.elapsed() / 5);
    let t = Instant::now();
    for _ in 0..5 {
        black_box(crate::kube::decode_secret(secret.as_bytes()).unwrap());
    }
    println!("  decode secret: {:?}", t.elapsed() / 5);
    drop(s);
    let icfg = crate::state::IdentityCfg::default();
    let l0 = live();
    let (store, rv) = crate::kube::decode_secret(secret.as_bytes()).unwrap();
    let snap = StateSnapshot::build(store, rv, &icfg);
    println!(
        "{n} users, 3 groups each: {} KiB stored, {} KiB live snapshot",
        gz.len() / 1024,
        (live() - l0) / 1024
    );
    let base = live();
    PEAK.with(|p| p.set(base));
    let mut next = snap.raw.clone();
    crate::scim::create_group(
        &mut next,
        &json!({"displayName": "extra", "members": [{"value": ids[1]}]}),
        "gx",
    )
    .unwrap();
    let body = crate::kube::patch_body(&next, &snap.raw, "1").unwrap();
    let new = StateSnapshot::build_from(Some(&snap), next, "2".into(), &icfg);
    black_box((body, &new));
    println!("write: peak +{} KiB", (PEAK.with(Cell::get) - base) / 1024);
    drop(new);
    let base = live();
    PEAK.with(|p| p.set(base));
    let (mut store, rv) = crate::kube::decode_secret(secret.as_bytes()).unwrap();
    store.share_with(&snap.raw);
    let after = StateSnapshot::build_from(Some(&snap), store, rv, &icfg);
    println!("watch event: retained +{} KiB", (live() - base) / 1024);
    black_box(after);
    println!(
        "watch event: peak +{} KiB",
        (PEAK.with(Cell::get) - base) / 1024
    );
}
