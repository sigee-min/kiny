//! Secret <-> memory synchronisation: initial load, watch loop with
//! backoff, and optimistic-locking writes for SCIM mutations.

use std::sync::Arc;
use std::time::Duration;

use bytes::{Buf, BytesMut};
use http_body_util::BodyExt;
use serde::Deserialize;
use serde_json::Value;
use tokio::sync::{mpsc, oneshot};

use crate::app::Shared;
use crate::kube::{decode_secret, MetaOnly, PatchOutcome};
use crate::scim::ScimError;
use crate::state::{rv_is_newer, ScimStore};
use crate::util::{err, unix_now, Result};
use crate::{error, info, warn};

const MAX_LINE: usize = 4 << 20;
const MAX_BATCH: usize = 64;
const WRITE_QUEUE: usize = 256;

#[derive(Deserialize)]
struct WatchEvent<'a> {
    #[serde(rename = "type", borrow)]
    kind: &'a str,
    /// Kept unparsed until we know the event is worth decoding.
    #[serde(borrow)]
    object: &'a serde_json::value::RawValue,
}

/// Background task: keep `shared.snapshot` in sync with the Secret.
pub async fn run_watcher(shared: Arc<Shared>) {
    let mut backoff = Duration::from_millis(250);
    loop {
        match load_and_watch(&shared).await {
            Ok(()) => backoff = Duration::from_millis(250),
            Err(e) => {
                warn!("state watch: {e}; retrying in {backoff:?}");
                tokio::time::sleep(backoff).await;
                backoff = (backoff * 2).min(Duration::from_secs(30));
            }
        }
    }
}

async fn initial_load(shared: &Shared) -> Result<String> {
    let (store, rv) = match shared.read_state().await? {
        Some(s) => s,
        None => {
            info!("state Secret not found; creating an empty one");
            shared.kube.create_secret(&ScimStore::default()).await?
        }
    };
    shared.apply_state(store, rv.clone());
    shared.mark_synced();
    Ok(rv)
}

/// Full GET followed by a watch from that resourceVersion. Returns Ok on a
/// clean server-side timeout so the caller restarts without backoff.
async fn load_and_watch(shared: &Shared) -> Result<()> {
    let mut rv = initial_load(shared).await?;
    loop {
        let resp = shared.kube.watch_secret(&rv).await?;
        let mut body = resp.into_body();
        let mut buf = BytesMut::new();
        // The server closes the window after WATCH_WINDOW_SECS; no frame for
        // longer than that means the connection is dead.
        let idle = Duration::from_secs(crate::kube::WATCH_WINDOW_SECS + 15);
        while let Some(frame) = tokio::time::timeout(idle, body.frame())
            .await
            .map_err(|_| err("watch stalled"))?
        {
            let frame = frame?;
            shared.mark_synced();
            let Some(data) = frame.data_ref() else {
                continue;
            };
            buf.extend_from_slice(data);
            while let Some(pos) = buf.iter().position(|&b| b == b'\n') {
                let line = buf.split_to(pos + 1);
                let line = &line[..pos];
                if line.iter().all(u8::is_ascii_whitespace) {
                    continue;
                }
                let ev: WatchEvent = serde_json::from_slice(line)?;
                handle_event(shared, ev, &mut rv).await?;
            }
            if buf.len() > MAX_LINE {
                return Err(err("watch event too large"));
            }
            // A large event leaves a large buffer behind; don't keep it
            // for the rest of the watch window.
            if buf.is_empty() && buf.capacity() > 64 * 1024 {
                buf = BytesMut::new();
            }
        }
        // Clean end of a watch window (timeoutSeconds): continue from rv.
        shared.mark_synced();
        if buf.has_remaining() {
            return Err(err("watch stream ended mid-event"));
        }
    }
}

async fn handle_event(shared: &Shared, ev: WatchEvent<'_>, rv: &mut String) -> Result<()> {
    let obj = ev.object.get().as_bytes();
    match ev.kind {
        "ADDED" | "MODIFIED" => {
            let new_rv = serde_json::from_slice::<MetaOnly>(obj)?
                .metadata
                .resource_version;
            // The echo of our own write (already applied by the writer) and
            // other stale events are not decoded at all.
            let newer = || rv_is_newer(&new_rv, &shared.snapshot.load().resource_version);
            if newer() {
                let _gate = shared.write_gate.lock().await;
                if newer() {
                    let (store, new_rv) = match decode_secret(obj) {
                        Ok(v) => v,
                        Err(e) => {
                            shared.state_unreadable();
                            return Err(e);
                        }
                    };
                    shared.apply_state(store, new_rv);
                }
            }
            *rv = new_rv;
        }
        "BOOKMARK" => {
            let m: MetaOnly = serde_json::from_slice(obj)?;
            if !m.metadata.resource_version.is_empty() {
                *rv = m.metadata.resource_version;
            }
        }
        "DELETED" => {
            error!("state Secret was deleted; keeping last known state and re-creating");
            return Err(err("secret deleted"));
        }
        "ERROR" => {
            let v: Value = serde_json::from_slice(obj)?;
            let code = v.get("code").and_then(|c| c.as_u64()).unwrap_or(0);
            let msg = v.get("message").and_then(|c| c.as_str()).unwrap_or("");
            return Err(err(format!("watch error {code}: {msg}")));
        }
        other => warn!("unknown watch event type {other}"),
    }
    Ok(())
}

/// A SCIM mutation. Must be atomic: on `Err` it leaves the store untouched
/// (all resource functions in `scim.rs` validate before mutating). It may
/// be re-run on a fresher state after a 409.
pub type Op = Box<dyn FnMut(&mut ScimStore) -> Result<Value, ScimError> + Send>;

pub struct WriteReq {
    /// SCIM id of the user or group it changes, if it exists already.
    id: Option<String>,
    op: Op,
    reply: oneshot::Sender<Result<Value, ScimError>>,
}

pub fn write_channel() -> (mpsc::Sender<WriteReq>, mpsc::Receiver<WriteReq>) {
    mpsc::channel(WRITE_QUEUE)
}

/// Queue a mutation for this replica's writer task and wait for the outcome.
pub async fn mutate(
    shared: &Shared,
    id: Option<&str>,
    op: impl FnMut(&mut ScimStore) -> Result<Value, ScimError> + Send + 'static,
) -> Result<Value, ScimError> {
    if !shared
        .state_loaded
        .load(std::sync::atomic::Ordering::Acquire)
    {
        return Err(ScimError::unavailable("state not loaded yet"));
    }
    let (reply, rx) = oneshot::channel();
    shared
        .writer
        .send(WriteReq {
            id: id.map(str::to_owned),
            op: Box::new(op),
            reply,
        })
        .await
        .map_err(|_| ScimError::unavailable("writer stopped"))?;
    rx.await
        .map_err(|_| ScimError::unavailable("writer stopped"))?
}

/// Single writer per replica with group commit: every mutation queued while
/// the previous PATCH was in flight is applied and persisted in one write.
/// This keeps the Secret write rate at one per round-trip per replica and
/// lets a replica that lost a race catch up with a single successful write.
pub async fn run_writer(shared: Arc<Shared>, mut rx: mpsc::Receiver<WriteReq>) {
    while let Some(first) = rx.recv().await {
        let mut batch = vec![first];
        while batch.len() < MAX_BATCH {
            match rx.try_recv() {
                Ok(r) => batch.push(r),
                Err(_) => break,
            }
        }
        while !batch.is_empty() {
            let results = commit(&shared, &mut batch).await;
            for (req, res) in batch.drain(..results.len()).zip(results) {
                let _ = req.reply.send(res);
            }
        }
    }
}

/// Run the batch on `next` until something would touch a user or group again
/// whose access an earlier operation reduced. Each replica acts on the states
/// it sees, so a deactivation must reach them even if it is undone at once.
fn run_batch(batch: &mut [WriteReq], next: &mut ScimStore) -> Vec<Result<Value, ScimError>> {
    let mut reduced: Vec<&str> = Vec::new();
    let mut results = Vec::with_capacity(batch.len());
    for WriteReq { id, op, .. } in batch {
        let Some(id) = id.as_deref() else {
            results.push(op(next));
            continue;
        };
        if reduced.contains(&id) {
            break;
        }
        let (user, group) = (next.users.get(id).cloned(), next.groups.get(id).cloned());
        results.push(op(next));
        let user_kept = user.is_none_or(|u| {
            let now = next.users.get(id);
            !u.active || now.is_some_and(|n| n.active && n.user_name == u.user_name)
        });
        let group_kept = group.is_none_or(|g| {
            let same = |n: &std::sync::Arc<crate::state::Group>| {
                n.display_name == g.display_name && g.members.is_subset(&n.members)
            };
            next.groups.get(id).is_some_and(same)
        });
        if !user_kept || !group_kept {
            reduced.push(id);
        }
    }
    results
}

/// After a write that failed without a clear answer: was it stored? What was
/// must be in the audit log all the same.
async fn written_after_all(shared: &Shared, base: &ScimStore, next: &ScimStore) -> bool {
    match shared.read_state().await {
        Ok(Some((now, rv))) => {
            let all = now == *next;
            let stored = ScimStore {
                access: std::sync::Arc::new(crate::access::AccessDoc {
                    requests: crate::access::changes(base, next)
                        .filter(|r| now.access.requests.contains(r))
                        .cloned()
                        .collect(),
                }),
                ..Default::default()
            };
            shared.apply_state(now, rv);
            audit_access(shared, base, &stored).await;
            all
        }
        _ => {
            for r in crate::access::changes(base, next) {
                let event = crate::audit::access_event(r);
                error!("unknown whether this was stored: {event}");
            }
            false
        }
    }
}

/// Record every request whose status changed in a write of ours. Only the
/// replica that wrote it does this, so each change is logged once.
async fn audit_access(shared: &Shared, old: &ScimStore, new: &ScimStore) {
    for r in crate::access::changes(old, new) {
        let event = crate::audit::access_event(r);
        if !shared.audit.record(&event).await {
            error!("audit log unavailable; not recorded: {event}");
        }
        shared.notifier.send(r);
    }
}

/// Answers for the first operations of the batch, at least one; the others
/// are for the next write.
async fn commit(shared: &Shared, batch: &mut [WriteReq]) -> Vec<Result<Value, ScimError>> {
    let n = batch.len();
    let fail = |e: ScimError| (0..n).map(|_| Err(e.clone())).collect::<Vec<_>>();
    let snap = shared.snapshot.load_full();
    let (mut base, mut rv) = (snap.raw.clone(), snap.resource_version.clone());
    drop(snap);

    for attempt in 0..=shared.cfg.state_write_max_retries {
        let mut next = base.clone();
        let results = run_batch(batch, &mut next);
        crate::access::settle(&mut next, &shared.identity.policy, unix_now());
        if next == base {
            // Nothing to write *relative to our view*. That view may be stale
            // (another replica just changed the Secret), so a no-op such as
            // "deactivate an already inactive user" must be confirmed against
            // the live object before we report success.
            match shared.read_state().await {
                Ok(Some((_, r))) if r == rv => return results,
                Ok(Some((s, r))) => {
                    shared.apply_state(s.clone(), r.clone());
                    base = s;
                    rv = r;
                    continue;
                }
                Ok(None) => return fail(ScimError::unavailable("state Secret missing")),
                Err(e) => {
                    error!("re-reading state: {e}");
                    return fail(ScimError::unavailable("failed to re-read state"));
                }
            }
        }
        let gate = shared.write_gate.lock().await;
        match shared.kube.patch_secret(&next, &base, &rv).await {
            Ok(PatchOutcome::Updated(new_rv)) => {
                // The apiserver stored exactly `next`: no need to decode it back.
                shared.apply_state(next.clone(), new_rv);
                drop(gate);
                audit_access(shared, &base, &next).await;
                return results;
            }
            Ok(PatchOutcome::Conflict) => {
                drop(gate);
                info!("state write conflict at rv {rv} ({n} ops); re-reading");
                // Back off *before* re-reading so the precondition we send
                // next is as fresh as possible; jitter de-syncs replicas.
                tokio::time::sleep(Duration::from_millis(jitter_ms(20 << attempt.min(5)))).await;
                match shared.read_state().await {
                    Ok(Some((s, r))) => {
                        shared.apply_state(s.clone(), r.clone());
                        base = s;
                        rv = r;
                    }
                    Ok(None) => return fail(ScimError::unavailable("state Secret missing")),
                    Err(e) => {
                        error!("re-reading state: {e}");
                        return fail(ScimError::unavailable("failed to re-read state"));
                    }
                }
            }
            Err(e) => {
                drop(gate);
                error!("persisting state: {e}");
                if written_after_all(shared, &base, &next).await {
                    return results;
                }
                return fail(ScimError::unavailable("failed to persist state"));
            }
        }
    }
    fail(ScimError::unavailable(
        "too many concurrent modifications, retry",
    ))
}

/// Uniform random value in `[max/2, max]`.
fn jitter_ms(max: u64) -> u64 {
    use ring::rand::SecureRandom;
    let mut b = [0u8; 2];
    let _ = ring::rand::SystemRandom::new().fill(&mut b);
    max / 2 + u64::from(u16::from_le_bytes(b)) % (max / 2 + 1)
}

/// Ends grants on time and stops serving a state that can no longer be
/// kept current. Wakes at the next expiry, and at least every few seconds
/// so that a changed wall clock or a new snapshot is noticed.
pub async fn run_clock(shared: Arc<Shared>) {
    const TICK: u64 = 5;
    loop {
        shared.expire_grants();
        shared.check_staleness();
        let next = shared.snapshot.load().next_expiry;
        let wait = next.map_or(TICK, |t| t.saturating_sub(unix_now()).min(TICK));
        if wait <= 1 {
            // Close to an expiry: poll finely enough to hit the second.
            tokio::time::sleep(Duration::from_millis(100)).await;
        } else {
            tokio::time::sleep(Duration::from_secs(wait) - Duration::from_millis(900)).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::access::tests::store;
    use crate::scim::{patch_group, patch_user};
    use serde_json::json;

    fn req(
        id: Option<&str>,
        op: impl FnMut(&mut ScimStore) -> Result<Value, ScimError> + Send + 'static,
    ) -> WriteReq {
        WriteReq {
            id: id.map(str::to_owned),
            op: Box::new(op),
            reply: oneshot::channel().0,
        }
    }

    fn active(id: &'static str, on: bool) -> WriteReq {
        let b = json!({"Operations": [{"op": "replace", "path": "active", "value": on}]});
        req(Some(id), move |s| patch_user(s, id, &b))
    }

    fn member(op: &str, id: &'static str) -> WriteReq {
        let b = json!({"Operations": [{"op": op, "path": "members", "value": [{"value": id}]}]});
        req(Some("dev"), move |s| {
            patch_group(s, "dev", &b).map(|_| Value::Null)
        })
    }

    #[test]
    fn a_reduction_is_written_before_it_is_undone() {
        let mut s = store();
        let mut batch = vec![
            active("ann", false),
            active("dan", true),
            active("ann", true),
        ];
        assert_eq!(run_batch(&mut batch, &mut s).len(), 2);
        assert!(!s.users["ann"].active);
        assert_eq!(run_batch(&mut batch[2..], &mut s).len(), 1);
        assert!(s.users["ann"].active);

        let mut batch = vec![member("remove", "ann"), member("add", "ann")];
        assert_eq!(run_batch(&mut batch, &mut s).len(), 1);
        assert!(!s.groups["dev"].members.contains("ann"));

        // Nothing is lost by adding, so a bulk import is still one write.
        let mut batch = vec![
            member("add", "ann"),
            member("add", "bob"),
            member("add", "sam"),
        ];
        assert_eq!(run_batch(&mut batch, &mut s).len(), 3);
    }
}
