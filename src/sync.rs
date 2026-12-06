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
use crate::util::{err, Result};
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
    let (store, rv) = match shared.kube.get_secret().await? {
        Some(s) => s,
        None => {
            info!("state Secret not found; creating an empty one");
            shared.kube.create_secret(&ScimStore::default()).await?
        }
    };
    shared.apply_state(store, rv.clone());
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
    op: Op,
    reply: oneshot::Sender<Result<Value, ScimError>>,
}

pub fn write_channel() -> (mpsc::Sender<WriteReq>, mpsc::Receiver<WriteReq>) {
    mpsc::channel(WRITE_QUEUE)
}

/// Queue a mutation for this replica's writer task and wait for the outcome.
pub async fn mutate(
    shared: &Shared,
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
        let results = commit(&shared, &mut batch).await;
        for (req, res) in batch.into_iter().zip(results) {
            let _ = req.reply.send(res);
        }
    }
}

async fn commit(shared: &Shared, batch: &mut [WriteReq]) -> Vec<Result<Value, ScimError>> {
    let n = batch.len();
    let fail = |e: ScimError| (0..n).map(|_| Err(e.clone())).collect::<Vec<_>>();
    let snap = shared.snapshot.load_full();
    let (mut base, mut rv) = (snap.raw.clone(), snap.resource_version.clone());
    drop(snap);

    for attempt in 0..=shared.cfg.state_write_max_retries {
        let mut next = base.clone();
        let results: Vec<_> = batch.iter_mut().map(|r| (r.op)(&mut next)).collect();
        if next == base {
            // Nothing to write *relative to our view*. That view may be stale
            // (another replica just changed the Secret), so a no-op such as
            // "deactivate an already inactive user" must be confirmed against
            // the live object before we report success.
            match shared.kube.get_secret().await {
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
        match shared.kube.patch_secret(&next, &rv).await {
            Ok(PatchOutcome::Updated(new_rv)) => {
                // The apiserver stored exactly `next`: no need to decode it back.
                shared.apply_state(next, new_rv);
                return results;
            }
            Ok(PatchOutcome::Conflict) => {
                drop(gate);
                info!("state write conflict at rv {rv} ({n} ops); re-reading");
                // Back off *before* re-reading so the precondition we send
                // next is as fresh as possible; jitter de-syncs replicas.
                tokio::time::sleep(Duration::from_millis(jitter_ms(20 << attempt.min(5)))).await;
                match shared.kube.get_secret().await {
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
                error!("persisting state: {e}");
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
