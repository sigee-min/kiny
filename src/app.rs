//! Process-wide shared state.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use arc_swap::ArcSwap;

use crate::clusters::Target;
use crate::config::Config;
use crate::info;
use crate::kube::KubeClient;
use crate::oidc::Oidc;
use crate::state::{
    ended_grants, revoked_users, rv_is_newer, IdentityCfg, ScimStore, SessionTracker,
    StateSnapshot, Str,
};

pub struct Shared {
    pub cfg: Config,
    pub snapshot: ArcSwap<StateSnapshot>,
    pub sessions: SessionTracker,
    pub kube: Arc<KubeClient>,
    pub oidc: Oidc,
    /// Same order as `identity.policy.clusters`.
    pub targets: Vec<Target>,
    pub notifier: crate::notify::Notifier,
    /// Wakes dashboards waiting for a change.
    pub changed: tokio::sync::Notify,
    pub identity: IdentityCfg,
    pub state_loaded: AtomicBool,
    pub audit: crate::audit::Audit,
    /// Requests and streams each user has open.
    pub open: Arc<crate::server::Counts<Str>>,
    pub memory: crate::server::Memory,
    /// Access changes each user made in the current minute.
    writes: std::sync::Mutex<(u64, HashMap<Str, u32>)>,
    /// Last proof that the watch is alive.
    synced: std::sync::Mutex<std::time::Instant>,
    /// Held by the writer from sending a PATCH until its result is applied.
    /// The watcher takes it before decoding an event, so the echo of our
    /// own write is recognised (same resourceVersion) instead of decoded.
    pub write_gate: tokio::sync::Mutex<()>,
    /// Queue to this replica's single writer task (see `sync::run_writer`).
    /// Cross-replica safety comes from the resourceVersion precondition.
    pub writer: tokio::sync::mpsc::Sender<crate::sync::WriteReq>,
}

impl Shared {
    pub fn new(
        cfg: Config,
        kube: Arc<KubeClient>,
        oidc: Oidc,
        writer: tokio::sync::mpsc::Sender<crate::sync::WriteReq>,
        audit: crate::audit::Audit,
    ) -> crate::util::Result<Self> {
        let policy = match &cfg.policy_path {
            Some(p) => crate::access::Policy::load(p)?,
            None => crate::access::Policy::parse(b"{}")?,
        };
        let target = |c| Target::new(c, &kube, &cfg.k8s_api_url, &cfg.clusters_dir);
        let targets = policy
            .clusters
            .iter()
            .map(target)
            .collect::<Result<_, _>>()?;
        let notifier = crate::notify::Notifier::new(&cfg)?;
        let identity = IdentityCfg {
            policy,
            group_prefix: cfg.group_prefix.clone(),
            system_authenticated: cfg.impersonate_system_authenticated,
        };
        Ok(Shared {
            cfg,
            targets,
            notifier,
            changed: tokio::sync::Notify::new(),
            identity,
            snapshot: ArcSwap::from_pointee(StateSnapshot::default()),
            sessions: SessionTracker::default(),
            kube,
            oidc,
            state_loaded: AtomicBool::new(false),
            audit,
            open: Default::default(),
            memory: Default::default(),
            writes: Default::default(),
            synced: std::sync::Mutex::new(std::time::Instant::now()),
            write_gate: tokio::sync::Mutex::new(()),
            writer,
        })
    }

    pub fn ready(&self) -> bool {
        self.state_loaded.load(Ordering::Acquire) && self.oidc.ready()
    }

    /// Everyone's writes, the IdP's too, go through one Secret: nobody may
    /// keep it busy.
    pub fn may_write(&self, user_id: &Str) -> bool {
        const PER_MINUTE: u32 = 30;
        let minute = crate::util::unix_now() / 60;
        let mut w = self.writes.lock().unwrap_or_else(|p| p.into_inner());
        if w.0 != minute {
            *w = (minute, HashMap::new());
        }
        let n = w.1.entry(user_id.clone()).or_insert(0);
        *n += 1;
        *n <= PER_MINUTE
    }

    /// GET the state; `Ok(None)` if there is no Secret.
    pub async fn read_state(&self) -> crate::util::Result<Option<(ScimStore, String)>> {
        let Some(json) = self.kube.get_secret().await? else {
            return Ok(None);
        };
        match crate::kube::decode_secret(&json) {
            Ok(v) => Ok(Some(v)),
            Err(e) => {
                self.state_unreadable();
                Err(e)
            }
        }
    }

    /// A newer state exists that this replica can't decode (a format from a
    /// later version, or corruption). Serving the last snapshot could keep a
    /// revoked user authorised, so fail closed: not ready (proxy and SCIM
    /// answer 503) and every live session cancelled, until a state loads.
    pub fn state_unreadable(&self) {
        self.fail_closed("state Secret unreadable");
    }

    fn fail_closed(&self, why: &str) {
        if self.state_loaded.swap(false, Ordering::AcqRel) {
            let n = self.sessions.revoke_all();
            crate::error!("{why}: not ready, {n} live sessions terminated");
        }
    }

    pub fn mark_synced(&self) {
        *self.synced.lock().unwrap_or_else(|p| p.into_inner()) = std::time::Instant::now();
    }

    pub fn synced_ago(&self) -> std::time::Duration {
        self.synced
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .elapsed()
    }

    /// Proxied requests can keep working while the Secret can't be watched
    /// (its RBAC was removed, say), and revocations would then go unseen.
    pub fn check_staleness(&self) {
        if self.synced_ago() > self.cfg.state_max_staleness {
            self.fail_closed("state could not be refreshed in time");
        }
    }

    /// Rebuild the snapshot once a grant in it has ended. Also called before
    /// each request, so none is authorised by an expired grant even if the
    /// timer is late. Nothing here awaits and the runtime is
    /// single-threaded, so it can't interleave with `apply_state`.
    pub fn expire_grants(&self) {
        let old = self.snapshot.load();
        if old.next_expiry.is_none_or(|t| crate::util::unix_now() < t) {
            return;
        }
        let new = StateSnapshot::build_from(
            Some(&old),
            old.raw.clone(),
            old.resource_version.clone(),
            &self.identity,
        );
        self.install(&old, new);
    }

    fn install(&self, old: &StateSnapshot, new: StateSnapshot) {
        let new = Arc::new(new);
        self.snapshot.store(new.clone());
        for user_id in revoked_users(old, &new) {
            if self.sessions.revoke(&user_id, None) {
                info!("access reduced for user {user_id}: active sessions terminated");
            }
        }
        for (user_id, cluster) in ended_grants(old, &new) {
            if self.sessions.revoke(&user_id, Some(&cluster)) {
                info!("grant of user {user_id} ended: sessions in {cluster} terminated");
            }
        }
        let clusters = &self.identity.policy.clusters;
        if clusters.iter().any(|c| !c.groups.is_empty()) {
            self.sessions.keep(|user_id, cluster| {
                let c = clusters.iter().find(|c| *c.name == *cluster);
                c.is_some_and(|c| new.may_enter(user_id, c))
            });
        }
        self.changed.notify_waiters();
    }

    /// Install a new state if it is newer than the current one, then cancel
    /// live sessions of users who lost access. Returns whether it applied.
    pub fn apply_state(&self, mut store: ScimStore, resource_version: String) -> bool {
        let old = self.snapshot.load_full();
        let first = !self.state_loaded.load(Ordering::Acquire);
        if !first && !rv_is_newer(&resource_version, &old.resource_version) {
            return false;
        }
        store.share_with(&old.raw);
        let new = StateSnapshot::build_from(Some(&old), store, resource_version, &self.identity);
        self.install(&old, new);
        if first {
            self.state_loaded.store(true, Ordering::Release);
            let new = self.snapshot.load();
            info!(
                "state loaded: {} users, {} groups (rv {})",
                new.raw.users.len(),
                new.raw.groups.len(),
                new.resource_version
            );
        }
        true
    }
}
