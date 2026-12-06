//! Process-wide shared state.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use arc_swap::ArcSwap;

use crate::config::Config;
use crate::info;
use crate::kube::KubeClient;
use crate::oidc::Oidc;
use crate::proxy::Upstream;
use crate::state::{
    revoked_users, rv_is_newer, IdentityCfg, ScimStore, SessionTracker, StateSnapshot,
};

pub struct Shared {
    pub cfg: Config,
    pub snapshot: ArcSwap<StateSnapshot>,
    pub sessions: SessionTracker,
    pub kube: Arc<KubeClient>,
    pub oidc: Oidc,
    pub upstream: Upstream,
    pub identity: IdentityCfg,
    pub state_loaded: AtomicBool,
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
    ) -> crate::util::Result<Self> {
        let upstream = Upstream::parse(&cfg.k8s_api_url).map_err(crate::util::err)?;
        let identity = IdentityCfg {
            group_prefix: cfg.group_prefix.clone(),
            system_authenticated: cfg.impersonate_system_authenticated,
        };
        Ok(Shared {
            cfg,
            upstream,
            identity,
            snapshot: ArcSwap::from_pointee(StateSnapshot::default()),
            sessions: SessionTracker::default(),
            kube,
            oidc,
            state_loaded: AtomicBool::new(false),
            write_gate: tokio::sync::Mutex::new(()),
            writer,
        })
    }

    pub fn ready(&self) -> bool {
        self.state_loaded.load(Ordering::Acquire) && self.oidc.ready()
    }

    /// A newer state exists that this replica can't decode (a format from a
    /// later version, or corruption). Serving the last snapshot could keep a
    /// revoked user authorised, so fail closed: not ready (proxy and SCIM
    /// answer 503) and every live session cancelled, until a state loads.
    pub fn state_unreadable(&self) {
        if self.state_loaded.swap(false, Ordering::AcqRel) {
            let n = self.sessions.revoke_all();
            crate::error!("state Secret unreadable: not ready, {n} live sessions terminated");
        }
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
        let new = Arc::new(StateSnapshot::build_from(
            Some(&old),
            store,
            resource_version,
            &self.identity,
        ));
        self.snapshot.store(new.clone());
        for user_id in revoked_users(&old, &new) {
            if self.sessions.revoke(&user_id) {
                info!("access revoked for user {user_id}: active sessions terminated");
            }
        }
        if first {
            self.state_loaded.store(true, Ordering::Release);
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
