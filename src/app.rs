//! Process-wide shared state.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use arc_swap::ArcSwap;

use crate::config::Config;
use crate::info;
use crate::kube::KubeClient;
use crate::oidc::Oidc;
use crate::state::{revoked_users, rv_is_newer, ScimStore, SessionTracker, StateSnapshot};

pub struct Shared {
    pub cfg: Config,
    pub snapshot: ArcSwap<StateSnapshot>,
    pub sessions: SessionTracker,
    pub kube: Arc<KubeClient>,
    pub oidc: Oidc,
    pub state_loaded: AtomicBool,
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
    ) -> Self {
        Shared {
            cfg,
            snapshot: ArcSwap::from_pointee(StateSnapshot::default()),
            sessions: SessionTracker::default(),
            kube,
            oidc,
            state_loaded: AtomicBool::new(false),
            writer,
        }
    }

    pub fn ready(&self) -> bool {
        self.state_loaded.load(Ordering::Acquire) && self.oidc.ready()
    }

    /// Install a new state if it is newer than the current one, then cancel
    /// live sessions of users who lost access. Returns whether it applied.
    pub fn apply_state(&self, store: ScimStore, resource_version: String) -> bool {
        let old = self.snapshot.load_full();
        let first = !self.state_loaded.load(Ordering::Acquire);
        if !first && !rv_is_newer(&resource_version, &old.resource_version) {
            return false;
        }
        let new = Arc::new(StateSnapshot::build(store, resource_version));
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
