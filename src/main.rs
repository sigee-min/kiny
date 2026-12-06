//! kiny: SCIM 2.0 provisioning endpoint + OIDC-authenticated
//! Kubernetes impersonation proxy, with state kept in a single Secret.

mod app;
#[cfg(test)]
mod bench;
mod config;
mod kube;
mod oidc;
mod proxy;
mod scim;
mod server;
mod state;
mod sync;
mod util;

use std::sync::Arc;

use crate::app::Shared;
use crate::config::Config;
use crate::kube::KubeClient;
use crate::oidc::Oidc;
use crate::util::Result;

#[tokio::main(flavor = "current_thread")]
async fn main() {
    if let Err(e) = run().await {
        error!("fatal: {e}");
        std::process::exit(1);
    }
}

// ring keeps the static musl build free of cmake/clang (aws-lc-rs needs them).
#[allow(deprecated)]
fn install_crypto() -> Result<()> {
    rustls::crypto::ring::default_provider()
        .install_default()
        .map_err(|_| util::err("failed to install rustls crypto provider"))
}

async fn run() -> Result<()> {
    install_crypto()?;

    let cfg = Config::from_env()?;
    let kube = Arc::new(KubeClient::new(&cfg)?);
    let oidc = Oidc::new(&cfg)?;
    let tls = server::tls_config(&cfg.tls_cert_path, &cfg.tls_key_path)?;
    let (writer_tx, writer_rx) = sync::write_channel();
    let shared = Arc::new(Shared::new(cfg.clone(), kube.clone(), oidc, writer_tx)?);

    tokio::spawn(kube.token_reload_loop());
    tokio::spawn(sync::run_watcher(shared.clone()));
    tokio::spawn(sync::run_writer(shared.clone(), writer_rx));
    {
        let s = shared.clone();
        tokio::spawn(async move { s.oidc.run().await });
    }

    let proxy = server::serve(
        "k8s-proxy",
        cfg.proxy_addr,
        tls.clone(),
        cfg.max_connections,
        cfg.max_connections_per_ip,
        shared.clone(),
        proxy::handle,
    );
    let scim = server::serve(
        "scim",
        cfg.scim_addr,
        tls,
        cfg.scim_max_connections,
        0,
        shared.clone(),
        scim::handle,
    );

    tokio::select! {
        r = proxy => r,
        r = scim => r,
        _ = shutdown_signal() => {
            info!("shutting down");
            Ok(())
        }
    }
}

async fn shutdown_signal() {
    use tokio::signal::unix::{signal, SignalKind};
    let mut term = signal(SignalKind::terminate()).expect("SIGTERM handler");
    tokio::select! {
        _ = term.recv() => {}
        _ = tokio::signal::ctrl_c() => {}
    }
}
