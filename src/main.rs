//! The kiny server.

use std::sync::Arc;

use kiny::app::Shared;
use kiny::audit::Audit;
use kiny::config::Config;
use kiny::kube::KubeClient;
use kiny::oidc::Oidc;
use kiny::util::Result;
use kiny::{clusters, error, info, proxy, scim, server, sync};

#[tokio::main(flavor = "current_thread")]
async fn main() {
    if let Err(e) = run().await {
        error!("fatal: {e}");
        std::process::exit(1);
    }
}

async fn run() -> Result<()> {
    kiny::install_crypto()?;

    let cfg = Config::from_env()?;
    let kube = Arc::new(KubeClient::new(&cfg)?);
    let oidc = Oidc::new(&cfg)?;
    let tls = server::tls_config(&cfg.tls_cert_path, &cfg.tls_key_path)?;
    let (writer_tx, writer_rx) = sync::write_channel();
    let shared = Arc::new(Shared::new(
        cfg.clone(),
        kube.clone(),
        oidc,
        writer_tx,
        Audit::new(cfg.audit_level),
    )?);

    tokio::spawn(kube.token_reload_loop());
    tokio::spawn(sync::run_watcher(shared.clone()));
    tokio::spawn(sync::run_writer(shared.clone(), writer_rx));
    tokio::spawn(sync::run_clock(shared.clone()));
    tokio::spawn(clusters::reload_loop(shared.clone()));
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
            shared.audit.flush().await;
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
