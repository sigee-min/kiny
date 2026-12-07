//! kiny: SCIM 2.0 provisioning endpoint + OIDC-authenticated
//! Kubernetes impersonation proxy, with state kept in a single Secret.
//! Shared by the server (`kiny`) and the command-line client (`kinyctl`).

pub mod access;
pub mod app;
pub mod audit;
#[cfg(test)]
mod bench;
pub mod clusters;
mod compact;
pub mod config;
pub mod kube;
pub mod notify;
pub mod oidc;
pub mod portal;
pub mod proxy;
pub mod scim;
pub mod server;
pub mod state;
pub mod sync;
pub mod util;

// ring keeps the static musl build free of cmake/clang (aws-lc-rs needs them).
#[allow(deprecated)]
pub fn install_crypto() -> util::Result<()> {
    rustls::crypto::ring::default_provider()
        .install_default()
        .map_err(|_| util::err("failed to install rustls crypto provider"))
}
