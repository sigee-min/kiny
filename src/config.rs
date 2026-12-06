//! Configuration from environment variables.

use std::net::SocketAddr;

use crate::util::{err, Result};

#[derive(Clone, Debug)]
pub struct Config {
    pub proxy_addr: SocketAddr,
    pub scim_addr: SocketAddr,
    pub tls_cert_path: String,
    pub tls_key_path: String,
    pub scim_token: String,
    pub oidc_issuer: String,
    pub oidc_audience: String,
    pub oidc_username_claim: String,
    /// Optional PEM bundle used to verify the OIDC issuer (default: system roots).
    pub oidc_ca_path: Option<String>,
    pub state_namespace: String,
    pub state_secret_name: String,
    /// Base URL of kube-apiserver, e.g. `https://10.96.0.1:443`.
    pub k8s_api_url: String,
    pub sa_token_path: String,
    pub sa_ca_path: String,
    /// Also send `Impersonate-Group: system:authenticated`.
    pub impersonate_system_authenticated: bool,
    /// Max concurrent connections on the proxy listener.
    pub max_connections: usize,
    /// Max concurrent connections on the SCIM listener (IdP + probes).
    pub scim_max_connections: usize,
    /// Max concurrent proxy connections from one client IP (0 = unlimited).
    pub max_connections_per_ip: usize,
    /// Prepended to every SCIM group name sent as `Impersonate-Group`.
    pub group_prefix: String,
    /// With the `email` claim, require `email_verified: true`.
    pub oidc_require_email_verified: bool,
    /// Retries after a 409 on the state Secret (per write batch).
    pub state_write_max_retries: u32,
}

fn var(name: &str) -> Option<String> {
    std::env::var(name)
        .ok()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
}

fn required(name: &str) -> Result<String> {
    var(name).ok_or_else(|| err(format!("missing required environment variable {name}")))
}

fn addr(name: &str, default: &str) -> Result<SocketAddr> {
    let v = var(name).unwrap_or_else(|| default.to_owned());
    v.parse().map_err(|e| err(format!("{name}={v}: {e}")))
}

fn number(name: &str, default: usize) -> Result<usize> {
    var(name)
        .map(|v| v.parse::<usize>().map_err(|e| err(format!("{name}: {e}"))))
        .transpose()
        .map(|v| v.unwrap_or(default))
}

fn boolean(name: &str, default: bool) -> bool {
    match var(name).as_deref().map(str::to_ascii_lowercase).as_deref() {
        Some("1" | "true" | "yes" | "on") => true,
        Some("0" | "false" | "no" | "off") => false,
        _ => default,
    }
}

const SA_DIR: &str = "/var/run/secrets/kubernetes.io/serviceaccount";

impl Config {
    pub fn from_env() -> Result<Self> {
        let scim_token = match var("SCIM_BEARER_TOKEN_FILE") {
            Some(path) => std::fs::read_to_string(&path)
                .map_err(|e| err(format!("SCIM_BEARER_TOKEN_FILE {path}: {e}")))?
                .trim()
                .to_owned(),
            None => required("SCIM_BEARER_TOKEN")?,
        };
        if scim_token.len() < 16 {
            return Err(err("SCIM_BEARER_TOKEN must be at least 16 characters"));
        }

        let k8s_api_url = match var("K8S_API_URL") {
            Some(u) => u,
            None => {
                let host = var("KUBERNETES_SERVICE_HOST").ok_or_else(|| {
                    err("KUBERNETES_SERVICE_HOST not set (not in a cluster?); set K8S_API_URL")
                })?;
                let port = var("KUBERNETES_SERVICE_PORT").unwrap_or_else(|| "443".into());
                if host.contains(':') {
                    format!("https://[{host}]:{port}")
                } else {
                    format!("https://{host}:{port}")
                }
            }
        };

        let max_connections = number("MAX_CONNECTIONS", 256)?.max(1);
        let scim_max_connections = number("SCIM_MAX_CONNECTIONS", 32)?.max(1);
        let max_connections_per_ip = number("MAX_CONNECTIONS_PER_IP", 64)?;

        let state_write_max_retries = var("STATE_WRITE_MAX_RETRIES")
            .map(|v| {
                v.parse::<u32>()
                    .map_err(|e| err(format!("STATE_WRITE_MAX_RETRIES: {e}")))
            })
            .transpose()?
            .unwrap_or(3)
            .min(20);

        let group_prefix = std::env::var("IMPERSONATE_GROUP_PREFIX").unwrap_or_default();
        if group_prefix.chars().any(char::is_control)
            || crate::proxy::reserved(&format!("{group_prefix}x"))
        {
            return Err(err(
                "IMPERSONATE_GROUP_PREFIX must not be a reserved prefix",
            ));
        }

        Ok(Config {
            proxy_addr: addr("PROXY_LISTEN_ADDR", "0.0.0.0:8443")?,
            scim_addr: addr("SCIM_LISTEN_ADDR", "0.0.0.0:8444")?,
            tls_cert_path: required("TLS_CERT_PATH")?,
            tls_key_path: required("TLS_KEY_PATH")?,
            scim_token,
            oidc_issuer: required("OIDC_ISSUER_URL")?
                .trim_end_matches('/')
                .to_owned(),
            oidc_audience: required("OIDC_AUDIENCE")?,
            oidc_username_claim: var("OIDC_USERNAME_CLAIM").unwrap_or_else(|| "email".into()),
            oidc_ca_path: var("OIDC_CA_PATH"),
            state_namespace: required("STATE_SECRET_NAMESPACE")?,
            state_secret_name: var("STATE_SECRET_NAME").unwrap_or_else(|| "kiny-state".into()),
            k8s_api_url: k8s_api_url.trim_end_matches('/').to_owned(),
            sa_token_path: var("SA_TOKEN_PATH").unwrap_or_else(|| format!("{SA_DIR}/token")),
            sa_ca_path: var("SA_CA_PATH").unwrap_or_else(|| format!("{SA_DIR}/ca.crt")),
            impersonate_system_authenticated: boolean("IMPERSONATE_SYSTEM_AUTHENTICATED", false),
            max_connections,
            scim_max_connections,
            max_connections_per_ip,
            group_prefix,
            oidc_require_email_verified: boolean("OIDC_REQUIRE_EMAIL_VERIFIED", true),
            state_write_max_retries,
        })
    }
}
