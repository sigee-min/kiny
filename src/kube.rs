//! Minimal kube-apiserver client: HTTP client construction, rotating
//! ServiceAccount token, and the state Secret GET/POST/PATCH/WATCH calls.

use std::sync::Arc;
use std::time::Duration;

use arc_swap::ArcSwap;
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use bytes::Bytes;
use http_body_util::{combinators::UnsyncBoxBody, BodyExt, Full, Limited};
use hyper::body::Incoming;
use hyper::{header, Method, Request, Response, StatusCode};
use hyper_rustls::{HttpsConnector, HttpsConnectorBuilder};
use hyper_util::client::legacy::{connect::HttpConnector, Client};
use hyper_util::rt::{TokioExecutor, TokioTimer};
use rustls_pki_types::{pem::PemObject, CertificateDer};
use serde::Deserialize;

use crate::config::Config;
use crate::state::ScimStore;
use crate::util::{err, Result};
use crate::{info, warn};

pub type ReqBody = UnsyncBoxBody<Bytes, hyper::Error>;
pub type HttpClient = Client<HttpsConnector<HttpConnector>, ReqBody>;

pub const STATE_KEY: &str = "state.json";
const MAX_SECRET_BYTES: usize = 4 << 20;
/// Bound on every non-watch apiserver call (headers and body).
const API_TIMEOUT: Duration = Duration::from_secs(15);
/// Server-side watch window. Short windows bound how long a silently dead
/// watch can go unnoticed; re-watching from a resourceVersion is cheap.
pub const WATCH_WINDOW_SECS: u64 = 60;

pub fn req_body(b: impl Into<Bytes>) -> ReqBody {
    Full::new(b.into())
        .map_err(|never| match never {})
        .boxed_unsync()
}

pub fn root_store_from_pem(path: &str) -> Result<rustls::RootCertStore> {
    let mut roots = rustls::RootCertStore::empty();
    for cert in CertificateDer::pem_file_iter(path).map_err(|e| err(format!("{path}: {e}")))? {
        roots.add(cert.map_err(|e| err(format!("{path}: {e}")))?)?;
    }
    if roots.is_empty() {
        return Err(err(format!("{path}: no certificates")));
    }
    Ok(roots)
}

pub fn system_roots() -> Result<rustls::RootCertStore> {
    let mut roots = rustls::RootCertStore::empty();
    let res = rustls_native_certs::load_native_certs();
    for e in &res.errors {
        warn!("loading system CA certificates: {e}");
    }
    let (added, _) = roots.add_parsable_certificates(res.certs);
    if added == 0 {
        return Err(err("no system CA certificates found (set OIDC_CA_PATH)"));
    }
    Ok(roots)
}

/// HTTP/1.1-only pooled client with conservative buffer sizes.
pub fn build_client(roots: rustls::RootCertStore, allow_http: bool) -> HttpClient {
    let tls = rustls::ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let mut http = HttpConnector::new();
    http.enforce_http(false);
    http.set_nodelay(true);
    http.set_connect_timeout(Some(Duration::from_secs(10)));
    // Detect half-open connections (e.g. apiserver failover) on idle watches.
    http.set_keepalive(Some(Duration::from_secs(30)));
    let b = HttpsConnectorBuilder::new().with_tls_config(tls);
    let b = if allow_http {
        b.https_or_http()
    } else {
        b.https_only()
    };
    let connector = b.enable_http1().wrap_connector(http);
    Client::builder(TokioExecutor::new())
        .pool_timer(TokioTimer::new())
        .pool_idle_timeout(Duration::from_secs(30))
        .pool_max_idle_per_host(8)
        .http1_max_buf_size(32 * 1024)
        .build(connector)
}

pub async fn read_body(resp: Response<Incoming>, limit: usize) -> Result<Bytes> {
    Ok(Limited::new(resp.into_body(), limit)
        .collect()
        .await?
        .to_bytes())
}

#[derive(Deserialize)]
struct SecretObj {
    metadata: SecretMeta,
    #[serde(default)]
    data: std::collections::HashMap<String, String>,
}

#[derive(Deserialize)]
struct SecretMeta {
    #[serde(rename = "resourceVersion", default)]
    resource_version: String,
}

pub fn decode_secret(v: serde_json::Value) -> Result<(ScimStore, String)> {
    let s: SecretObj = serde_json::from_value(v)?;
    let store = match s.data.get(STATE_KEY) {
        Some(b64) if !b64.is_empty() => serde_json::from_slice(&B64.decode(b64)?)?,
        _ => ScimStore::default(),
    };
    Ok((store, s.metadata.resource_version))
}

pub enum PatchOutcome {
    Updated(ScimStore, String),
    Conflict,
}

pub struct KubeClient {
    pub http: HttpClient,
    pub base: String,
    token: ArcSwap<String>,
    token_path: String,
    namespace: String,
    name: String,
}

impl KubeClient {
    pub fn new(cfg: &Config) -> Result<Self> {
        let roots = root_store_from_pem(&cfg.sa_ca_path)?;
        let token = read_token(&cfg.sa_token_path)?;
        Ok(KubeClient {
            http: build_client(roots, false),
            base: cfg.k8s_api_url.clone(),
            token: ArcSwap::from_pointee(token),
            token_path: cfg.sa_token_path.clone(),
            namespace: cfg.state_namespace.clone(),
            name: cfg.state_secret_name.clone(),
        })
    }

    pub fn bearer(&self) -> Arc<String> {
        self.token.load_full()
    }

    /// Projected SA tokens rotate; re-read the file every 5 minutes.
    pub async fn token_reload_loop(self: Arc<Self>) {
        let mut tick = tokio::time::interval(Duration::from_secs(300));
        tick.tick().await;
        loop {
            tick.tick().await;
            match read_token(&self.token_path) {
                Ok(t) if t != **self.token.load() => {
                    self.token.store(Arc::new(t));
                    info!("reloaded ServiceAccount token");
                }
                Ok(_) => {}
                Err(e) => warn!("reloading ServiceAccount token: {e}"),
            }
        }
    }

    async fn call(
        &self,
        method: Method,
        path: &str,
        ctype: Option<&str>,
        body: Bytes,
    ) -> Result<Response<Incoming>> {
        let mut b = Request::builder()
            .method(method)
            .uri(format!("{}{}", self.base, path))
            .header(header::AUTHORIZATION, format!("Bearer {}", self.bearer()))
            .header(header::ACCEPT, "application/json");
        if let Some(ct) = ctype {
            b = b.header(header::CONTENT_TYPE, ct);
        }
        let req = b.body(req_body(body))?;
        tokio::time::timeout(API_TIMEOUT, self.http.request(req))
            .await
            .map_err(|_| err("apiserver request timed out"))?
            .map_err(Into::into)
    }

    fn secret_path(&self) -> String {
        format!(
            "/api/v1/namespaces/{}/secrets/{}",
            self.namespace, self.name
        )
    }

    async fn json_or_err(resp: Response<Incoming>, what: &str) -> Result<serde_json::Value> {
        let status = resp.status();
        let body = tokio::time::timeout(API_TIMEOUT, read_body(resp, MAX_SECRET_BYTES))
            .await
            .map_err(|_| err(format!("{what}: reading response timed out")))??;
        if !status.is_success() {
            return Err(err(format!(
                "{what}: HTTP {status}: {}",
                String::from_utf8_lossy(&body)
            )));
        }
        Ok(serde_json::from_slice(&body)?)
    }

    /// `Ok(None)` when the Secret does not exist.
    pub async fn get_secret(&self) -> Result<Option<(ScimStore, String)>> {
        let resp = self
            .call(Method::GET, &self.secret_path(), None, Bytes::new())
            .await?;
        if resp.status() == StatusCode::NOT_FOUND {
            return Ok(None);
        }
        let v = Self::json_or_err(resp, "get secret").await?;
        decode_secret(v).map(Some)
    }

    pub async fn create_secret(&self, store: &ScimStore) -> Result<(ScimStore, String)> {
        let body = serde_json::json!({
            "apiVersion": "v1",
            "kind": "Secret",
            "type": "Opaque",
            "metadata": {
                "name": self.name,
                "namespace": self.namespace,
                "labels": {"app.kubernetes.io/managed-by": "kiny"},
            },
            "data": { STATE_KEY: B64.encode(serde_json::to_vec(store)?) },
        });
        let path = format!("/api/v1/namespaces/{}/secrets", self.namespace);
        let resp = self
            .call(
                Method::POST,
                &path,
                Some("application/json"),
                serde_json::to_vec(&body)?.into(),
            )
            .await?;
        decode_secret(Self::json_or_err(resp, "create secret").await?)
    }

    /// Optimistic-concurrency write. A JSON merge patch that carries
    /// `metadata.resourceVersion` is a precondition: the apiserver answers
    /// 409 Conflict when it no longer matches (same semantics as PUT, but
    /// labels/annotations set by Helm or other tools are preserved).
    pub async fn patch_secret(
        &self,
        store: &ScimStore,
        resource_version: &str,
    ) -> Result<PatchOutcome> {
        let body = serde_json::json!({
            "metadata": {"resourceVersion": resource_version},
            "data": { STATE_KEY: B64.encode(serde_json::to_vec(store)?) },
        });
        let resp = self
            .call(
                Method::PATCH,
                &self.secret_path(),
                Some("application/merge-patch+json"),
                serde_json::to_vec(&body)?.into(),
            )
            .await?;
        if resp.status() == StatusCode::CONFLICT {
            return Ok(PatchOutcome::Conflict);
        }
        let (s, rv) = decode_secret(Self::json_or_err(resp, "patch secret").await?)?;
        Ok(PatchOutcome::Updated(s, rv))
    }

    pub async fn watch_secret(&self, resource_version: &str) -> Result<Response<Incoming>> {
        let path = format!(
            "/api/v1/namespaces/{}/secrets?fieldSelector=metadata.name%3D{}&watch=true&resourceVersion={}&allowWatchBookmarks=true&timeoutSeconds={}",
            self.namespace, self.name, resource_version, WATCH_WINDOW_SECS
        );
        let resp = self.call(Method::GET, &path, None, Bytes::new()).await?;
        if !resp.status().is_success() {
            let status = resp.status();
            let body = read_body(resp, 64 * 1024).await.unwrap_or_default();
            return Err(err(format!(
                "watch secret: HTTP {status}: {}",
                String::from_utf8_lossy(&body)
            )));
        }
        Ok(resp)
    }
}

fn read_token(path: &str) -> Result<String> {
    let t = std::fs::read_to_string(path).map_err(|e| err(format!("{path}: {e}")))?;
    let t = t.trim().to_owned();
    if t.is_empty() {
        return Err(err(format!("{path}: empty token")));
    }
    Ok(t)
}
