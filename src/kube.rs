//! Minimal kube-apiserver client: HTTP client construction, rotating
//! ServiceAccount token, and the state Secret GET/POST/PATCH/WATCH calls.

use std::sync::Arc;
use std::time::Duration;

use arc_swap::ArcSwap;
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use bytes::Bytes;
use http_body_util::{combinators::UnsyncBoxBody, BodyExt, Full};
use hyper::body::Incoming;
use hyper::header::HeaderValue;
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
/// Access requests and grants. Versions without them leave this key alone
/// (a merge patch only touches the keys it names).
const ACCESS_KEY: &str = "access.json";
const MAX_SECRET_BYTES: usize = 4 << 20;
/// Bound on the decompressed state (guards against a corrupted or
/// hostile Secret inflating without limit).
const MAX_STATE_BYTES: u64 = 64 << 20;
/// What Kubernetes allows for all keys of a Secret together, less the part
/// kept free for requests and grants: neither may keep the other from being
/// written.
const STATE_MAX: usize = (1 << 20) - crate::access::RESERVED_BYTES;
/// New users and groups are refused a little earlier, so that there is
/// always room to deactivate someone.
const GROWTH_MAX: usize = STATE_MAX - 16 * 1024;
/// Plain JSON is used while it fits (readable with kubectl, and cheaper).
const PLAIN_MAX: usize = 900_000;
/// Fastest deflate: real SCIM state (random UUIDs) still shrinks ~3.5x,
/// and level 3 cost 2.5x the CPU per write for 6% less.
const GZIP_LEVEL: u32 = 1;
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
    // See `SOCKET_SEND_BUFFER` in `server`; clusters are closer than users.
    http.set_recv_buffer_size(Some(32 * 1024));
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
        .http1_max_buf_size(16 * 1024)
        .build(connector)
}

/// Read a whole body into one buffer, sized from Content-Length when
/// present (no second copy when it arrives in many frames).
pub async fn read_body(resp: Response<Incoming>, limit: usize) -> Result<Bytes> {
    let hint = resp
        .headers()
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok()?.parse::<usize>().ok())
        .unwrap_or(0);
    if hint > limit {
        return Err(err("response body too large"));
    }
    let mut body = resp.into_body();
    let mut buf = bytes::BytesMut::with_capacity(hint);
    while let Some(frame) = body.frame().await {
        if let Some(d) = frame?.data_ref() {
            if buf.len() + d.len() > limit {
                return Err(err("response body too large"));
            }
            buf.extend_from_slice(d);
        }
    }
    Ok(buf.freeze())
}

/// Only the fields we read; everything else in the object is skipped
/// without being materialised.
#[derive(Deserialize)]
struct SecretObj<'a> {
    metadata: SecretMeta,
    #[serde(default, borrow)]
    data: SecretData<'a>,
}

#[derive(Deserialize)]
pub struct SecretMeta {
    #[serde(rename = "resourceVersion", default)]
    pub resource_version: String,
}

#[derive(Deserialize, Default)]
struct SecretData<'a> {
    /// Borrowed from the response when possible (base64 has no escapes).
    #[serde(rename = "state.json", default, borrow)]
    state: Option<std::borrow::Cow<'a, str>>,
    #[serde(rename = "access.json", default, borrow)]
    access: Option<std::borrow::Cow<'a, str>>,
}

/// Object with metadata only (e.g. to check a watch event's version before
/// paying for decoding the state).
#[derive(Deserialize)]
pub struct MetaOnly {
    pub metadata: SecretMeta,
}

pub fn decode_secret(json: &[u8]) -> Result<(ScimStore, String)> {
    let s: SecretObj = serde_json::from_slice(json)?;
    let mut store: ScimStore = match s.data.state {
        Some(b64) if !b64.is_empty() => decode_state(&B64.decode(b64.as_bytes())?)?,
        _ => ScimStore::default(),
    };
    if let Some(b64) = s.data.access.filter(|a| !a.is_empty()) {
        store.access = Arc::new(serde_json::from_slice(&B64.decode(b64.as_bytes())?)?);
    }
    store.intern();
    Ok((store, s.metadata.resource_version))
}

/// Reads plain JSON or the gzip-compressed compact form (see `encode_state`).
pub fn decode_state(bytes: &[u8]) -> Result<ScimStore> {
    use std::io::Read;
    if !bytes.starts_with(&[0x1f, 0x8b]) {
        return Ok(serde_json::from_slice(bytes)?);
    }
    // Inflate into one buffer and parse it in place: strings are borrowed
    // straight into their final `Arc<str>` (no temporary `String` per
    // field), which keeps the allocator's peak close to the live data.
    // The gzip trailer holds the uncompressed size, so the buffer does not
    // have to grow (and briefly exist twice). It is only a hint.
    let size = bytes
        .last_chunk()
        .map_or(0, |t| u64::from(u32::from_le_bytes(*t)));
    let mut json = Vec::with_capacity(size.min(MAX_STATE_BYTES) as usize);
    flate2::read::GzDecoder::new(bytes)
        .take(MAX_STATE_BYTES + 1)
        .read_to_end(&mut json)?;
    if json.len() as u64 > MAX_STATE_BYTES {
        return Err(err("state exceeds 64 MiB when decompressed"));
    }
    crate::compact::from_slice(&json)
}

/// Collects output up to a limit, then fails: a state too big for plain
/// JSON is noticed without serialising the rest of it.
struct Capped {
    buf: Vec<u8>,
    max: usize,
}

impl std::io::Write for Capped {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        if self.buf.len() + b.len() > self.max {
            return Err(std::io::ErrorKind::WriteZero.into());
        }
        self.buf.extend_from_slice(b);
        Ok(b.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Plain JSON while it fits in a Secret, gzip over the compact form (see
/// `compact`) beyond that. A state that
/// `decode_state` would refuse (over `MAX_STATE_BYTES` uncompressed) is
/// rejected here, before anything is written.
pub fn encode_state(store: &ScimStore) -> Result<Vec<u8>> {
    encode_state_with(store, PLAIN_MAX, MAX_STATE_BYTES)
}

fn encode_state_with(store: &ScimStore, plain_max: usize, max: u64) -> Result<Vec<u8>> {
    use std::io::Write;
    let mut plain = Capped {
        buf: Vec::new(),
        max: plain_max,
    };
    match serde_json::to_writer(&mut plain, store) {
        Ok(()) => return Ok(plain.buf),
        Err(e) if e.is_io() => drop(plain),
        Err(e) => return Err(e.into()),
    }
    let json = crate::compact::to_vec(store)?;
    if json.len() as u64 > max {
        return Err(err(format!(
            "state would be {} bytes uncompressed (limit {max})",
            json.len()
        )));
    }
    let mut gz = flate2::write::GzEncoder::new(
        Vec::with_capacity(json.len() / 3),
        flate2::Compression::new(GZIP_LEVEL),
    );
    gz.write_all(&json)?;
    Ok(gz.finish()?)
}

/// `{"metadata":{"resourceVersion":..},"data":{"state.json":"<base64>"}}`,
/// written straight into one buffer. Only keys that differ from `base` are
/// sent: deciding on a request doesn't re-encode thousands of users.
pub fn patch_body(store: &ScimStore, base: &ScimStore, resource_version: &str) -> Result<Vec<u8>> {
    let mut parts: Vec<(&str, Vec<u8>)> = Vec::new();
    if store.users != base.users || store.groups != base.groups {
        let state = encode_state(store)?;
        let grows = store.users.len() > base.users.len() || store.groups.len() > base.groups.len();
        let max = if grows { GROWTH_MAX } else { STATE_MAX };
        if state.len() > max {
            return Err(err(format!(
                "state would be {} bytes (limit {max}): too many users or groups",
                state.len()
            )));
        }
        parts.push((STATE_KEY, state));
    }
    if store.access != base.access {
        parts.push((ACCESS_KEY, serde_json::to_vec(&*store.access)?));
    }
    let size: usize = parts
        .iter()
        .map(|(_, d)| d.len().div_ceil(3) * 4 + 32)
        .sum();
    let mut out = String::with_capacity(size + resource_version.len() + 64);
    out.push_str(r#"{"metadata":{"resourceVersion":"#);
    out.push_str(&serde_json::to_string(resource_version)?);
    out.push_str(r#"},"data":{"#);
    for (i, (key, data)) in parts.iter().enumerate() {
        out.push_str(if i > 0 { r#",""# } else { "\"" });
        out.push_str(key);
        out.push_str(r#"":""#);
        B64.encode_string(data, &mut out);
        out.push('"');
    }
    out.push_str("}}");
    Ok(out.into_bytes())
}

/// The apiserver echoes the whole Secret after a PATCH; we already hold
/// what we wrote, so only the new resourceVersion is read.
pub fn patched_rv(resp: &[u8]) -> Result<String> {
    let m: MetaOnly = serde_json::from_slice(resp)?;
    if m.metadata.resource_version.is_empty() {
        return Err(err("patch response without resourceVersion"));
    }
    Ok(m.metadata.resource_version)
}

pub enum PatchOutcome {
    /// New resourceVersion of exactly the state that was sent.
    Updated(String),
    Conflict,
}

pub struct KubeClient {
    pub http: HttpClient,
    pub base: String,
    /// `Bearer <ServiceAccount token>`, marked sensitive.
    auth: ArcSwap<HeaderValue>,
    token_path: String,
    namespace: String,
    name: String,
}

impl KubeClient {
    pub fn new(cfg: &Config) -> Result<Self> {
        let roots = root_store_from_pem(&cfg.sa_ca_path)?;
        let auth = read_token(&cfg.sa_token_path)?;
        Ok(KubeClient {
            http: build_client(roots, false),
            base: cfg.k8s_api_url.clone(),
            auth: ArcSwap::from_pointee(auth),
            token_path: cfg.sa_token_path.clone(),
            namespace: cfg.state_namespace.clone(),
            name: cfg.state_secret_name.clone(),
        })
    }

    /// Cheap clone of the current credential header (a refcount bump).
    pub fn auth_header(&self) -> HeaderValue {
        HeaderValue::clone(&self.auth.load())
    }

    /// Projected SA tokens rotate; re-read the file every 5 minutes.
    pub async fn token_reload_loop(self: Arc<Self>) {
        let mut tick = tokio::time::interval(Duration::from_secs(300));
        tick.tick().await;
        loop {
            tick.tick().await;
            match read_token(&self.token_path) {
                Ok(t) if t != **self.auth.load() => {
                    self.auth.store(Arc::new(t));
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
            .header(header::AUTHORIZATION, self.auth_header())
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

    async fn body_or_err(resp: Response<Incoming>, what: &str) -> Result<Bytes> {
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
        Ok(body)
    }

    /// `Ok(None)` when the Secret does not exist.
    pub async fn get_secret(&self) -> Result<Option<Bytes>> {
        let resp = self
            .call(Method::GET, &self.secret_path(), None, Bytes::new())
            .await?;
        if resp.status() == StatusCode::NOT_FOUND {
            return Ok(None);
        }
        Self::body_or_err(resp, "get secret").await.map(Some)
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
            "data": { STATE_KEY: B64.encode(encode_state(store)?) },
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
        decode_secret(&Self::body_or_err(resp, "create secret").await?)
    }

    /// Optimistic-concurrency write. A JSON merge patch that carries
    /// `metadata.resourceVersion` is a precondition: the apiserver answers
    /// 409 Conflict when it no longer matches (same semantics as PUT, but
    /// labels/annotations set by Helm or other tools are preserved).
    pub async fn patch_secret(
        &self,
        store: &ScimStore,
        base: &ScimStore,
        resource_version: &str,
    ) -> Result<PatchOutcome> {
        let resp = self
            .call(
                Method::PATCH,
                &self.secret_path(),
                Some("application/merge-patch+json"),
                patch_body(store, base, resource_version)?.into(),
            )
            .await?;
        if resp.status() == StatusCode::CONFLICT {
            return Ok(PatchOutcome::Conflict);
        }
        let body = Self::body_or_err(resp, "patch secret").await?;
        Ok(PatchOutcome::Updated(patched_rv(&body)?))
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

pub fn read_token(path: &str) -> Result<HeaderValue> {
    let t = std::fs::read_to_string(path).map_err(|e| err(format!("{path}: {e}")))?;
    let t = t.trim();
    if t.is_empty() {
        return Err(err(format!("{path}: empty token")));
    }
    let mut v = HeaderValue::try_from(format!("Bearer {t}"))
        .map_err(|_| err(format!("{path}: token is not a valid header value")))?;
    v.set_sensitive(true);
    Ok(v)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn small_state_stays_plain_large_state_is_bounded() {
        let mut s = ScimStore::default();
        crate::scim::create_user(&mut s, &serde_json::json!({"userName": "a@x.com"}), "u1")
            .unwrap();
        let plain = encode_state(&s).unwrap();
        assert_eq!(plain, serde_json::to_vec(&s).unwrap());
        let len = plain.len();
        assert_eq!(encode_state_with(&s, len, 0).unwrap(), plain);
        // One byte over: compact, and bounded by its own size.
        let compact = crate::compact::to_vec(&s).unwrap().len() as u64;
        let gz = encode_state_with(&s, len - 1, compact).unwrap();
        assert_eq!(decode_state(&gz).unwrap(), s);
        assert!(encode_state_with(&s, len - 1, compact - 1).is_err());
    }

    #[test]
    fn state_roundtrips_compressed_and_reads_plain_json() {
        let mut s = ScimStore::default();
        crate::scim::create_user(&mut s, &serde_json::json!({"userName": "a@x.com"}), "u1")
            .unwrap();
        let gz = encode_state_with(&s, 0, MAX_STATE_BYTES).unwrap();
        assert_eq!(&gz[..2], &[0x1f, 0x8b]);
        assert_eq!(decode_state(&gz).unwrap(), s);
        assert_eq!(decode_state(&serde_json::to_vec(&s).unwrap()).unwrap(), s);

        let body = patch_body(&s, &ScimStore::default(), "7").unwrap();
        let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(v["metadata"]["resourceVersion"], "7");
        let (back, rv) = decode_secret(&body).unwrap();
        assert_eq!((&back, rv.as_str()), (&s, "7"));
    }

    #[test]
    fn patch_carries_only_changed_keys() {
        let base = crate::access::tests::store();
        let mut next = base.clone();
        let ask = serde_json::json!({"role": "debug", "clusters": ["dev"], "reason": "x"});
        let policy = crate::access::tests::policy();
        crate::access::create(&mut next, &policy, "ann", &ask, "r1", 5).unwrap();
        let keys = |s: &ScimStore, b: &ScimStore| {
            let v: serde_json::Value =
                serde_json::from_slice(&patch_body(s, b, "7").unwrap()).unwrap();
            let data = v["data"].as_object().unwrap();
            data.keys().cloned().collect::<Vec<_>>()
        };
        assert_eq!(keys(&next, &base), [ACCESS_KEY]);
        assert_eq!(keys(&base, &ScimStore::default()), [STATE_KEY]);
        assert_eq!(keys(&next, &ScimStore::default()), [ACCESS_KEY, STATE_KEY]);
        let body = patch_body(&next, &ScimStore::default(), "7").unwrap();
        assert_eq!(decode_secret(&body).unwrap().0, next);
        // A damaged access document is an error, not "no grants".
        let bad = br#"{"metadata":{"resourceVersion":"1"},"data":{"access.json":"e30x"}}"#;
        assert!(decode_secret(bad).is_err());
    }

    #[test]
    fn decompression_is_bounded() {
        use std::io::Write;
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::best());
        let zeros = vec![b' '; 1 << 20];
        for _ in 0..65 {
            gz.write_all(&zeros).unwrap();
        }
        let bomb = gz.finish().unwrap();
        assert!(bomb.len() < 1 << 20);
        assert!(decode_state(&bomb).is_err());
        assert!(decode_state(&[0x1f, 0x8b, 0, 0]).is_err());
    }
}
