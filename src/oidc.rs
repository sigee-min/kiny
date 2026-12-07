//! OIDC ID-token verification with a cached JWKS.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use arc_swap::ArcSwap;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use hyper::{header, Request};
use jsonwebtoken::crypto::{CryptoProvider, JwtVerifier, KeyUtils};
use jsonwebtoken::errors::ErrorKind;
use jsonwebtoken::jwk::{AlgorithmParameters, EllipticCurve, Jwk};
use jsonwebtoken::{Algorithm, DecodingKey, DecodingKeyKind, Validation};
use ring::signature as sig;
use serde_json::{Map, Value};

use crate::config::Config;
use crate::kube::{
    build_client, read_body, req_body, root_store_from_pem, system_roots, HttpClient,
};
use crate::util::{err, form, Result};
use crate::{info, warn};

const FORCED_REFRESH_MIN_INTERVAL: Duration = Duration::from_secs(30);
const PERIODIC_REFRESH: Duration = Duration::from_secs(3600);

struct Key {
    kid: Option<String>,
    alg: Algorithm,
    key: DecodingKey,
}

/// Signature checks with `ring`, which TLS uses too. `jsonwebtoken` brings no
/// cryptography of its own and panics on the first token without this.
static CRYPTO: CryptoProvider = CryptoProvider {
    signer_factory: |_, _| Err(ErrorKind::InvalidAlgorithm.into()),
    verifier_factory: |alg, key| match (alg, key.kind()) {
        (Algorithm::RS256, DecodingKeyKind::RsaModulusExponent { .. })
        | (Algorithm::ES256, DecodingKeyKind::SecretOrDer(_)) => {
            Ok(Box::new(RingVerifier(*alg, key.clone())))
        }
        _ => Err(ErrorKind::InvalidAlgorithm.into()),
    },
    key_utils: KeyUtils::new_unimplemented(),
};

struct RingVerifier(Algorithm, DecodingKey);

impl signature::Verifier<Vec<u8>> for RingVerifier {
    fn verify(&self, msg: &[u8], s: &Vec<u8>) -> Result<(), signature::Error> {
        match self.1.kind() {
            DecodingKeyKind::RsaModulusExponent { n, e } => sig::RsaPublicKeyComponents { n, e }
                .verify(&sig::RSA_PKCS1_2048_8192_SHA256, msg, s),
            DecodingKeyKind::SecretOrDer(point) => {
                sig::UnparsedPublicKey::new(&sig::ECDSA_P256_SHA256_FIXED, point).verify(msg, s)
            }
        }
        .map_err(|_| signature::Error::new())
    }
}

impl JwtVerifier for RingVerifier {
    fn algorithm(&self) -> Algorithm {
        self.0
    }
}

/// Verified tokens, keyed by SHA-256 of the raw token, so steady-state
/// requests skip the RSA/ECDSA verify and JSON parsing. Entries live until
/// the token's own `exp`; the cache is dropped whenever the key set changes.
const TOKEN_CACHE_MAX: usize = 1024;

struct CachedToken {
    username: Arc<str>,
    exp: u64,
}

pub struct Oidc {
    issuer: String,
    require_email_verified: bool,
    cache: Mutex<HashMap<[u8; 32], CachedToken>>,
    audience: String,
    claim: String,
    http: HttpClient,
    discovery: Mutex<Option<Endpoints>>,
    keys: ArcSwap<Vec<Key>>,
    last_forced: Mutex<Option<Instant>>,
    refresh_lock: tokio::sync::Mutex<()>,
    ready: AtomicBool,
}

#[derive(Clone, Debug)]
pub struct Endpoints {
    pub jwks: String,
    pub authorization: String,
    pub token: String,
}

impl Endpoints {
    /// From a discovery document that must belong to `issuer`.
    pub fn parse(d: &Value, issuer: &str) -> Result<Self> {
        let get = |k: &str| d.get(k).and_then(Value::as_str).unwrap_or_default();
        if get("issuer").trim_end_matches('/') != issuer.trim_end_matches('/') {
            return Err(err(format!("discovery issuer mismatch: {}", get("issuer"))));
        }
        if get("jwks_uri").is_empty() {
            return Err(err("discovery document has no jwks_uri"));
        }
        Ok(Endpoints {
            jwks: get("jwks_uri").into(),
            authorization: get("authorization_endpoint").into(),
            token: get("token_endpoint").into(),
        })
    }
}

/// 256 random bits, URL-safe (state, nonce and PKCE verifier).
pub fn random_token() -> String {
    use ring::rand::SecureRandom;
    let mut b = [0u8; 32];
    ring::rand::SystemRandom::new()
        .fill(&mut b)
        .expect("system rng");
    URL_SAFE_NO_PAD.encode(b)
}

/// S256 challenge for a PKCE verifier.
pub fn pkce_challenge(verifier: &str) -> String {
    URL_SAFE_NO_PAD.encode(ring::digest::digest(
        &ring::digest::SHA256,
        verifier.as_bytes(),
    ))
}

pub fn authorize_url(
    endpoint: &str,
    client_id: &str,
    scopes: &str,
    redirect_uri: &str,
    state: &str,
    nonce: &str,
    challenge: &str,
) -> String {
    let q = form(&[
        ("response_type", "code"),
        ("client_id", client_id),
        ("scope", scopes),
        ("redirect_uri", redirect_uri),
        ("state", state),
        ("nonce", nonce),
        ("code_challenge", challenge),
        ("code_challenge_method", "S256"),
    ]);
    let sep = if endpoint.contains('?') { '&' } else { '?' };
    format!("{endpoint}{sep}{q}")
}

/// POST to a token endpoint. The response body is never put in an error.
pub async fn token_request(
    http: &HttpClient,
    endpoint: &str,
    params: &[(&str, &str)],
) -> Result<Value> {
    let req = Request::post(endpoint)
        .header(header::ACCEPT, "application/json")
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(req_body(form(params)))?;
    let work = async {
        let resp = http.request(req).await?;
        let status = resp.status();
        let body = read_body(resp, 256 * 1024).await?;
        Ok::<_, crate::util::BoxError>((status, body))
    };
    let (status, body) = tokio::time::timeout(Duration::from_secs(15), work)
        .await
        .map_err(|_| err("token endpoint timed out"))??;
    let v: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
    if !status.is_success() {
        let code = v
            .get("error")
            .and_then(Value::as_str)
            .unwrap_or("no details");
        return Err(err(format!("token endpoint: HTTP {status}: {code:?}")));
    }
    Ok(v)
}

#[derive(Debug)]
pub enum AuthError {
    /// No cached key matched (internal; triggers a JWKS refresh).
    Missing,
    Invalid(String),
}

impl std::fmt::Display for AuthError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            AuthError::Missing => f.write_str("no matching signing key"),
            AuthError::Invalid(s) => f.write_str(s),
        }
    }
}

impl Oidc {
    pub fn new(cfg: &Config) -> Result<Self> {
        let roots = match &cfg.oidc_ca_path {
            Some(p) => root_store_from_pem(p)?,
            None => system_roots()?,
        };
        let allow_http = cfg.oidc_issuer.starts_with("http://");
        if allow_http {
            warn!("OIDC issuer uses plain http; only acceptable for local testing");
        }
        Ok(Self::with_client(
            &cfg.oidc_issuer,
            &cfg.oidc_audience,
            &cfg.oidc_username_claim,
            cfg.oidc_require_email_verified,
            build_client(roots, allow_http),
        ))
    }

    fn with_client(
        issuer: &str,
        audience: &str,
        claim: &str,
        require_email_verified: bool,
        http: HttpClient,
    ) -> Self {
        // Fails only if it is installed already.
        let _ = CRYPTO.install_default();
        Oidc {
            issuer: issuer.into(),
            require_email_verified,
            cache: Mutex::new(HashMap::new()),
            audience: audience.into(),
            claim: claim.into(),
            http,
            discovery: Mutex::new(None),
            keys: ArcSwap::from_pointee(Vec::new()),
            last_forced: Mutex::new(None),
            refresh_lock: tokio::sync::Mutex::new(()),
            ready: AtomicBool::new(false),
        }
    }

    pub fn ready(&self) -> bool {
        self.ready.load(Ordering::Acquire)
    }

    /// Initial discovery with backoff, then periodic JWKS refresh.
    pub async fn run(&self) {
        let mut backoff = Duration::from_secs(1);
        loop {
            match self.refresh().await {
                Ok(()) => break,
                Err(e) => {
                    warn!("OIDC discovery/JWKS: {e}; retrying in {backoff:?}");
                    tokio::time::sleep(backoff).await;
                    backoff = (backoff * 2).min(Duration::from_secs(60));
                }
            }
        }
        loop {
            tokio::time::sleep(PERIODIC_REFRESH).await;
            if let Err(e) = self.refresh().await {
                warn!("periodic JWKS refresh failed (keeping cached keys): {e}");
            }
        }
    }

    async fn get_json(&self, url: &str) -> Result<Value> {
        let req = Request::get(url)
            .header(header::ACCEPT, "application/json")
            .body(req_body(bytes::Bytes::new()))?;
        let resp = tokio::time::timeout(Duration::from_secs(15), self.http.request(req))
            .await
            .map_err(|_| err(format!("GET {url}: timeout")))??;
        let status = resp.status();
        let body = read_body(resp, 512 * 1024).await?;
        if !status.is_success() {
            return Err(err(format!("GET {url}: HTTP {status}")));
        }
        Ok(serde_json::from_slice(&body)?)
    }

    pub async fn endpoints(&self) -> Result<Endpoints> {
        let lock = || self.discovery.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(e) = lock().clone() {
            return Ok(e);
        }
        let url = format!("{}/.well-known/openid-configuration", self.issuer);
        let e = Endpoints::parse(&self.get_json(&url).await?, &self.issuer)?;
        *lock() = Some(e.clone());
        Ok(e)
    }

    /// Finish an authorization code login: redeem the code, then verify the
    /// ID token like any other, plus its nonce. Returns the username.
    pub async fn login(
        &self,
        client_id: &str,
        code: &str,
        verifier: &str,
        redirect_uri: &str,
        nonce: &str,
    ) -> Result<String> {
        let endpoint = self.endpoints().await?.token;
        let params = [
            ("grant_type", "authorization_code"),
            ("client_id", client_id),
            ("code", code),
            ("code_verifier", verifier),
            ("redirect_uri", redirect_uri),
        ];
        let v = token_request(&self.http, &endpoint, &params).await?;
        let token = v
            .get("id_token")
            .and_then(Value::as_str)
            .ok_or_else(|| err("no id_token in the response"))?;
        let claims = self
            .verify_claims(token)
            .await
            .map_err(|e| err(format!("id_token: {e}")))?;
        if claims.get("nonce").and_then(Value::as_str) != Some(nonce) {
            return Err(err("id_token nonce mismatch"));
        }
        self.username_from_claims(&claims)
            .map_err(|e| err(format!("id_token: {e}")))
    }

    async fn refresh(&self) -> Result<()> {
        let _g = self.refresh_lock.lock().await;
        let uri = self.endpoints().await?.jwks;
        let set = self.get_json(&uri).await?;
        let keys = parse_jwks(&set);
        if keys.is_empty() {
            return Err(err("JWKS contains no usable RS256/ES256 keys"));
        }
        info!("loaded {} OIDC signing keys", keys.len());
        self.keys.store(Arc::new(keys));
        self.cache.lock().unwrap_or_else(|p| p.into_inner()).clear();
        self.ready.store(true, Ordering::Release);
        Ok(())
    }

    /// Re-fetch JWKS for an unknown `kid`, at most once per 30s.
    async fn forced_refresh(&self) {
        {
            let mut last = self.last_forced.lock().unwrap_or_else(|p| p.into_inner());
            if last.is_some_and(|t| t.elapsed() < FORCED_REFRESH_MIN_INTERVAL) {
                return;
            }
            *last = Some(Instant::now());
        }
        if let Err(e) = self.refresh().await {
            warn!("JWKS refresh for unknown kid failed: {e}");
        }
    }

    /// Verifies the bearer token and returns the configured username claim.
    pub async fn verify(&self, token: &str) -> Result<Arc<str>, AuthError> {
        let digest: [u8; 32] = ring::digest::digest(&ring::digest::SHA256, token.as_bytes())
            .as_ref()
            .try_into()
            .expect("sha256 is 32 bytes");
        let now = crate::util::unix_now();
        if let Some(c) = self
            .cache
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get(&digest)
        {
            if now < c.exp {
                return Ok(c.username.clone());
            }
        }
        let (username, exp) = self.verify_uncached(token).await?;
        let username: Arc<str> = username.into();
        if exp > now {
            let mut cache = self.cache.lock().unwrap_or_else(|p| p.into_inner());
            if cache.len() >= TOKEN_CACHE_MAX {
                cache.retain(|_, c| c.exp > now);
                if cache.len() >= TOKEN_CACHE_MAX {
                    cache.clear();
                }
            }
            cache.insert(
                digest,
                CachedToken {
                    username: username.clone(),
                    exp,
                },
            );
        }
        Ok(username)
    }

    async fn verify_uncached(&self, token: &str) -> Result<(String, u64), AuthError> {
        let claims = self.verify_claims(token).await?;
        // `exp` is required by the validation; cache without leeway.
        let exp = claims
            .get("exp")
            .and_then(Value::as_f64)
            .filter(|e| e.is_finite() && *e > 0.0)
            .map(|e| e as u64)
            .unwrap_or(0);
        Ok((self.username_from_claims(&claims)?, exp))
    }

    async fn verify_claims(&self, token: &str) -> Result<Map<String, Value>, AuthError> {
        let header = jsonwebtoken::decode_header(token)
            .map_err(|e| AuthError::Invalid(format!("header: {e}")))?;
        if !matches!(header.alg, Algorithm::RS256 | Algorithm::ES256) {
            return Err(AuthError::Invalid(format!(
                "unsupported alg {:?}",
                header.alg
            )));
        }
        let mut claims = self.try_verify(token, &header);
        if matches!(claims, Err(AuthError::Missing)) {
            self.forced_refresh().await;
            claims = self.try_verify(token, &header);
        }
        match claims {
            Err(AuthError::Missing) => Err(AuthError::Invalid("no matching signing key".into())),
            other => other,
        }
    }

    fn username_from_claims(&self, claims: &Map<String, Value>) -> Result<String, AuthError> {
        if self.claim == "email" {
            let verified = match claims.get("email_verified") {
                Some(Value::Bool(b)) => Some(*b),
                Some(Value::String(s)) => Some(s.eq_ignore_ascii_case("true")),
                _ => None,
            };
            // Absent is only accepted when explicitly configured: IdPs such
            // as Entra ID emit unverified, user-editable `email` claims.
            if verified == Some(false) || (verified.is_none() && self.require_email_verified) {
                return Err(AuthError::Invalid("email not verified".into()));
            }
        }
        match claims.get(&self.claim).and_then(Value::as_str) {
            Some(s) if !s.is_empty() => Ok(s.to_owned()),
            _ => Err(AuthError::Invalid(format!(
                "claim `{}` missing",
                self.claim
            ))),
        }
    }

    /// `Err(Missing)` when no cached key matches (caller may refresh).
    fn try_verify(
        &self,
        token: &str,
        header: &jsonwebtoken::Header,
    ) -> Result<Map<String, Value>, AuthError> {
        let keys = self.keys.load();
        let candidates = keys.iter().filter(|k| {
            k.alg == header.alg
                && match (&header.kid, &k.kid) {
                    (Some(h), Some(k)) => h == k,
                    (Some(_), None) => true,
                    (None, _) => true,
                }
        });
        let mut validation = Validation::new(header.alg);
        validation.set_issuer(&[&self.issuer, &format!("{}/", self.issuer)]);
        validation.set_audience(&[&self.audience]);
        validation.set_required_spec_claims(&["exp", "iss", "aud"]);
        validation.validate_nbf = true;
        validation.leeway = 30;

        let mut last_err = None;
        for k in candidates {
            match jsonwebtoken::decode::<Map<String, Value>>(token, &k.key, &validation) {
                Ok(d) => return Ok(d.claims),
                Err(e) => last_err = Some(e),
            }
        }
        match last_err {
            None => Err(AuthError::Missing),
            Some(e) => Err(AuthError::Invalid(e.to_string())),
        }
    }
}

fn parse_jwks(set: &Value) -> Vec<Key> {
    let Some(arr) = set.get("keys").and_then(Value::as_array) else {
        return vec![];
    };
    arr.iter()
        .filter_map(|raw| {
            // Parse each key on its own so one exotic key can't poison the set.
            let jwk: Jwk = serde_json::from_value(raw.clone()).ok()?;
            if let Some(u) = &jwk.common.public_key_use {
                if !matches!(u, jsonwebtoken::jwk::PublicKeyUse::Signature) {
                    return None;
                }
            }
            let alg = match &jwk.algorithm {
                AlgorithmParameters::RSA(_) => Algorithm::RS256,
                AlgorithmParameters::EllipticCurve(ec) if ec.curve == EllipticCurve::P256 => {
                    Algorithm::ES256
                }
                _ => return None,
            };
            if let Some(declared) = jwk.common.key_algorithm {
                if format!("{declared:?}") != format!("{alg:?}") {
                    return None;
                }
            }
            let key = DecodingKey::from_jwk(&jwk).ok()?;
            Some(Key {
                kid: jwk.common.key_id.clone(),
                alg,
                key,
            })
        })
        .collect()
}

/// `Authorization: Bearer <token>` (scheme is case-insensitive).
pub fn bearer_token(headers: &hyper::HeaderMap) -> Option<&str> {
    let v = headers.get(header::AUTHORIZATION)?.to_str().ok()?;
    let (scheme, tok) = v.split_once(' ')?;
    scheme
        .eq_ignore_ascii_case("bearer")
        .then(|| tok.trim())
        .filter(|t| !t.is_empty())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn jwks_parsing_skips_unusable_keys() {
        let set = serde_json::json!({"keys": [
            {"kty": "RSA", "kid": "a", "use": "sig", "alg": "RS256",
             "n": "sXchDaQebHnPiGvyDOAT4saGEUetSyo9MKLOoWFsueri23bOdgWp4Dy1WlUzewbgBHod5pcM9H95GQRV3JDXboIRROSBigeC5yjU1hGzHHyXss8UDprecbAYxknTcQkhslANGRUZmdTOQ5qTRsLAt6BTYuyvVRdhS8exSZEy_c4gs_7svlJJQ4H9_NxsiIoLwAEk7-Q3UXERGYw_75IDrGA84-lA_-Ct4eTlXHBIY2EaV7t7LjJaynVJCpkv4LKjTTAumiGUIuQhrNhZLuF_RJLqHpM2kgWFLU7-VTdL1VbC2tejvcI2BlMkEpk1BzBZI0KQB0GaDWFLN-aEAw3vRw",
             "e": "AQAB"},
            {"kty": "oct", "k": "c2VjcmV0"},
            {"kty": "RSA", "kid": "enc", "use": "enc", "n": "sXch", "e": "AQAB"},
        ]});
        let keys = parse_jwks(&set);
        assert_eq!(keys.len(), 1);
        assert_eq!(keys[0].kid.as_deref(), Some("a"));
    }

    /// Signed with a key that was thrown away; valid until 2100.
    const RSA_N: &str = "sefp2xD081W9uRV_I5xwnYXMYlFDPTMqe4h-hcNcpsAY0X2_ZODPoiE7bKnldDQ652kYasOQWr3gzhUzrVobJNI3wu9SrLKNV9NklXFKT2hdh6XLaCjcQRlvm7oqEX3-SDNeGGP6ab7Ysf19heVClKMj5f_g_ohu6dAgKvuuG_T92bJ4EOQ-WN2Ema6QAQmAd44S9ihppTMUlX2GUROp6mtgmqc4f-xTehpaL_MSYe8V8_BUsCG5s0bVhbGPhpd0bUeFfcs0_I5nSdv8FRF3B45RDJTnwLj_HUoq51noS4DYsp_5exLrRMTMSQd46QAsCM8NLFjdGWsaKveIR6NmpQ";
    const RSA_TOKEN: &str = "eyJhbGciOiJSUzI1NiIsImtpZCI6InIifQ.eyJpc3MiOiJodHRwczovL2lkcCIsImF1ZCI6ImtpbnkiLCJleHAiOjQxMDI0NDQ4MDAsImVtYWlsIjoiYUB4LmNvbSIsImVtYWlsX3ZlcmlmaWVkIjp0cnVlfQ.jpt3oOKv2tWOjJgHLnPqzPiMULOX-RyjVaFJwvo8q1mjZeMsNjBBEARXvlXSybItzMSKjWoPswCjIAEvqBlKHZBU3FwS0ZRjoNxE9yyr4boDDo8GsoYlQfxmyMwf9240g0Mu_kv66R98dUAabAV_kTsLWDU-vXQ38rnM3VHhpRTDOFnWnr8HRrSEe3ySzjjktWCtwK-RtZy-W274sAaJkeq5KD1dgCHQfIormRP9jUMEE30mJ49dUe-t_5-V8TofXjEx78N5iKetnW28tfVd6vn7wW9LaEdWUPlidUu1ICvHdO9p9x7fmEyljeoNYclGVgMiyFBtPagCMUpEBHIvkw";

    #[test]
    fn signatures_and_claims_are_checked() {
        use ring::signature::{EcdsaKeyPair, KeyPair, ECDSA_P256_SHA256_FIXED_SIGNING as ES256};
        use serde_json::json;
        let rng = ring::rand::SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ES256, &rng).unwrap();
        let ec = EcdsaKeyPair::from_pkcs8(&ES256, pkcs8.as_ref(), &rng).unwrap();
        let b64 = |b: &[u8]| URL_SAFE_NO_PAD.encode(b);
        let point = ec.public_key().as_ref();
        let http = build_client(rustls::RootCertStore::empty(), true);
        let o = Oidc::with_client("https://idp", "kiny", "email", true, http);
        o.keys.store(Arc::new(parse_jwks(&json!({"keys": [
            {"kty": "RSA", "kid": "r", "n": RSA_N, "e": "AQAB"},
            {"kty": "EC", "crv": "P-256", "kid": "e", "x": b64(&point[1..33]), "y": b64(&point[33..])},
        ]}))));
        let check = |t: &str| {
            let h = jsonwebtoken::decode_header(t).unwrap();
            o.try_verify(t, &h)
        };
        let sign = |kid: &str, claims: Value| {
            let head = b64(json!({"alg": "ES256", "kid": kid}).to_string().as_bytes());
            let msg = format!("{head}.{}", b64(claims.to_string().as_bytes()));
            let s = ec.sign(&rng, msg.as_bytes()).unwrap();
            format!("{msg}.{}", b64(s.as_ref()))
        };
        let now = crate::util::unix_now();
        let good =
            json!({"iss": "https://idp", "aud": "kiny", "exp": now + 600, "email": "a@x.com"});
        let es = sign("e", good.clone());
        for t in [RSA_TOKEN, &es] {
            assert_eq!(check(t).unwrap()["email"], "a@x.com");
            // Other claims under the same signature, and a changed signature.
            let p: Vec<&str> = t.split('.').collect();
            let mut other = good.clone();
            other["email"] = json!("root@x.com");
            let forged = format!("{}.{}.{}", p[0], b64(other.to_string().as_bytes()), p[2]);
            let mut s = URL_SAFE_NO_PAD.decode(p[2]).unwrap();
            s[9] ^= 1;
            let broken = format!("{}.{}.{}", p[0], p[1], b64(&s));
            let unsigned = format!("{}.{}.", p[0], p[1]);
            for bad in [forged, broken, unsigned] {
                assert!(matches!(check(&bad), Err(AuthError::Invalid(_))), "{bad}");
            }
        }
        // The EC key doesn't answer for the RSA one.
        assert!(check(&sign("r", good.clone())).is_err());
        for (claim, v) in [
            ("iss", json!("https://other")),
            ("aud", json!("other")),
            ("exp", json!(now - 60)),
            ("exp", Value::Null),
            ("nbf", json!(now + 600)),
            ("nbf", json!((now + 600).to_string())),
        ] {
            let mut c = good.clone();
            c[claim] = v;
            assert!(check(&sign("e", c.clone())).is_err(), "{c}");
        }
    }

    /// RFC 7636, appendix B.
    #[test]
    fn pkce_vector() {
        assert_eq!(
            pkce_challenge("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"),
            "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
        );
        assert_eq!(random_token().len(), 43);
    }

    #[test]
    fn discovery_must_match_the_issuer() {
        let d = serde_json::json!({"issuer": "https://idp/", "jwks_uri": "https://idp/k"});
        assert!(Endpoints::parse(&d, "https://idp").is_ok());
        assert!(Endpoints::parse(&d, "https://other").is_err());
    }

    #[test]
    fn bearer_parsing() {
        let mut h = hyper::HeaderMap::new();
        h.insert(header::AUTHORIZATION, "bearer abc".parse().unwrap());
        assert_eq!(bearer_token(&h), Some("abc"));
        h.insert(header::AUTHORIZATION, "Basic abc".parse().unwrap());
        assert_eq!(bearer_token(&h), None);
    }
}
