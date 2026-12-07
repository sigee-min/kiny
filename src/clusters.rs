//! The clusters requests are relayed to. The one kiny runs in uses its own
//! ServiceAccount; every other one has a token and a CA certificate in
//! `CLUSTERS_DIR` (`<name>.token`, `<name>.ca.crt`, a mounted Secret).
//!
//! A cluster without usable credentials, or one that is down, fails alone:
//! its requests are answered with an error and the others are unaffected.

use std::sync::Arc;
use std::time::Duration;

use arc_swap::ArcSwapOption;
use hyper::header::HeaderValue;
use hyper::Uri;

use crate::access::Cluster;
use crate::kube::{build_client, read_token, root_store_from_pem, HttpClient, KubeClient};
use crate::proxy::Upstream;
use crate::state::Str;
use crate::util::{err, Result};
use crate::{info, warn};

/// kubelet refreshes a mounted Secret about once a minute.
const RELOAD: Duration = Duration::from_secs(30);

enum Link {
    Local(Arc<KubeClient>),
    Member {
        dir: String,
        creds: ArcSwapOption<Creds>,
    },
}

struct Creds {
    http: HttpClient,
    auth: HeaderValue,
    ca: Vec<u8>,
}

pub struct Target {
    pub name: Str,
    pub upstream: Upstream,
    link: Link,
}

impl Target {
    pub fn new(c: &Cluster, kube: &Arc<KubeClient>, base: &str, dir: &str) -> Result<Self> {
        let url = c.server.as_deref().unwrap_or(base);
        let t = Target {
            name: c.name.as_str().into(),
            upstream: Upstream::parse(url).map_err(|e| err(format!("cluster {}: {e}", c.name)))?,
            link: match c.server {
                None => Link::Local(kube.clone()),
                Some(_) => Link::Member {
                    dir: dir.to_owned(),
                    creds: ArcSwapOption::empty(),
                },
            },
        };
        t.reload();
        Ok(t)
    }

    pub fn is_local(&self) -> bool {
        matches!(self.link, Link::Local(_))
    }

    /// Client and credential to use now; `None` while there are none.
    pub fn connect(&self) -> Option<(HttpClient, HeaderValue)> {
        match &self.link {
            Link::Local(k) => Some((k.http.clone(), k.auth_header())),
            Link::Member { creds, .. } => {
                let c = creds.load();
                c.as_ref().map(|c| (c.http.clone(), c.auth.clone()))
            }
        }
    }

    /// Re-read the credentials. Files that are missing or broken leave the
    /// previous ones in place, so a bad update doesn't cut a cluster off;
    /// to do that, remove it from the policy or revoke its token there.
    fn reload(&self) {
        let Link::Member { dir, creds } = &self.link else {
            return;
        };
        let old = creds.load();
        match self.read(dir, old.as_deref()) {
            Ok(Some(c)) => {
                info!("cluster {}: credentials loaded", self.name);
                creds.store(Some(Arc::new(c)));
            }
            Ok(None) => {}
            Err(e) => warn!("cluster {}: credentials: {e}", self.name),
        }
    }

    fn read(&self, dir: &str, old: Option<&Creds>) -> Result<Option<Creds>> {
        let auth = read_token(&format!("{dir}/{}.token", self.name))?;
        let path = format!("{dir}/{}.ca.crt", self.name);
        let ca = std::fs::read(&path).map_err(|e| err(format!("{path}: {e}")))?;
        let http = match old {
            Some(o) if o.ca == ca && o.auth == auth => return Ok(None),
            Some(o) if o.ca == ca => o.http.clone(),
            _ => build_client(root_store_from_pem(&path)?, false),
        };
        Ok(Some(Creds { http, auth, ca }))
    }

    /// Ask the apiserver for its version (for the status page).
    pub async fn probe(&self) -> Result<String> {
        let (http, auth) = self.connect().ok_or_else(|| err("no credentials"))?;
        let path = hyper::http::uri::PathAndQuery::from_static("/version");
        let uri: Uri = self.upstream.uri(&path, 0).ok_or_else(|| err("address"))?;
        let req = hyper::Request::get(uri)
            .header(hyper::header::AUTHORIZATION, auth)
            .body(crate::kube::req_body(""))?;
        let call = async {
            let resp = http.request(req).await.map_err(|_| err("unreachable"))?;
            if !resp.status().is_success() {
                return Err(err(format!("answered {}", resp.status().as_u16())));
            }
            let b = crate::kube::read_body(resp, 16 * 1024).await?;
            let v: serde_json::Value = serde_json::from_slice(&b)?;
            Ok(v["gitVersion"].as_str().unwrap_or("?").to_owned())
        };
        tokio::time::timeout(Duration::from_secs(3), call)
            .await
            .map_err(|_| err("no answer within 3 s"))?
    }
}

pub async fn reload_loop(shared: Arc<crate::app::Shared>) {
    while shared.targets.iter().any(|t| !t.is_local()) {
        tokio::time::sleep(RELOAD).await;
        shared.targets.iter().for_each(Target::reload);
    }
}
