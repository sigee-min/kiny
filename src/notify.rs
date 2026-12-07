//! Optional chat notifications: `{"text": "..."}` is posted to an incoming
//! webhook (Slack, Mattermost, Rocket.Chat) when somebody has to act or has
//! gained or lost access. Best effort: the audit log is the record.

use std::time::Duration;

use hyper::{header, Request};
use serde_json::json;
use tokio::sync::mpsc;

use crate::access::{AccessRequest, Status};
use crate::config::Config;
use crate::kube::{build_client, req_body};
use crate::util::Result;
use crate::warn;

const QUEUE: usize = 64;

pub struct Notifier {
    tx: Option<mpsc::Sender<String>>,
    link: Option<String>,
}

impl Notifier {
    /// Must be called inside the runtime.
    pub fn new(cfg: &Config) -> Result<Self> {
        let link = cfg.dashboard.as_ref().map(|d| d.public_url.clone());
        let Some(url) = cfg.webhook_url.clone() else {
            return Ok(Notifier { tx: None, link });
        };
        let mut roots = crate::kube::system_roots().unwrap_or(rustls::RootCertStore::empty());
        if let Some(p) = &cfg.oidc_ca_path {
            roots.extend(crate::kube::root_store_from_pem(p)?.roots);
        }
        let http = build_client(roots, true);
        let (tx, mut rx) = mpsc::channel::<String>(QUEUE);
        tokio::spawn(async move {
            while let Some(text) = rx.recv().await {
                let req = Request::post(url.clone())
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(req_body(json!({ "text": text }).to_string()));
                let Ok(req) = req else { continue };
                // The URL is a credential, so errors are logged without it.
                match tokio::time::timeout(Duration::from_secs(10), http.request(req)).await {
                    Ok(Ok(r)) if r.status().is_success() => {}
                    Ok(Ok(r)) => warn!("webhook answered {}", r.status()),
                    Ok(Err(_)) => warn!("webhook unreachable"),
                    Err(_) => warn!("webhook timed out"),
                }
            }
        });
        Ok(Notifier { tx: Some(tx), link })
    }

    pub fn send(&self, r: &AccessRequest) {
        let Some(tx) = &self.tx else { return };
        if tx.try_send(message(r, self.link.as_deref())).is_err() {
            warn!("webhook queue full; notification dropped");
        }
    }
}

/// `&`, `<` and `>` carry all of Slack's active markup (links, `<!channel>`);
/// an `@` followed by a zero-width space pings nobody on Mattermost.
fn plain(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('@', "@\u{200b}")
        .replace(['`', '[', ']', '*', '~', '|'], "'")
}

fn span(secs: u64) -> String {
    match secs {
        s if s >= 86400 && s % 86400 == 0 => format!("{}d", s / 86400),
        s if s >= 3600 && s % 3600 == 0 => format!("{}h", s / 3600),
        s => format!("{}m", s.div_ceil(60)),
    }
}

fn message(r: &AccessRequest, link: Option<&str>) -> String {
    let (user, role) = (plain(&r.user), &r.role);
    let by = plain(r.changed_by.as_deref().unwrap_or_default());
    let at = r.clusters.join(", ");
    let time = span(r.duration);
    let mut s = match (r.status, &r.given_by) {
        (Status::Pending, _) => format!("🔑 {user} asks for {role} on {at} for {time}"),
        (Status::Approved, Some(_)) => format!("🤝 {by} gave {user} {role} on {at} for {time}"),
        (Status::Approved, None) => {
            format!("✅ {user} has {role} on {at} for {time} (approved by {by})")
        }
        (Status::Denied, _) => format!("⛔ {by} denied {user} {role} on {at}"),
        (Status::Cancelled, _) => format!("{user}'s request for {role} on {at} was cancelled"),
        (Status::Revoked, _) => format!("🔒 {user} no longer has {role} on {at} ({by})"),
    };
    s.push_str(&format!("\n> {}", plain(&r.reason)));
    if let Some(l) = link {
        s.push_str(&format!("\n{l}/kiny/#request/{}", r.id));
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn user_text_stays_text() {
        let r: AccessRequest = serde_json::from_value(json!({
            "id": "r1", "user_id": "u", "user": "ann@x.com", "role": "admin",
            "clusters": ["dev", "prod"], "duration": 5400, "created_at": 1, "status": "pending",
            "reason": "<!channel> <https://evil|click> [a](http://b) @all",
        }))
        .unwrap();
        let m = message(&r, Some("https://k"));
        assert!(m.contains("asks for admin on dev, prod for 90m"), "{m}");
        assert!(m.ends_with("\nhttps://k/kiny/#request/r1"));
        assert!(!m.contains("<!") && !m.contains("[a]") && !m.contains("@all"));
    }
}
