//! kinyctl: log in with the company IdP, set up kubectl, and request or
//! approve temporary access.

use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use hyper::{header, Method, Request};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use kiny::access::{unprintable, valid_name};
use kiny::kube::{
    build_client, read_body, req_body, root_store_from_pem, system_roots, HttpClient,
};
use kiny::oidc::{authorize_url, pkce_challenge, random_token, token_request, Endpoints};
use kiny::util::{err, query_get, query_params, rfc3339, unix_now, Result};

const USAGE: &str = "\
kinyctl - Kubernetes access through kiny

  kinyctl login <url> [--ca FILE]    log in and set up kubectl for every cluster
  kinyctl login                      log in again
  kinyctl logout                     forget the stored tokens
  kinyctl me                         who am I, and what access do I have
  kinyctl clusters                   clusters I can use
  kinyctl kubeconfig                 write the kubectl entries again

  kinyctl roles                      roles I can request
  kinyctl request <role> --reason TEXT [--cluster a,b|all] [--for 2h] [--wait]
  kinyctl requests [--all]           open requests and grants (--all: history too)
  kinyctl approve|deny|cancel|revoke [<id>] [--comment TEXT]

  kinyctl give <user> <role> --reason TEXT [--cluster a,b|all] [--for 2h]
                                     give a role I approve to someone, at once
  kinyctl handover [<id>] <user>     pass the rest of my grant to a colleague

Without --cluster, the cluster of the current kubectl context is used.
Without <id>, the only one it could be is shown and you are asked.

  kinyctl token                      credential for kubectl (used by kubeconfig)

Files are kept in $KINY_HOME (default ~/.config/kiny).
";

/// kubelogin's ports, so an IdP client set up for it works unchanged.
const PORTS: [u16; 2] = [8000, 18000];
const LOGIN_TIMEOUT: Duration = Duration::from_secs(300);
/// Renew a token this long before it ends.
const MARGIN: u64 = 60;
const CONTEXT: &str = "kiny";

#[tokio::main(flavor = "current_thread")]
async fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if let Err(e) = run(args).await {
        eprintln!("kinyctl: {}", clean(&e.to_string()));
        std::process::exit(1);
    }
}

/// Text from a server or another user, made safe for a terminal.
fn clean(s: &str) -> String {
    let c = |c| if unprintable(c) { '\u{fffd}' } else { c };
    s.chars().map(c).collect()
}

/// Print to stdout; a closed pipe (`| head`) is not an error.
fn out(s: &str) {
    let _ = std::io::stdout().write_all(s.as_bytes());
}

// ---------------------------------------------------------------- arguments

struct Args {
    words: Vec<String>,
    options: Vec<(String, String)>,
    flags: Vec<String>,
}

impl Args {
    fn parse(args: &[String], options: &[&str], flags: &[&str], words: usize) -> Result<Self> {
        let mut a = Args {
            words: vec![],
            options: vec![],
            flags: vec![],
        };
        let mut it = args.iter();
        while let Some(s) = it.next() {
            let (name, inline) = match s.split_once('=') {
                Some((n, v)) if n.starts_with("--") => (n, Some(v.to_owned())),
                _ => (s.as_str(), None),
            };
            if options.contains(&name) {
                let v = inline.or_else(|| it.next().cloned());
                let v = v.ok_or_else(|| err(format!("{name} needs a value")))?;
                a.options.push((name.to_owned(), v));
            } else if flags.contains(&name) && inline.is_none() {
                a.flags.push(name.to_owned());
            } else if s.starts_with('-') || a.words.len() == words {
                return Err(err(format!("unexpected argument {s}; see kinyctl help")));
            } else {
                a.words.push(s.clone());
            }
        }
        Ok(a)
    }

    fn option(&self, name: &str) -> Option<&str> {
        let hit = self.options.iter().rev().find(|(n, _)| n == name);
        hit.map(|(_, v)| v.as_str())
    }
}

async fn run(args: Vec<String>) -> Result<()> {
    let Some((cmd, rest)) = args.split_first() else {
        out(USAGE);
        return Ok(());
    };
    let parse = |options: &[&str], flags: &[&str], words| Args::parse(rest, options, flags, words);
    if matches!(cmd.as_str(), "help" | "--help" | "-h") {
        out(USAGE);
        return Ok(());
    }
    if matches!(cmd.as_str(), "version" | "--version") {
        out(concat!("kinyctl ", env!("CARGO_PKG_VERSION"), "\n"));
        return Ok(());
    }
    kiny::install_crypto()?;
    match cmd.as_str() {
        "login" => {
            let a = parse(&["--ca"], &[], 1)?;
            login(a.words.first().map(String::as_str), a.option("--ca")).await
        }
        "logout" => {
            parse(&[], &[], 0)?;
            let home = Home::find()?;
            let _lock = home.lock()?;
            match std::fs::remove_file(home.path("token.json")) {
                Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e.into()),
                _ => {
                    out("Logged out.\n");
                    Ok(())
                }
            }
        }
        "token" => {
            let a = parse(&["--server"], &[], 0)?;
            credential(a.option("--server")).await
        }
        "me" => {
            parse(&[], &[], 0)?;
            me().await
        }
        "clusters" => {
            parse(&[], &[], 0)?;
            let v = Session::open().await?.get("me").await?;
            let rows = list(&v["clusters"]).iter().map(|c| {
                let name = text(&c["name"]);
                let now = v["now"].as_u64().unwrap_or_else(unix_now);
                let here = |g: &&Value| list(&g["clusters"]).contains(&c["name"]);
                let grants = list(&v["grants"]).iter().filter(here);
                let grants: Vec<_> = grants
                    .map(|g| format!("{} ({})", text(&g["role"]), left(g, now)))
                    .collect();
                let access = match (c["open"] == true, grants.is_empty()) {
                    (false, _) => "on request".into(),
                    (true, true) => "standing".into(),
                    (true, false) => grants.join(", "),
                };
                let context = format!("{CONTEXT}-{name}");
                vec![name, context, access, text(&c["description"])]
            });
            let heads = ["CLUSTER", "CONTEXT", "ACCESS", "DESCRIPTION"];
            table(&heads, rows.collect());
            Ok(())
        }
        "kubeconfig" => {
            parse(&[], &[], 0)?;
            let s = Session::open().await?;
            let v = s.get("me").await?;
            kubeconfig(&s.home, &s.server, &v)
        }
        "roles" => {
            parse(&[], &[], 0)?;
            let v = Session::open().await?.get("me").await?;
            let rows = list(&v["roles"]).iter().map(|r| {
                let how = match r["auto_approve"] == true {
                    true => "at once",
                    false => "needs approval",
                };
                let max = span(r["max_duration"].as_u64().unwrap_or(0));
                let at = joined(&r["clusters"]);
                let about = text(&r["description"]);
                vec![text(&r["name"]), at, max, how.into(), about]
            });
            let heads = ["ROLE", "CLUSTERS", "MAX", "GRANTED", "DESCRIPTION"];
            table(&heads, rows.collect());
            Ok(())
        }
        "request" => {
            let a = parse(&["--for", "--reason", "--cluster"], &["--wait"], 1)?;
            let (Some(role), Some(reason)) = (a.words.first(), a.option("--reason")) else {
                return Err(err("usage: kinyctl request <role> --reason TEXT \
                                [--cluster a,b|all] [--for 2h] [--wait]"));
            };
            let s = Session::open().await?;
            let me = s.get("me").await?;
            let clusters = clusters(a.option("--cluster"), &me["roles"], role)?;
            let body = json!({"role": role, "clusters": clusters,
                              "duration": a.option("--for"), "reason": reason});
            let r = s.post("requests", &body).await?;
            show(&r);
            if r["status"] != "pending" {
                return Ok(());
            }
            out(&format!(
                "Waiting for approval. Link for an approver:\n  {}/kiny/#request/{}\n",
                s.server.url,
                text(&r["id"])
            ));
            match a.flags.is_empty() {
                true => Ok(()),
                false => decided(s, &text(&r["id"])).await,
            }
        }
        "give" => {
            let a = parse(&["--for", "--reason", "--cluster"], &[], 2)?;
            let ([user, role], Some(reason)) = (a.words.as_slice(), a.option("--reason")) else {
                return Err(err("usage: kinyctl give <user> <role> --reason TEXT \
                                [--cluster a,b|all] [--for 2h]"));
            };
            let s = Session::open().await?;
            let me = s.get("me").await?;
            let clusters = clusters(a.option("--cluster"), &me["give"], role)?;
            let body = json!({"user": user, "role": role, "clusters": clusters,
                              "duration": a.option("--for"), "reason": reason});
            show(&s.post("grants", &body).await?);
            Ok(())
        }
        "handover" => {
            let a = parse(&["--comment"], &[], 2)?;
            let (id, user) = match a.words.as_slice() {
                [user] => (None, user),
                [id, user] => (Some(id.as_str()), user),
                _ => return Err(err("usage: kinyctl handover [<id>] <user>")),
            };
            let s = Session::open().await?;
            let question = format!("Hand this over to {}", clean(user));
            let id = pick(&s.get("requests").await?, id, cmd, &question)?;
            let body = json!({"user": user, "comment": a.option("--comment")});
            show(&s.post(&format!("requests/{id}/handover"), &body).await?);
            Ok(())
        }
        "requests" => {
            let a = parse(&[], &["--all"], 0)?;
            requests(!a.flags.is_empty()).await
        }
        "approve" | "deny" | "cancel" | "revoke" => {
            let a = parse(&["--comment"], &[], 1)?;
            let id = a.words.first().map(String::as_str);
            let s = Session::open().await?;
            let question = format!("{}{}", cmd[..1].to_uppercase(), &cmd[1..]);
            let id = pick(&s.get("requests").await?, id, cmd, &question)?;
            let body = json!({"comment": a.option("--comment")});
            show(&s.post(&format!("requests/{id}/{cmd}"), &body).await?);
            Ok(())
        }
        _ => Err(err(format!("unknown command {cmd}; see kinyctl help"))),
    }
}

// ------------------------------------------------------------------- output

fn text(v: &Value) -> String {
    clean(v.as_str().unwrap_or_default())
}

fn list(v: &Value) -> &[Value] {
    v.as_array().map_or(&[], Vec::as_slice)
}

fn joined(v: &Value) -> String {
    let all: Vec<String> = list(v).iter().map(text).collect();
    match all.is_empty() {
        true => "-".into(),
        false => all.join(", "),
    }
}

fn table(heads: &[&str], rows: Vec<Vec<String>>) {
    if rows.is_empty() {
        out("Nothing to show.\n");
        return;
    }
    let head = heads.iter().map(|h| h.to_string()).collect();
    let rows: Vec<Vec<String>> = std::iter::once(head).chain(rows).collect();
    let width = |i: usize| rows.iter().map(|r| r[i].chars().count()).max().unwrap_or(0);
    let widths: Vec<usize> = (0..heads.len()).map(width).collect();
    let mut s = String::new();
    for r in &rows {
        let cells = r.iter().zip(&widths).map(|(c, w)| format!("{c:<w$}"));
        s.push_str(cells.collect::<Vec<_>>().join("  ").trim_end());
        s.push('\n');
    }
    out(&s);
}

fn span(sec: u64) -> String {
    let parts = [
        (sec / 86400, "d"),
        (sec / 3600 % 24, "h"),
        (sec / 60 % 60, "m"),
        (sec % 60, "s"),
    ];
    let used = parts.iter().filter(|(n, _)| *n > 0).take(2);
    let s: String = used.map(|(n, u)| format!("{n}{u}")).collect();
    match s.is_empty() {
        true => "0s".into(),
        false => s,
    }
}

fn left(r: &Value, now: u64) -> String {
    let end = r["expires_at"].as_u64().unwrap_or(0);
    format!("{} left", span(end.saturating_sub(now)))
}

fn status(r: &Value, now: u64) -> String {
    match r["status"].as_str() {
        Some("approved") => format!("active, {}", left(r, now)),
        _ => text(&r["status"]),
    }
}

/// What `--cluster` means for a role. Left to the server (which knows when
/// there is only one choice) unless the current context settles it.
fn clusters(option: Option<&str>, roles: &Value, role: &str) -> Result<Value> {
    match option {
        Some("all" | "*") => return Ok(json!(["*"])),
        Some(names) => {
            let names = names.split(',').map(str::trim).filter(|n| !n.is_empty());
            return Ok(json!(names.collect::<Vec<_>>()));
        }
        None => {}
    }
    let hit = list(roles).iter().find(|r| r["name"] == role);
    let all = hit.map_or(&[][..], |r| list(&r["clusters"]));
    if all.len() < 2 {
        return Ok(Value::Null);
    }
    let args = ["config", "current-context"].map(String::from);
    let context = kubectl(&args).unwrap_or_default();
    let here = context.strip_prefix(&format!("{CONTEXT}-"));
    match all.iter().find(|c| c.as_str() == here && here.is_some()) {
        Some(c) => {
            eprintln!("Cluster: {} (from the current kubectl context)", text(c));
            Ok(json!([c]))
        }
        None => {
            let names = all.iter().map(text).collect::<Vec<_>>().join(", ");
            Err(err(format!("choose with --cluster: {names}, or all")))
        }
    }
}

/// The request with this id, or the only one the action is possible for,
/// once the user has seen it and agreed.
fn pick(v: &Value, id: Option<&str>, action: &str, question: &str) -> Result<String> {
    if let Some(id) = id {
        return full_id(v, id);
    }
    let can = |r: &&Value| list(&r["can"]).iter().any(|c| c == action);
    let hits: Vec<&Value> = list(&v["requests"]).iter().filter(can).collect();
    let r = match hits.as_slice() {
        [] => return Err(err(format!("there is nothing you can {action}"))),
        [r] => r,
        _ => {
            hits.iter().for_each(|r| show(r));
            return Err(err("which one? give its id"));
        }
    };
    show(r);
    out(&format!("          {}\n", text(&r["reason"])));
    if !std::io::IsTerminal::is_terminal(&std::io::stdin()) {
        return Err(err("give the id to do this without being asked"));
    }
    out(&format!("{question}? [y/N] "));
    let _ = std::io::stdout().flush();
    let mut answer = String::new();
    std::io::stdin().read_line(&mut answer)?;
    match answer.trim().to_lowercase().as_str() {
        "y" | "yes" => full_id(v, r["id"].as_str().unwrap_or_default()),
        _ => Err(err("nothing was changed")),
    }
}

/// Wait until somebody decided on the request.
async fn decided(mut s: Session, id: &str) -> Result<()> {
    let mut failures = 0;
    loop {
        let round = async {
            // Also renews the login, should this take that long.
            s = Session::open().await?;
            let v = s.get("requests").await?;
            let hit = list(&v["requests"]).iter().find(|r| r["id"] == id);
            let r = hit.ok_or_else(|| err("the request is gone"))?.clone();
            if r["status"] == "pending" {
                let w = s.get(&format!("wait?v={}", text(&v["version"]))).await?;
                let pause = w["poll"].as_u64().unwrap_or(0).max(1);
                tokio::time::sleep(Duration::from_secs(pause)).await;
            }
            Ok::<_, kiny::util::BoxError>(r)
        };
        match round.await {
            Ok(r) if r["status"] == "pending" => failures = 0,
            Ok(r) => {
                show(&r);
                let comment = text(&r["comment"]);
                return match r["status"] == "approved" {
                    true => Ok(()),
                    false => Err(err(format!("not granted {comment}").trim_end())),
                };
            }
            Err(e) if failures == 5 => return Err(e),
            Err(_) => {
                failures += 1;
                tokio::time::sleep(Duration::from_secs(2 * failures)).await;
            }
        }
    }
}

fn short(r: &Value) -> String {
    text(&r["id"]).chars().take(8).collect()
}

fn show(r: &Value) {
    out(&format!(
        "{}  {} on {} for {}: {}\n",
        short(r),
        text(&r["role"]),
        joined(&r["clusters"]),
        text(&r["user"]),
        status(r, unix_now())
    ));
}

async fn me() -> Result<()> {
    let v = Session::open().await?.get("me").await?;
    out(&format!(
        "User:       {}\nGroups:     {}\n",
        text(&v["user"]),
        joined(&v["groups"]),
    ));
    let now = v["now"].as_u64().unwrap_or_else(unix_now);
    for g in list(&v["grants"]) {
        let (id, role, at) = (short(g), text(&g["role"]), joined(&g["clusters"]));
        out(&format!(
            "Temporary:  {role} on {at} ({}, {id})\n",
            left(g, now)
        ));
    }
    out("\n");
    let rows = list(&v["clusters"]).iter().filter(|c| c["open"] == true);
    let rows = rows.map(|c| vec![text(&c["name"]), joined(&c["kubernetes_groups"])]);
    table(&["CLUSTER", "KUBERNETES GROUPS THERE"], rows.collect());
    Ok(())
}

async fn requests(all: bool) -> Result<()> {
    let v = Session::open().await?.get("requests").await?;
    let now = v["now"].as_u64().unwrap_or_else(unix_now);
    let open = |r: &&Value| all || matches!(r["status"].as_str(), Some("pending" | "approved"));
    let rows = list(&v["requests"]).iter().filter(open).map(|r| {
        vec![
            short(r),
            text(&r["user"]),
            text(&r["role"]),
            joined(&r["clusters"]),
            span(r["duration"].as_u64().unwrap_or(0)),
            status(r, now),
            joined(&r["can"]),
            text(&r["reason"]),
        ]
    });
    let heads = [
        "ID", "USER", "ROLE", "CLUSTERS", "FOR", "STATUS", "YOU CAN", "REASON",
    ];
    table(&heads, rows.collect());
    Ok(())
}

/// Accepts the start of an id, as printed by `requests`.
fn full_id(v: &Value, prefix: &str) -> Result<String> {
    let ids = list(&v["requests"]).iter().filter_map(|r| r["id"].as_str());
    let hits: Vec<&str> = ids
        .filter(|id| prefix.len() >= 4 && id.starts_with(prefix))
        .collect();
    match hits.as_slice() {
        [id] if valid_name(id) => Ok(id.to_string()),
        [] => Err(err(format!("no request {prefix}"))),
        _ => Err(err(format!("{prefix} is ambiguous; give more of the id"))),
    }
}

// -------------------------------------------------------------------- files

#[derive(Clone, Serialize, Deserialize)]
struct Server {
    url: String,
    /// `ca.crt` in the same directory holds a private CA.
    ca: bool,
    issuer: String,
    client_id: String,
    scopes: String,
}

#[derive(Serialize, Deserialize)]
struct Tokens {
    /// Tokens are only used with the server and IdP they were obtained for.
    url: String,
    issuer: String,
    id_token: String,
    refresh_token: Option<String>,
}

impl Tokens {
    fn expires(&self) -> u64 {
        claims(&self.id_token)["exp"].as_f64().unwrap_or(0.0) as u64
    }

    fn fresh(&self, s: &Server) -> bool {
        self.belongs(s) && self.expires() > unix_now() + MARGIN
    }

    fn belongs(&self, s: &Server) -> bool {
        self.url == s.url && self.issuer == s.issuer
    }
}

/// Claims of an ID token that came straight from the token endpoint over
/// TLS. The server verifies the signature; this is for `exp` and `nonce`.
fn claims(token: &str) -> Value {
    let body = token.split('.').nth(1).unwrap_or_default();
    let bytes = URL_SAFE_NO_PAD.decode(body.trim_end_matches('='));
    serde_json::from_slice(&bytes.unwrap_or_default()).unwrap_or_default()
}

struct Home(PathBuf);

impl Home {
    fn find() -> Result<Self> {
        let var = |k| {
            std::env::var_os(k)
                .filter(|v| !v.is_empty())
                .map(PathBuf::from)
        };
        let dir = var("KINY_HOME")
            .or_else(|| var("XDG_CONFIG_HOME").map(|d| d.join("kiny")))
            .or_else(|| var("HOME").map(|d| d.join(".config/kiny")))
            .ok_or_else(|| err("HOME is not set"))?;
        // kubectl runs us from any directory.
        let dir = std::path::absolute(dir)?;
        if !dir.is_dir() {
            std::fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(&dir)
                .map_err(|e| err(format!("{}: {e}", dir.display())))?;
        }
        Ok(Home(dir))
    }

    fn path(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }

    /// Held while tokens are renewed. IdPs that rotate refresh tokens end
    /// the session when one is used twice, and kubectl starts us in parallel.
    fn lock(&self) -> Result<std::fs::File> {
        let f = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .open(self.path("lock"))?;
        f.lock()?;
        Ok(f)
    }

    fn read<T: serde::de::DeserializeOwned>(&self, name: &str) -> Option<T> {
        serde_json::from_slice(&std::fs::read(self.path(name)).ok()?).ok()
    }

    /// Replace a file in one step, readable by its owner only.
    fn write(&self, name: &str, data: &[u8]) -> Result<()> {
        let tmp = self.path(&format!(".{name}.{}", std::process::id()));
        let _ = std::fs::remove_file(&tmp);
        let save = || {
            let mut f = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&tmp)?;
            f.write_all(data)?;
            f.sync_all()?;
            std::fs::rename(&tmp, self.path(name))
        };
        save().map_err(|e| {
            let _ = std::fs::remove_file(&tmp);
            err(format!("{}: {e}", self.path(name).display()))
        })
    }

    fn server(&self) -> Result<Server> {
        self.read("config.json")
            .ok_or_else(|| err("not set up yet: run kinyctl login https://..."))
    }
}

// --------------------------------------------------------------------- http

fn loopback(url: &str) -> bool {
    let u: Option<hyper::Uri> = url.parse().ok();
    let host = u.as_ref().and_then(|u| u.host());
    u.as_ref().and_then(|u| u.scheme_str()) == Some("http")
        && matches!(host, Some("localhost" | "127.0.0.1" | "[::1]"))
}

/// https, or plain http to this machine (local testing).
fn check_url(url: &str, what: &str) -> Result<()> {
    let u: hyper::Uri = url.parse().map_err(|e| err(format!("{what} {url}: {e}")))?;
    let ok = u.scheme_str() == Some("https") && u.host().is_some() || loopback(url);
    ok.then_some(())
        .ok_or_else(|| err(format!("{what} {url} must be https://")))
}

/// Trusts the system's CAs, plus the private one if there is one.
fn client(ca: Option<&Path>, allow_http: bool) -> Result<HttpClient> {
    let roots = match ca {
        None => system_roots()?,
        Some(p) => {
            let mut roots = root_store_from_pem(&p.to_string_lossy())?;
            roots.add_parsable_certificates(rustls_native_certs::load_native_certs().certs);
            roots
        }
    };
    Ok(build_client(roots, allow_http))
}

async fn call(
    http: &HttpClient,
    method: Method,
    url: &str,
    token: Option<&str>,
    body: Option<&Value>,
) -> Result<Value> {
    let mut req = Request::builder().method(method).uri(url);
    if let Some(t) = token {
        req = req.header(header::AUTHORIZATION, format!("Bearer {t}"));
    }
    let req = req
        .header(header::ACCEPT, "application/json")
        .header(header::CONTENT_TYPE, "application/json")
        .body(req_body(body.map(Value::to_string).unwrap_or_default()))?;
    let work = async {
        let resp = http.request(req).await.map_err(|e| {
            // hyper's own text stops at "client error (Connect)".
            let mut cause: &dyn std::error::Error = &e;
            while let Some(c) = cause.source() {
                cause = c;
            }
            err(format!("{url}: {cause}"))
        })?;
        let status = resp.status();
        Ok::<_, kiny::util::BoxError>((status, read_body(resp, 4 << 20).await?))
    };
    let (status, body) = tokio::time::timeout(Duration::from_secs(30), work)
        .await
        .map_err(|_| err(format!("{url}: timed out")))??;
    let v: Result<Value, _> = serde_json::from_slice(&body);
    if !status.is_success() {
        let v = v.unwrap_or_default();
        return Err(match v["error"].as_str() {
            Some(e) => err(e),
            None => err(format!("{url}: HTTP {status}")),
        });
    }
    v.map_err(|_| {
        err(format!(
            "{url}: not a JSON response; is this a kiny address?"
        ))
    })
}

/// An authenticated connection to the access API.
struct Session {
    home: Home,
    server: Server,
    http: HttpClient,
    token: String,
}

impl Session {
    async fn open() -> Result<Self> {
        let home = Home::find()?;
        let server = home.server()?;
        let tty = std::io::IsTerminal::is_terminal(&std::io::stdin());
        let token = valid_token(&home, &server, tty).await?.id_token;
        let http = client(ca_path(&home, &server).as_deref(), false)?;
        Ok(Session {
            home,
            server,
            http,
            token,
        })
    }

    async fn get(&self, path: &str) -> Result<Value> {
        self.call(Method::GET, path, None).await
    }

    async fn post(&self, path: &str, body: &Value) -> Result<Value> {
        self.call(Method::POST, path, Some(body)).await
    }

    async fn call(&self, method: Method, path: &str, body: Option<&Value>) -> Result<Value> {
        let url = format!("{}/kiny/v1/{path}", self.server.url);
        call(&self.http, method, &url, Some(&self.token), body).await
    }
}

fn ca_path(home: &Home, s: &Server) -> Option<PathBuf> {
    s.ca.then(|| home.path("ca.crt"))
}

// -------------------------------------------------------------------- login

async fn login(url: Option<&str>, ca: Option<&str>) -> Result<()> {
    let home = Home::find()?;
    let server = match url {
        None if ca.is_some() => return Err(err("--ca needs the URL too")),
        None => home.server()?,
        Some(url) => {
            let url = url.trim_end_matches('/').trim_end_matches("/kiny");
            let url = match url.contains("://") {
                true => url.to_owned(),
                false => format!("https://{url}"),
            };
            let u: hyper::Uri = url.parse().map_err(|e| err(format!("{url}: {e}")))?;
            if u.scheme_str() != Some("https") || u.path() != "/" {
                return Err(err("the address must look like https://host[:port]"));
            }
            let http = client(ca.map(Path::new), false)?;
            let v = call(
                &http,
                Method::GET,
                &format!("{url}/kiny/v1/config"),
                None,
                None,
            )
            .await?;
            let get = |k: &str| {
                let s = v[k].as_str().filter(|s| !s.is_empty());
                let s = s.ok_or_else(|| err(format!("{url}: no {k}; is this a kiny address?")));
                s.map(str::to_owned)
            };
            let server = Server {
                ca: ca.is_some(),
                issuer: get("issuer")?,
                client_id: get("client_id")?,
                scopes: get("scopes")?,
                url,
            };
            if let Some(ca) = ca {
                home.write("ca.crt", &std::fs::read(ca)?)?;
            }
            server
        }
    };
    let tokens = {
        let _lock = home.lock()?;
        browser_login(&home, &server).await?
    };
    if url.is_some() {
        home.write("config.json", &serde_json::to_vec_pretty(&server)?)?;
    }
    let http = client(ca_path(&home, &server).as_deref(), false)?;
    let me = format!("{}/kiny/v1/me", server.url);
    let v = call(&http, Method::GET, &me, Some(&tokens.id_token), None).await?;
    out(&format!("Logged in as {}.\n", text(&v["user"])));
    kubeconfig(&home, &server, &v)
}

struct Idp {
    http: HttpClient,
    endpoints: Endpoints,
}

async fn idp(home: &Home, s: &Server) -> Result<Idp> {
    check_url(&s.issuer, "issuer")?;
    let http = client(ca_path(home, s).as_deref(), loopback(&s.issuer))?;
    let url = format!("{}/.well-known/openid-configuration", s.issuer);
    let endpoints = Endpoints::parse(
        &call(&http, Method::GET, &url, None, None).await?,
        &s.issuer,
    )?;
    check_url(&endpoints.authorization, "authorization endpoint")?;
    check_url(&endpoints.token, "token endpoint")?;
    Ok(Idp { http, endpoints })
}

/// Authorization code flow with PKCE and a loopback redirect (RFC 8252).
/// The caller holds the lock.
async fn browser_login(home: &Home, s: &Server) -> Result<Tokens> {
    let idp = idp(home, s).await?;
    let mut bound = None;
    for p in PORTS {
        if let Ok(l) = TcpListener::bind(("127.0.0.1", p)).await {
            bound = Some((l, p));
            break;
        }
    }
    let (listener, port) =
        bound.ok_or_else(|| err(format!("ports {PORTS:?} on this machine are in use")))?;
    let redirect = format!("http://localhost:{port}");
    let (state, nonce, verifier) = (random_token(), random_token(), random_token());
    let url = authorize_url(
        &idp.endpoints.authorization,
        &s.client_id,
        &s.scopes,
        &redirect,
        &state,
        &nonce,
        &pkce_challenge(&verifier),
    );
    eprintln!("Opening the login page. If no browser opens, visit:\n\n  {url}\n");
    open_browser(&url);
    let code = tokio::time::timeout(LOGIN_TIMEOUT, wait_for_code(listener, &state, &s.issuer))
        .await
        .map_err(|_| err("no login within 5 minutes"))??;
    let params = [
        ("grant_type", "authorization_code"),
        ("client_id", &s.client_id),
        ("code", &code),
        ("code_verifier", &verifier),
        ("redirect_uri", &redirect),
    ];
    let v = token_request(&idp.http, &idp.endpoints.token, &params).await?;
    let id_token = v["id_token"].as_str().unwrap_or_default();
    if claims(id_token)["nonce"].as_str() != Some(&nonce) {
        return Err(err("the IdP returned no ID token for this login"));
    }
    save_tokens(home, s, &v, None)
}

fn open_browser(url: &str) {
    let default = if cfg!(target_os = "macos") {
        "open"
    } else {
        "xdg-open"
    };
    let program = std::env::var("BROWSER").ok().filter(|b| !b.is_empty());
    let _ = Command::new(program.as_deref().unwrap_or(default))
        .arg(url)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn();
}

/// Serve the loopback address until the browser comes back with our state.
/// Each connection gets its own task, so an idle one can't block the login.
async fn wait_for_code(listener: TcpListener, state: &str, issuer: &str) -> Result<String> {
    let (tx, mut rx) = tokio::sync::mpsc::channel(1);
    loop {
        tokio::select! {
            Some(r) = rx.recv() => return r,
            c = listener.accept() => {
                let Ok((sock, _)) = c else { continue };
                let (tx, state, issuer) = (tx.clone(), state.to_owned(), issuer.to_owned());
                tokio::spawn(async move {
                    let work = redirect_back(sock, &state, &issuer);
                    if let Ok(Some(r)) = tokio::time::timeout(Duration::from_secs(10), work).await {
                        let _ = tx.send(r).await;
                    }
                });
            }
        }
    }
}

async fn redirect_back(mut sock: TcpStream, state: &str, issuer: &str) -> Option<Result<String>> {
    let mut buf = Vec::new();
    while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
        if buf.len() > 32 * 1024 || sock.read_buf(&mut buf).await.ok()? == 0 {
            return None;
        }
    }
    let head = String::from_utf8_lossy(&buf);
    let target = head.strip_prefix("GET ")?.split(' ').next()?;
    let outcome = parse_redirect(target, state, issuer);
    let (line, text) = match &outcome {
        Some(Ok(_)) => ("200 OK", "Logged in. You can close this page."),
        Some(Err(_)) => ("400 Bad Request", "Login failed. See the terminal."),
        None => ("404 Not Found", "Not found."),
    };
    let resp = format!(
        "HTTP/1.1 {line}\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: {}\r\n\
         Connection: close\r\nReferrer-Policy: no-referrer\r\n\r\n{text}",
        text.len()
    );
    let _ = sock.write_all(resp.as_bytes()).await;
    let _ = sock.shutdown().await;
    outcome
}

/// `None` for anything that isn't the answer to this login.
fn parse_redirect(target: &str, state: &str, issuer: &str) -> Option<Result<String>> {
    let params = query_params(target.split_once('?').map(|(_, q)| q));
    let get = |k| query_get(&params, k).filter(|v| !v.is_empty());
    if get("state") != Some(state) {
        return None;
    }
    if let Some(e) = get("error") {
        let detail = get("error_description").unwrap_or_default();
        return Some(Err(err(format!("the IdP refused the login: {e} {detail}"))));
    }
    if get("iss").is_some_and(|i| i.trim_end_matches('/') != issuer) {
        return Some(Err(err("the answer came from another IdP")));
    }
    Some(Ok(get("code")?.to_owned()))
}

fn save_tokens(home: &Home, s: &Server, v: &Value, old: Option<String>) -> Result<Tokens> {
    let t = Tokens {
        url: s.url.clone(),
        issuer: s.issuer.clone(),
        id_token: v["id_token"]
            .as_str()
            .ok_or_else(|| err("the IdP returned no ID token"))?
            .to_owned(),
        refresh_token: v["refresh_token"].as_str().map(str::to_owned).or(old),
    };
    home.write("token.json", &serde_json::to_vec(&t)?)?;
    Ok(t)
}

/// A token that is good for at least another minute: the stored one, a
/// renewed one, or (only if someone is there to do it) a new login.
async fn valid_token(home: &Home, s: &Server, interactive: bool) -> Result<Tokens> {
    let stored = || home.read::<Tokens>("token.json").filter(|t| t.belongs(s));
    if let Some(t) = stored().filter(|t| t.fresh(s)) {
        return Ok(t);
    }
    let _lock = home.lock()?;
    // Another process may have renewed it while we waited.
    let old = stored();
    if old.as_ref().is_some_and(|t| t.fresh(s)) {
        return Ok(old.expect("checked"));
    }
    if let Some(r) = old.and_then(|t| t.refresh_token) {
        match refresh(home, s, r).await {
            Ok(t) if t.fresh(s) => return Ok(t),
            Ok(_) => {}
            Err(e) => eprintln!("kinyctl: renewing the login: {}", clean(&e.to_string())),
        }
    }
    if !interactive {
        return Err(err(
            "not logged in, or the login has ended: run kinyctl login",
        ));
    }
    browser_login(home, s).await
}

async fn refresh(home: &Home, s: &Server, token: String) -> Result<Tokens> {
    let idp = idp(home, s).await?;
    let params = [
        ("grant_type", "refresh_token"),
        ("client_id", &s.client_id),
        ("refresh_token", &token),
        ("scope", &s.scopes),
    ];
    let v = token_request(&idp.http, &idp.endpoints.token, &params).await?;
    save_tokens(home, s, &v, Some(token))
}

// ------------------------------------------------------------------ kubectl

/// `ExecCredential` for kubectl, in the version it asked for.
/// `url` is the server the kubeconfig entry was written for. Only it may see
/// its tokens, also when the user has logged in somewhere else since.
async fn credential(url: Option<&str>) -> Result<()> {
    let info: Value = std::env::var("KUBERNETES_EXEC_INFO")
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default();
    let version = match info["apiVersion"].as_str() {
        Some("client.authentication.k8s.io/v1") => "client.authentication.k8s.io/v1",
        _ => "client.authentication.k8s.io/v1beta1",
    };
    let home = Home::find()?;
    let s = home.server()?;
    if let Some(url) = url.filter(|u| *u != s.url) {
        return Err(err(format!(
            "this context belongs to {url}, but you are logged in to {}: run kinyctl login {url}",
            s.url
        )));
    }
    let t = valid_token(&home, &s, info["spec"]["interactive"] == true).await?;
    let v = json!({
        "apiVersion": version,
        "kind": "ExecCredential",
        "status": {"token": t.id_token, "expirationTimestamp": rfc3339(t.expires() - MARGIN / 2)},
    });
    out(&format!("{v}\n"));
    Ok(())
}

fn kubectl(args: &[String]) -> Result<String> {
    let o = Command::new("kubectl")
        .args(args)
        .stdin(Stdio::null())
        .output()
        .map_err(|e| match e.kind() {
            std::io::ErrorKind::NotFound => err("kubectl is not installed"),
            _ => err(format!("kubectl: {e}")),
        })?;
    if !o.status.success() {
        let e = String::from_utf8_lossy(&o.stderr);
        return Err(err(format!("kubectl {}: {}", args[1], e.trim())));
    }
    Ok(String::from_utf8_lossy(&o.stdout).trim().to_owned())
}

/// Add every cluster to the user's kubeconfig. kubectl does the editing:
/// it knows $KUBECONFIG, file locking and everything else in the file.
fn kubeconfig(home: &Home, s: &Server, me: &Value) -> Result<()> {
    let clusters = list(&me["clusters"]);
    if clusters.is_empty() {
        out("No clusters are set up for you; kubeconfig was not changed.\n");
        return Ok(());
    }
    let run = |args: &[&str], more: Vec<String>| {
        let args = args.iter().map(|a| a.to_string()).chain(more);
        kubectl(&args.collect::<Vec<_>>())
    };
    let exe = std::env::current_exe()?;
    let mut user = vec![
        "--exec-api-version=client.authentication.k8s.io/v1beta1".into(),
        format!("--exec-command={}", exe.display()),
        "--exec-arg=token".into(),
        format!("--exec-arg=--server={}", s.url),
    ];
    if std::env::var_os("KINY_HOME").is_some() {
        user.push(format!("--exec-env=KINY_HOME={}", home.0.display()));
    }
    // One user entry per server: contexts of another one keep theirs.
    let login = format!("{CONTEXT}@{}", s.url.trim_start_matches("https://"));
    run(&["config", "set-credentials", &login], user)?;
    let mut names = Vec::new();
    for c in clusters {
        let name = c["name"].as_str().unwrap_or_default();
        if !valid_name(name) {
            return Err(err(format!("bad cluster entry {name:?}")));
        }
        let entry = format!("{CONTEXT}-{name}");
        // Always the address we logged in at: kubectl hands our token to it.
        let mut args = vec![format!("--server={}/clusters/{name}", s.url)];
        if let Some(p) = ca_path(home, s) {
            args.push(format!("--certificate-authority={}", p.display()));
            args.push("--embed-certs=true".into());
        }
        // Start from a clean entry: an old CA would otherwise stay in it.
        let _ = run(&["config", "delete-cluster", &entry], vec![]);
        run(&["config", "set-cluster", &entry], args)?;
        let refs = vec![format!("--cluster={entry}"), format!("--user={login}")];
        run(&["config", "set-context", &entry], refs)?;
        names.push(entry);
    }
    let current = run(&["config", "current-context"], vec![]).is_ok_and(|c| !c.is_empty());
    if !current {
        run(&["config", "use-context", &names[0]], vec![])?;
    }
    out(&format!("kubectl contexts: {}\n", names.join(", ")));
    let open = clusters.iter().position(|c| c["open"] == true).unwrap_or(0);
    out(&format!(
        "Try: kubectl --context {} get pods\n",
        names[open]
    ));
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(s: &[&str]) -> Vec<String> {
        s.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn arguments() {
        let p = |a: &[&str]| Args::parse(&args(a), &["--for", "--reason"], &["--all"], 1);
        let a = p(&["admin", "--for=2h", "--reason", "--odd= text"]).unwrap();
        assert_eq!(a.words, ["admin"]);
        assert_eq!(a.option("--for"), Some("2h"));
        assert_eq!(a.option("--reason"), Some("--odd= text"));
        assert!(p(&["a", "b"]).is_err());
        assert!(p(&["--nope"]).is_err());
        assert!(p(&["--all=1"]).is_err());
        assert!(p(&["--reason"]).is_err());
    }

    #[test]
    fn only_the_answer_to_this_login_counts() {
        let p = |t| parse_redirect(t, "s1", "https://idp");
        assert_eq!(p("/?code=c%2B1&state=s1").unwrap().unwrap(), "c+1");
        assert!(p("/?code=c1&state=other").is_none());
        assert!(p("/?code=c1").is_none());
        assert!(p("/favicon.ico").is_none());
        assert!(p("/?state=s1&error=access_denied").unwrap().is_err());
        let evil = "/?code=c1&state=s1&iss=https%3A%2F%2Fevil";
        assert!(p(evil).unwrap().is_err());
    }

    #[test]
    fn plain_http_only_to_this_machine() {
        for ok in [
            "https://idp/x",
            "http://localhost:9000",
            "http://127.0.0.1/a",
        ] {
            assert!(check_url(ok, "t").is_ok(), "{ok}");
        }
        for bad in [
            "http://idp/x",
            "http://localhost.evil.com",
            "file:///etc/passwd",
            "javascript:x",
            "",
        ] {
            assert!(check_url(bad, "t").is_err(), "{bad}");
        }
    }

    #[test]
    fn ids_and_text() {
        let v = json!({"requests": [{"id": "abcd1111-x"}, {"id": "abcd2222-x"}]});
        assert_eq!(full_id(&v, "abcd1").unwrap(), "abcd1111-x");
        assert!(full_id(&v, "abcd").is_err());
        assert!(full_id(&v, "").is_err());
        assert_eq!(clean("a\u{1b}[2Jb\u{202e}"), "a\u{fffd}[2Jb\u{fffd}");
        assert!(full_id(&v, "zzzz").is_err());
        assert_eq!(span(5400), "1h30m");
        assert_eq!(span(0), "0s");
    }

    #[test]
    fn cluster_choice() {
        let roles = json!([{"name": "a", "clusters": ["dev"]}]);
        let c = |o| clusters(o, &roles, "a").unwrap();
        assert_eq!(c(Some("dev, prod,")), json!(["dev", "prod"]));
        assert_eq!(c(Some("all")), json!(["*"]));
        // One choice, or a role we don't know: the server decides.
        assert_eq!(c(None), Value::Null);
        assert_eq!(clusters(None, &roles, "b").unwrap(), Value::Null);
    }

    #[test]
    fn files_are_private_and_replaced_whole() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("kinyctl-{}", random_token()));
        std::fs::create_dir(&dir).unwrap();
        let h = Home(dir.clone());
        h.write("token.json", b"{\"a\":1}").unwrap();
        h.write("token.json", b"{\"a\":2}").unwrap();
        let mode = std::fs::metadata(h.path("token.json"))
            .unwrap()
            .permissions();
        assert_eq!(mode.mode() & 0o777, 0o600);
        assert_eq!(h.read::<Value>("token.json").unwrap()["a"], 2);
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 1);
        std::fs::remove_dir_all(dir).unwrap();
    }
}
