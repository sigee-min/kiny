# kiny

[![CI](https://github.com/sigee-min/kiny/actions/workflows/ci.yml/badge.svg)](https://github.com/sigee-min/kiny/actions/workflows/ci.yml)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

Company login and temporary access for on-premises Kubernetes clusters, in one tiny pod.

People log in with the company IdP and get `kubectl` for every cluster with one command. Each group has default rights; anything more is requested, approved or handed over for a limited time, from a dashboard or the terminal. Everything is logged, and access that ends is cut off within a second, open `exec` sessions included.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/dashboard-dark.webp">
  <img alt="The dashboard: a request waiting for approval, my access with the time left, the clusters, and the form to request access" src="docs/dashboard-light.webp">
</picture>

- **No database, no extra infrastructure.** Users, groups and grants live in one Kubernetes `Secret`. There is no PVC, Redis, CRD or agent to run, back up or upgrade. Permissions are ordinary RBAC; updates and failover are left to the Deployment.
- **Tiny.** A single-threaded Rust binary in a `FROM scratch` image, with 32Mi and 100m as limits. See [Verification](#verification).
- **Users come from the IdP** over SCIM 2.0 (Okta, Entra ID, Keycloak with a SCIM plugin, …). Deactivating someone there ends everything here at once.

```text
 IdP ──SCIM──▶ :8444 ┌──────────── kiny (2 replicas) ───────────┐
                     │ users, groups, grants  ◀──▶  one Secret   │
 browser ──────────▶ │ /kiny/            dashboard and its API   │
 kubectl ──────────▶ │ /                 this cluster's apiserver│──▶ impersonated
         :8443       │ /clusters/<name>/ any other cluster's     │──▶ requests
                     └───────────────────────────────────────────┘
```

## Using it

Put `kinyctl` for your system on the `PATH`, from the [releases](https://github.com/sigee-min/kiny/releases) or [built from source](#development). Then

```bash
kinyctl login https://kiny.example.com:30443
```

opens the browser, logs you in and adds a `kubectl` context `kiny-<cluster>` for each cluster. From then on plain `kubectl` works, and logins are renewed in the background. With a private CA, add `--ca ca.crt`.

| I want to | Dashboard | Terminal |
| --- | --- | --- |
| get more rights for a while | **Request access** | `kinyctl request edit --cluster a,b --for 2h --reason "…" --wait` |
| approve a request | **Home**, or the link in the chat message | `kinyctl approve` |
| give someone a role right now, in several clusters | **Give access** | `kinyctl give ann@example.com edit --cluster all --for 1h --reason "…"` |
| pass the rest of my time to a colleague | **Hand over** | `kinyctl handover dan@example.com` |
| stop early | **Give back** / **Revoke** | `kinyctl revoke` |

When `kubectl` is refused something that a role would allow, the error message contains the `kinyctl request` command to run. <kbd>Ctrl</kbd>/<kbd>⌘</kbd> <kbd>K</kbd> in the dashboard finds every action by typing. Pages update by themselves, and can notify you while in the background.

The same dashboard serves everyone. **Home** shows what waits for your approval, your access and the clusters; **Activity** shows every request. Auditors and administrators also have **People** (users and groups) and **System** (the state of each cluster and the access log). It is about access only; it doesn't browse Kubernetes resources. It works on phones too, and follows the system's light or dark theme unless you choose one.

The dashboard is in English by default. Korean, Japanese, Chinese (Simplified), Spanish, German and French can be chosen in the user menu, and the browser remembers the choice. To add a language, copy `web/lang/ko.json`, translate it, and add it to `LANGUAGES` in both `web/src/lib/i18n.tsx` and `src/portal.rs`; a test checks that it is complete.

## Installing

1. Register a **public client with PKCE** at the IdP, with the redirect URIs `https://<kiny>/kiny/auth/callback`, `http://localhost:8000` and `http://localhost:18000`.

2. Create the Secrets. `PUBLIC_URL`'s host must be in the certificate.

   ```bash
   kubectl -n kube-system create secret tls kiny-tls --cert=tls.crt --key=tls.key
   ```

   ```bash
   kubectl -n kube-system create secret generic kiny-scim-token --from-literal=token="$(openssl rand -hex 32)"
   ```

   ```bash
   kubectl -n kube-system create secret generic kiny-session-key --from-literal=key="$(openssl rand -hex 32)"
   ```

3. Edit `deploy/settings.env` and `deploy/policy.json`, and apply them. Needs Kubernetes 1.30 or later.

   ```bash
   kubectl apply -k deploy/
   ```

4. Point the IdP's SCIM provisioning at `https://<host>/scim/v2` with the token from step 2. It is a separate Service, `kiny-scim`, which the NetworkPolicy opens only to the namespace `ingress-nginx`; change that to wherever your ingress runs.

**Exposing it without a cloud.** The Service is a NodePort (30443), which works anywhere. With MetalLB, kube-vip or another load balancer use `type: LoadBalancer`. Behind an Ingress or Gateway use **TLS passthrough**: `exec` and `port-forward` need upgraded connections, and `kubectl` must see kiny's own certificate or one it trusts.

**Private CA at the IdP.** Mount it and set `OIDC_CA_PATH`.

**Chat.** Requests, approvals, handovers and revocations can be posted to an incoming webhook (Slack, Mattermost, Rocket.Chat), with a link to the request; see `deploy/settings.env`.

### More clusters

Nothing runs in the other clusters. They need a ServiceAccount that may impersonate, and the same access groups:

```bash
deploy/add-cluster.sh seoul-prod <its-kubectl-context>
```

applies `deploy/member` there and stores the credentials in the Secret `kiny-clusters` next to kiny. Then add the line it prints to `policy.json` and apply that. Only kiny needs a route to the other apiservers; users don't. To replace a token, delete the Secret `kiny-token` in that cluster and run the script again.

## Policy

```json
{
  "clusters": [
    {"name": "dev", "description": "The cluster kiny runs in"},
    {"name": "seoul-prod", "server": "https://10.1.0.10:6443", "groups": ["sre"]}
  ],
  "defaults": {"developers": ["kiny:view"]},
  "roles": {
    "edit": {
      "description": "Change workloads",
      "kubernetes_groups": ["kiny:edit"],
      "requesters": ["developers"],
      "approvers": ["sre"],
      "max_duration": "8h"
    }
  },
  "auditors": ["security"],
  "admins": ["platform-admins"]
}
```

Names on the right of `requesters`, `approvers`, `groups` and so on are IdP groups. `kubernetes_groups` are group names that RBAC refers to; `deploy/access-groups` binds `kiny:view` and `kiny:cluster-admin` to the built-in ClusterRoles, and `kiny:edit` to `edit` in the namespace `default` only. Add a RoleBinding for each namespace people work in.

| Field | Meaning |
| --- | --- |
| `clusters[].server` | Address of the apiserver. Leave it out for the cluster kiny runs in |
| `clusters[].groups` | Who may connect (default: everyone). A grant for the cluster also lets its holder in |
| `defaults` | What members of a group always have, in every cluster they may connect to |
| `roles.*.clusters` | Where the role exists (default: all) |
| `roles.*.requesters` | Who may ask; `*` for everyone |
| `roles.*.approvers` | Who may approve, or give the role to someone directly |
| `roles.*.auto_approve` | Instead of approvers: granted at once, and logged |
| `roles.*.recipients` | Who may be given the role although they can't ask for it |
| `roles.*.transferable` | Holders may hand the rest of their time over |
| `roles.*.max_duration` | `1m` to `30d` |
| `auditors` | May read everything |
| `admins` | May also revoke any grant, but not approve |

A policy with a mistake keeps the new pod from starting while the old ones go on serving. Names starting with `kiny:` count only when they come from this file, so a group of that name in the IdP gives nothing.

There are always two people behind a grant that isn't `auto_approve`: nobody can approve their own request or give a role to themselves, and a grant can't be handed over to whoever approved it.

## When something fails

| What | Then |
| --- | --- |
| A pod or node dies | The other replica serves. Clients reconnect; state is in the Secret |
| Update of kiny | New connections move over first; open `exec` sessions of the old pod end with it |
| The IdP is down | Valid tokens and dashboard sessions go on working until they expire. No new logins |
| SCIM is down | Users stay as last known. Grants still end on time |
| The local apiserver can't be reached | Reads go on from memory for `STATE_MAX_STALENESS_SECONDS` (180); then **everything is refused and open sessions are cut**, as a revocation could have been missed |
| The state can't be decoded | The same, at once |
| Another cluster is down or hangs | `502` or `504` for that cluster only |
| The audit log can't be written | Requests are refused rather than go unrecorded |
| The chat webhook is down | Messages are lost. The audit log is the record |
| kiny is gone altogether | Use the clusters' own admin kubeconfig. Keep one per cluster somewhere safe |

## Audit log

One JSON object per line on stdout, for the log collector you already have: `api` (user, cluster, method, path, status, the grants in force and the apiserver's own audit id), `stream_end`, `access` (every step of every request), `login`, `denied` and `scim`. `AUDIT_LOG=write` leaves out reads. Query strings aren't logged, since `exec` carries its command line there.

The Secret keeps open requests and recent history (20 per user, 128 KB in all); older entries are only in the log.

## Configuration

| Variable | Required | Default | Description |
| --- | --- | --- | --- |
| `TLS_CERT_PATH` / `TLS_KEY_PATH` | yes | – | TLS certificate and key for both listeners |
| `SCIM_BEARER_TOKEN` | yes¹ | – | Bearer token the IdP uses for SCIM (at least 16 characters) |
| `SCIM_BEARER_TOKEN_FILE` | | – | Read the SCIM token from a file instead |
| `OIDC_ISSUER_URL` | yes | – | e.g. `https://org.okta.com/oauth2/default` |
| `OIDC_AUDIENCE` | yes | – | Expected JWT `aud` |
| `OIDC_USERNAME_CLAIM` | | `email` | JWT claim matched against SCIM `userName` |
| `OIDC_REQUIRE_EMAIL_VERIFIED` | | `true` | With the `email` claim, reject tokens that lack `email_verified: true` |
| `OIDC_CA_PATH` | | system roots | CA bundle for an IdP (or webhook) with a private CA |
| `STATE_SECRET_NAMESPACE` | yes | – | Namespace of the state Secret |
| `STATE_SECRET_NAME` | | `kiny-state` | Name of the state Secret |
| `PROXY_LISTEN_ADDR` | | `0.0.0.0:8443` | Kubernetes proxy listener |
| `SCIM_LISTEN_ADDR` | | `0.0.0.0:8444` | SCIM listener (also serves `/healthz`, `/readyz`) |
| `K8S_API_URL` | | `https://$KUBERNETES_SERVICE_HOST:$KUBERNETES_SERVICE_PORT` | Upstream apiserver |
| `SA_TOKEN_PATH` / `SA_CA_PATH` | | `/var/run/secrets/kubernetes.io/serviceaccount/{token,ca.crt}` | ServiceAccount credentials |
| `IMPERSONATE_GROUP_PREFIX` | | – | Prefix added to every SCIM group in `Impersonate-Group` (e.g. `idp:`), like the apiserver's `--oidc-groups-prefix` |
| `IMPERSONATE_SYSTEM_AUTHENTICATED` | | `false` | Also send `Impersonate-Group: system:authenticated` (the apiserver normally adds it on its own) |
| `MAX_CONNECTIONS` | | `256` | Concurrent connections on the proxy listener (about 30 KB each) |
| `MAX_CONNECTIONS_PER_IP` | | `64` | Concurrent proxy connections per client IP; `0` disables. Raise it if many users share one source IP (SNAT) |
| `MAX_REQUESTS_PER_USER` | | `100` | Requests and streams one user may have open per replica, over all clusters; more get `429`. So does anyone while kiny is short of memory |
| `SCIM_MAX_CONNECTIONS` | | `32` | Concurrent connections on the SCIM listener |
| `PUBLIC_URL` | | – | Address users reach kiny at. With `SESSION_KEY_FILE`, turns the dashboard on |
| `SESSION_KEY_FILE` | | – | File with at least 32 random characters that signs dashboard sessions. Changing it logs everyone out |
| `OIDC_CLIENT_ID` | | `OIDC_AUDIENCE` | Public client used by the dashboard and `kinyctl` |
| `OIDC_SCOPES` | | `openid email` | Add `offline_access` so `kinyctl` can renew logins |
| `POLICY_PATH` | | – | The policy file |
| `CLUSTERS_DIR` | | `/clusters` | `<name>.token` and `<name>.ca.crt` of the other clusters, re-read every 30 s |
| `WEBHOOK_URL_FILE` | | – | File with the URL of a chat webhook |
| `AUDIT_LOG` | | `all` | `all`, `write` or `off` (access decisions, logins and SCIM changes are always logged) |
| `STATE_MAX_STALENESS_SECONDS` | | `180` | Stop serving after this long without confirmation that the state is current (at least 90) |
| `STATE_WRITE_MAX_RETRIES` | | `8` | Retries per write batch after a 409 Conflict on the state Secret |

¹ One of `SCIM_BEARER_TOKEN` or `SCIM_BEARER_TOKEN_FILE` is required.

## SCIM support

Implements the subset of RFC 7643/7644 that Okta and Entra ID provisioning use:

- `GET/POST /scim/v2/Users`, `GET/PUT/PATCH/DELETE /scim/v2/Users/{id}`. Duplicate `userName` returns `409`.
- `GET/POST /scim/v2/Groups`, `GET/PUT/PATCH/DELETE /scim/v2/Groups/{id}`. PATCH supports `add`, `remove` and `replace` with `path: "members"` and `members[value eq "..."]`.
- Filters of the form `attr eq "value"` on `userName`, `displayName`, `externalId` and `id`; `startIndex`/`count` paging; `excludedAttributes=members`.
- Entra ID quirks such as capitalised ops (`"Replace"`) and string booleans (`"False"`).
- `ServiceProviderConfig` and `ResourceTypes`.

## Design notes

- **Header spoofing is impossible.** Every client `Impersonate-*` header (any case) and the client `Authorization` header are removed before kiny injects its own `Authorization: Bearer <SA token>`, `Impersonate-User` and one `Impersonate-Group` per SCIM group.
- **Reserved names are blocked twice.** SCIM refuses `userName`s starting with `system:` or `kubeadm:` (any case), and the proxy never injects such a user or group, so neither `system:masters` nor kubeadm's `kubeadm:cluster-admins` can be granted from the IdP. Set `IMPERSONATE_GROUP_PREFIX` to keep IdP groups in their own namespace entirely.
- **One login, one user.** Login lookup folds case exactly like SCIM's uniqueness check (ASCII only), so look-alike Unicode names such as `\u212Aate` (Kelvin sign) can't resolve to `kate`. Identity strings with control characters, or over 256 bytes, are rejected with `400`.
- **Unverified emails are rejected.** With the default `email` claim, tokens must carry `email_verified: true`. Entra ID doesn't send this claim and its `email` is user-editable, so use `OIDC_USERNAME_CLAIM=upn` (or `preferred_username`) there rather than turning the check off.
- **Unauthenticated clients can't hold the proxy.** TLS handshakes time out after 5 s and request heads (including keep-alive idle) after 15 s. `401` responses close the connection, and each client IP gets at most 64 slots. A peer that stops reading for 60 s is dropped, but quiet watches and exec sessions are unaffected. Rejected-token logs are limited to one line per second.
- **Verified tokens are cached.** Tokens are cached by SHA-256 until their `exp`, so steady-state requests skip signature verification. The cache is cleared whenever the JWKS changes.
- **Sessions end on any privilege reduction.** Live streams are cancelled when a user is deactivated, deleted or renamed, or loses any group. A `PUT` that omits `active` keeps the current value, so a profile update can't re-enable a deactivated user. A write that is a no-op locally is confirmed against the live Secret before it succeeds, so a stale replica can't swallow a deactivation.
- **Watches can't silently die.** Watch windows are 60 s, a stream silent for 75 s is restarted, apiserver calls time out after 15 s, and connections use TCP keepalive.
- **Writes use JSON merge `PATCH` with `metadata.resourceVersion`.** It gives the same 409 optimistic-locking semantics as `PUT`, without wiping labels or annotations set by Helm or other tools.
- **One writer per replica with group commit.** SCIM changes queued while a PATCH is in flight go out together in the next PATCH. This prevents one replica from starving the other when both write continuously; retries use jittered backoff and re-read the Secret after the backoff.
- **The state is small on disk and in memory.** The Secret holds plain JSON while it fits and a gzip-compressed compact form beyond ~1 MB. The compact form stores a group's members as gaps between positions in the sorted user list (about one byte per membership instead of a 36-byte random id that gzip cannot shrink). A digest of the id list is stored with it, so a hand-edited user list is rejected instead of shifting memberships onto other users. A state over 64 MiB uncompressed is refused before it is written, and decompression is capped at the same size. In memory, ids, names and unchanged records are shared `Arc`s, and each user's `Impersonate-*` header values are rendered once per state change, so a proxied request only looks up the user and bumps reference counts (about 1 µs and 3 allocations from lookup to upstream URI, down from 1.5 µs and 28). A write sends the state it computed and reads back only the new `resourceVersion`; a replica's own write echoed by the watch is recognised and not decoded again.
- **An unreadable state fails closed.** A replica that sees a newer state it can't decode (a later format, or corruption) turns not-ready, answers `503` and cancels every live session until a state loads, rather than keep serving a snapshot in which a revoked user may still be active.
- **The browser never holds a Kubernetes credential.** The dashboard uses a signed, `HttpOnly` `__Host-` cookie that only `/kiny/` accepts and that is never passed on to a cluster. The page has a strict Content-Security-Policy and puts every value in as text. Writes need a custom header and the right origin.
- **A cluster can't reach into another one.** Each has its own credentials and never sees a user's token. A redirect is passed on only if it stays in the same cluster, because `kubectl` follows redirects with the token.
- **One user can't take kiny down for the others.** Open requests and changes per minute are limited per user, new ones are put off with `429` and `Retry-After` while memory is short (clients that read slowly make kiny hold data for them), part of the Secret is kept free for grants, and part for deactivating people when it is full.
- **kiny's own credentials are powerful.** Whoever can read the Secret `kiny-clusters`, or run pods as the ServiceAccount `kiny`, can impersonate anyone in those clusters. `kube-system` in kiny's cluster therefore holds the keys to all of them. The built-in `edit` role can read Secrets and create pods, so bind it only in application namespaces, never cluster-wide.
- **Health probes are only on the SCIM port.** `/healthz` (liveness) and `/readyz` (state and JWKS loaded) live there, because on `:8443` they would shadow the apiserver's own `/healthz`.

## Verification

Tested on single-node kind clusters with 2 replicas and the `FROM scratch` image:

| Check | Result |
| --- | --- |
| End to end: `tests/e2e/run.sh`, two clusters, 2 replicas | all 140 checks pass; 0 of 1,228 requests failed during a rolling update |
| Memory: 500 users / 51 groups loaded, 20 concurrent `kubectl` requests × 3 plus live watch and exec | RSS **4.7 MB** idle, **5.6–6.0 MB** under load, **8.3 MB** peak (VmHWM, including bulk SCIM writes) |
| Memory per connection: 128 idle authenticated TLS keep-alive connections | **5.9 MB** RSS (about 30 KB per connection) |
| State scale, same data on both builds: 1,000 users with name and email, 60 groups × 50 members | Secret 479 KB in both (same plain-JSON format), RSS **4.2 MB** (was 8.0 MB), peak **6.7 MB** (was 16.9 MB), SCIM `PATCH` **105 ms** (was 292 ms) at the 100m CPU limit |
| State scale: 6,000 users, 60 groups × 300 members (random UUIDs) | Secret **405 KB** (772 KB as gzipped plain JSON); RSS **8.8 MB**, peak **16 MB** while a change is applied; SCIM `PATCH` 0.1–0.24 s at the 100m CPU limit |
| State scale: 10,000 and 13,000 users, 60 groups of 5% each | Secret 687 KB and 891 KB; RSS 13.1 and 16 MB, peak 25–28 MB and **32 MB**; SCIM `PATCH` 0.2–0.5 s and 0.3–0.7 s |
| Unreadable state: `state.json` replaced with undecodable data while a watch is open | Watch cut, proxy and `/readyz` return `503`; restoring the Secret recovers without a restart |
| CPU: 20 keep-alive clients listing pods for 20 s at the 100m CPU limit, audit log on | **0.24 ms** CPU per proxied request, 412 req/s, 0 errors; RSS 4.4 MB |
| Slow readers: 256 connections of 5 users that ask for `/openapi/v2` and hardly read | About 45 served, the rest `429`; no restart, peak 16.7 MB, 2 MB afterwards |
| Image | 1.7 MB compressed, of which the dashboard is about 0.2 MB |
| Token attacks: `alg: none`, HS256 signed with the JWKS, tampered payload, expired, wrong `aud`, `email_verified` false or missing | all `401` |
| Identity attacks: Kelvin-sign look-alike of a provisioned user, `SYSTEM:` claim, groups `system:masters`, `kubeadm:cluster-admins`, CRLF in `userName` | separate unprivileged user, `403`, groups never injected, SCIM `400` |
| Request smuggling: `Content-Length` + `Transfer-Encoding`, obfuscated `Transfer-Encoding`, obs-fold header continuation, 32 KB header | `400`, `400`, `400`, `431` |
| Connection exhaustion: 300 raw TCP sockets from one pod; pipelining without reading | 64 accepted and dropped after 5 s, other clients served in 9 ms; stalled connection closed at 60 s |
| Header spoofing: sent `Impersonate-Group: system:masters`, `impersonate-user: admin`, `IMPERSONATE-EXTRA-x` | apiserver saw only `alice@company.com`, `[k8s-dev-group, system:authenticated]` |
| Instant revocation: `exec`, `get -w`, `logs -f` open via pod B; `PATCH active=false` sent to pod A | Pod B closed all three streams **~85 ms** after the PATCH started (a lone watch: **10–50 ms**); later requests get 403 |
| Streaming through kiny over WebSocket (kubectl default) and SPDY: `exec -it`, `exec -i`, `attach`, `attach -i`, `cp` (300 KB), `port-forward` | TTY allocated, stdin forwarded both ways, `cp` round-trip byte-identical, `port-forward` 20/20 `200` on both protocols |
| Revocation of open sessions: `port-forward`, `attach -i`, `exec -i` open; `PATCH active=false` | All three closed within ~1.5 s of sending (client startup included); the `port-forward` listener exits and later requests get 403 |
| HA propagation: group removal via pod A, read via pod B | Visible on the first read after the PATCH (170 ms including the PATCH) |
| Restart: both pods force-deleted | Both new pods loaded `500 users, 51 groups` with the same permissions |
| Concurrent writes: 8 parallel SCIM writers across both pods, ~550 writes | 33 conflicts absorbed by retries; 2 transient 503s handled by client retry |

When both replicas write continuously, a write can still run out of retries and return `503`. Okta and Entra ID retry 5xx responses, so provisioning completes.

## Limitations

- No TLS certificate hot reload; rotate certificates with a rolling restart.
- A Secret holds at most 1 MiB, of which 128 KB are kept for grants. The rest fits roughly 13,000 users with names, emails and three group memberships each. The default 32Mi memory limit is enough for about 10,000 of them; raise it to 48Mi beyond that. Every change rewrites the whole state, so SCIM write latency grows with its size under a tight CPU limit.
- SCIM filters support only `attr eq "value"`, which is enough for Okta and Entra ID provisioning.
- `MAX_CONNECTIONS_PER_IP` counts the source IP kiny sees. Behind SNAT (e.g. a `LoadBalancer` with `externalTrafficPolicy: Cluster`), many users share one IP; use `externalTrafficPolicy: Local` or raise the limit.
- resourceVersions are compared numerically. After an etcd restore that rewinds them, restart kiny so it reloads the Secret.

## Development

| File | Responsibility |
| --- | --- |
| `src/access.rs` | Policy; requesting, approving, giving, handing over and revoking |
| `src/state.rs` | Users, groups and grants, the lookup index built from them, what a change takes away, and open sessions |
| `src/compact.rs`, `src/kube.rs`, `src/sync.rs` | State encoding, apiserver client, watch loop and group-commit writer |
| `src/scim.rs` | SCIM 2.0 |
| `src/oidc.rs` | Discovery, JWKS, token checks and cache, login |
| `src/proxy.rs`, `src/clusters.rs` | Impersonating proxy and the clusters behind it |
| `src/portal.rs` | The dashboard's API; serves the built page from the binary |
| `web/` | The dashboard: React, Tailwind CSS and shadcn/ui; translations in `web/lang` |
| `src/audit.rs`, `src/notify.rs` | Audit log, chat messages |
| `src/server.rs` | TLS listeners, connection limits and timeouts |
| `src/bin/kinyctl.rs` | Command line tool |
| `src/bench.rs` | Allocation-counting benchmarks: `cargo test --release bench -- --ignored --nocapture --test-threads=1` |

The dashboard is built first, with Node 22 or later (the `Dockerfile` does this by itself):

```bash
npm --prefix web ci && npm --prefix web run build
```

```bash
cargo test
```

```bash
cargo build --release --bin kinyctl
```

```bash
tests/e2e/run.sh
```

The end-to-end test needs Docker, kind and kubectl. It creates two clusters, deploys the manifests above with a stand-in IdP and checks logins, requests, handovers, revocation across replicas, expiry, a hanging cluster, broken state and policy, and rolling updates. `tests/e2e/run.sh up` only sets up, for trying the dashboard at https://localhost:18443/kiny/; `down` removes it all.

## CI and releases

| Workflow | Trigger | What it does |
| --- | --- | --- |
| `.github/workflows/ci.yml` | push to `main`, pull requests, reused by releases | dashboard build, `cargo fmt --check`, `clippy -D warnings`, `cargo test`, image build (no push), end-to-end test on kind |
| `.github/workflows/release.yml` | **manual** (`workflow_dispatch`) | validate → CI → native amd64/arm64 builds → multi-arch image on GHCR → `vX.Y.Z` tag and GitHub Release |

To release:

1. Bump `version` in `Cargo.toml` (run `cargo check` to update `Cargo.lock`) and merge to `main`.
2. In GitHub, open Actions → **Release** → Run workflow and enter the version (e.g. `0.2.0`). Untick `latest` to leave `:latest` where it is.

```bash
gh workflow run release.yml -f version=0.2.0
```

The workflow refuses to run from a branch other than `main`, with a non-semver version, with a version that differs from `Cargo.toml`, or when the tag already exists.

Each release produces:

- `ghcr.io/sigee-min/kiny:X.Y.Z`, `:X.Y` and `:latest` for linux/amd64 and linux/arm64, with buildx provenance.
- For pre-releases (e.g. `1.0.0-rc.1`), only the `:X.Y.Z-rc.1` tag, and the GitHub Release is marked as a prerelease.
- Release assets: static `kiny-linux-{amd64,arm64}` binaries, `kinyctl` for Linux and macOS, `SHA256SUMS`, and release notes with the image digest.

Dependabot opens weekly update PRs for Cargo, npm, GitHub Actions and the Docker base images.

## License

Licensed under the [Apache License, Version 2.0](LICENSE).
