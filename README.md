# kiny

[![CI](https://github.com/sigee-min/kiny/actions/workflows/ci.yml/badge.svg)](https://github.com/sigee-min/kiny/actions/workflows/ci.yml)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

An ultra-light SCIM 2.0 server and Kubernetes impersonation proxy.

kiny receives SCIM 2.0 provisioning events from your IdP (Okta, Entra ID, …), keeps users and groups in a single Kubernetes `Secret`, authenticates `kubectl` requests with OIDC, and forwards them to `kube-apiserver` with `Impersonate-*` headers.

- Single-threaded tokio, HTTP/1.1, rustls (ring), no OpenSSL. The `FROM scratch` image is **3.7 MB**; RSS is **2 MB** idle, **4 MB** with 1,000 users and **under 10 MB** with 6,000.
- Management plane (SCIM, `:8444`) and data plane (Kubernetes proxy, `:8443`) listen on separate ports, so each can have its own `NetworkPolicy`.
- No database, PVC or Redis. State lives in one `Secret`: written with optimistic locking and synchronised across replicas with a watch.
- Deprovisioning takes effect immediately: when a user is deactivated, deleted or loses a group, their open `exec`, `attach`, `port-forward`, `watch` and `logs -f` streams are cut on every replica.

```text
[IdP: Okta / Entra ID]                 [User: kubectl (OIDC JWT)]
          │ SCIM (bearer token)                    │ HTTPS
          ▼                                        ▼
┌────────────────────────── kiny pod ──────────────────────────┐
│  SCIM server :8444                  K8s proxy :8443           │
│   /scim/v2/Users, /Groups            1. verify OIDC JWT       │
│   write ─▶ Secret (409 retry)        2. look up user/groups   │
│                                      3. strip Impersonate-*   │
│  Secret watcher ─▶ ArcSwap<State>    4. inject identity       │
│                    SessionTracker    5. stream / upgrade      │
└──────────────┬──────────────────────────────────┬────────────┘
               │ get / watch / patch Secret        │ impersonated requests
               ▼                                   ▼
                     kube-apiserver
```

## Source layout

| File | Responsibility |
| --- | --- |
| `src/state.rs` | `ScimStore` (persisted model, shared `Arc` records), `StateSnapshot` (O(1) lookup index with pre-rendered headers), privilege-reduction diff, `SessionTracker` (one `CancellationToken` per user) |
| `src/kube.rs` | apiserver client: ServiceAccount token reload every 5 minutes, Secret GET/POST/PATCH/WATCH, gzip state encoding |
| `src/sync.rs` | Secret watch loop (exponential backoff, full re-read on 410 or disconnect), group-commit writer with 409 retries |
| `src/scim.rs` | SCIM `/Users`, `/Groups`, `ServiceProviderConfig`, `ResourceTypes`; pure functions, unit tested |
| `src/oidc.rs` | Discovery and cached JWKS, RS256/ES256, forced refresh on unknown `kid` (at most every 30 s), hourly refresh, verified-token cache |
| `src/proxy.rs` | Header stripping and injection, streaming proxy, SPDY/WebSocket upgrade piping, session cancellation |
| `src/server.rs` | TLS listener, global and per-IP connection caps, handshake/header/write-stall timeouts, `max_buf_size(16 KiB)` |
| `src/bench.rs` | Allocation-counting benchmarks for the request, write and reload paths (`cargo test --release bench -- --ignored --nocapture --test-threads=1`) |

## Build and deploy

```bash
cargo test
```

```bash
docker build -t kiny:dev .
```

Released images are published as `ghcr.io/sigee-min/kiny` (see [Releases](#ci-and-releases)).

Create the TLS and SCIM token Secrets described at the top of `deploy/deployment.yaml`, then:

```bash
kubectl apply -f deploy/rbac.yaml -f deploy/deployment.yaml
```

`deploy/rbac.yaml` pre-creates the empty state Secret, so kiny's RBAC needs no `create` permission. It may only `get`, `watch`, `update` and `patch` that one Secret by name, and only `impersonate` users and groups.

Example user kubeconfig with [kubelogin](https://github.com/int128/kubelogin):

```yaml
users:
- name: oidc
  user:
    exec:
      apiVersion: client.authentication.k8s.io/v1beta1
      command: kubectl
      args: [oidc-login, get-token, --oidc-issuer-url=https://org.okta.com/oauth2/default, --oidc-client-id=kubernetes, --oidc-extra-scope=email]
```

Point the cluster's `server` at the kiny proxy Service and set `certificate-authority` to the CA of kiny's TLS certificate.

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
| `OIDC_CA_PATH` | | system roots | CA bundle for an IdP with a private CA |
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
| `SCIM_MAX_CONNECTIONS` | | `32` | Concurrent connections on the SCIM listener |
| `STATE_WRITE_MAX_RETRIES` | | `3` | Retries per write batch after a 409 Conflict on the state Secret |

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
- **The state is small on disk and in memory.** The Secret holds plain JSON while it fits (byte-identical to earlier versions, so a mixed-version rollout keeps working) and gzip-compressed JSON beyond ~1 MB, a size earlier versions could never have stored. A state over 64 MiB uncompressed is refused before it is written, and decompression is capped at the same size. In memory, ids, names and unchanged records are shared `Arc`s, and each user's `Impersonate-*` header values are rendered once per state change, so a proxied request only looks up the user and bumps reference counts (about 1 µs and 3 allocations from lookup to upstream URI, down from 1.5 µs and 28). A write sends the state it computed and reads back only the new `resourceVersion`; a replica's own write echoed by the watch is recognised and not decoded again.
- **An unreadable state fails closed.** A replica that sees a newer state it can't decode (a later format, or corruption) turns not-ready, answers `503` and cancels every live session until a state loads, rather than keep serving a snapshot in which a revoked user may still be active.
- **Health probes are only on the SCIM port.** `/healthz` (liveness) and `/readyz` (state and JWKS loaded) live there, because on `:8443` they would shadow the apiserver's own `/healthz`.

## Verification

Tested on a single-node kind cluster with 2 replicas and the `FROM scratch` image:

| Check | Result |
| --- | --- |
| Memory: 500 users / 51 groups loaded, 20 concurrent `kubectl` requests × 3 plus live watch and exec | RSS **4.7 MB** idle, **5.6–6.0 MB** under load, **8.3 MB** peak (VmHWM, including bulk SCIM writes) |
| Memory per connection: 128 idle authenticated TLS keep-alive connections | **5.9 MB** RSS (about 30 KB per connection) |
| State scale, same data on both builds: 1,000 users with name and email, 60 groups × 50 members | Secret 479 KB in both (same plain-JSON format), RSS **4.2 MB** (was 8.0 MB), peak **6.7 MB** (was 16.9 MB), SCIM `PATCH` **105 ms** (was 292 ms) at the 100m CPU limit |
| State scale: 6,000 users, 60 groups × 300 members (random UUIDs) | Secret **765 KB**; RSS **9.5 MB**, peak **19 MB** while a change is decoded; SCIM `PATCH` 0.2–0.6 s at the 100m CPU limit. The previous build was OOM-killed at the 16Mi limit around 1,300 users |
| Unreadable state: `state.json` replaced with undecodable data while a watch is open | Watch cut, proxy and `/readyz` return `503`; restoring the Secret recovers without a restart |
| CPU: 20 keep-alive clients listing pods for 20 s at the 100m CPU limit | **0.33 ms** CPU per proxied request, 302 req/s, 0 errors (`opt-level = "s"`; `"z"` used 0.53 ms per request for a 0.14 MB smaller image) |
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

When both replicas write continuously, the default of 3 retries occasionally returns `503`. Okta and Entra ID retry 5xx responses, so provisioning still completes; if large bulk syncs are frequent, set `STATE_WRITE_MAX_RETRIES` to 5–8.

## Limitations

- No TLS certificate hot reload; rotate certificates with a rolling restart.
- A Secret holds at most 1 MiB. Compressed, that fits roughly 8,000 users with names, emails and three group memberships each (6,000 such users take 765 KB). Every change rewrites the whole state, so SCIM write latency grows with its size under a tight CPU limit.
- SCIM filters support only `attr eq "value"`, which is enough for Okta and Entra ID provisioning.
- `MAX_CONNECTIONS_PER_IP` counts the source IP kiny sees. Behind SNAT (e.g. a `LoadBalancer` with `externalTrafficPolicy: Cluster`), many users share one IP; use `externalTrafficPolicy: Local` or raise the limit.
- resourceVersions are compared numerically. After an etcd restore that rewinds them, restart kiny so it reloads the Secret.

## CI and releases

| Workflow | Trigger | What it does |
| --- | --- | --- |
| `.github/workflows/ci.yml` | push to `main`, pull requests, reused by releases | `cargo fmt --check`, `clippy -D warnings`, `cargo test`, image build (no push) |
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
- Release assets: static `kiny-linux-{amd64,arm64}` binaries, `SHA256SUMS`, and release notes with the image digest.

Dependabot opens weekly update PRs for Cargo, GitHub Actions and the Docker base image.

## License

Licensed under the [Apache License, Version 2.0](LICENSE).
