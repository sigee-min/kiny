# Design and measurements

## Security and design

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
