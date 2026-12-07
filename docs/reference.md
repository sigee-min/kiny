# Reference

## Policy

`deploy/policy.json`. Names on the right of `requesters`, `approvers`, `groups` and so on are IdP groups. `kubernetes_groups` are group names that RBAC refers to; `deploy/access-groups` binds `kiny:view` and `kiny:cluster-admin` to the built-in ClusterRoles, and `kiny:edit` to `edit` in the namespace `default` only. Add a RoleBinding for each namespace people work in.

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

## Exposing kiny

**Exposing it without a cloud.** The Service is a NodePort (30443), which works anywhere. With MetalLB, kube-vip or another load balancer use `type: LoadBalancer`. Behind an Ingress or Gateway use **TLS passthrough**: `exec` and `port-forward` need upgraded connections, and `kubectl` must see kiny's own certificate or one it trusts.

**Private CA at the IdP.** Mount it and set `OIDC_CA_PATH`.

**Chat.** Requests, approvals, handovers and revocations can be posted to an incoming webhook (Slack, Mattermost, Rocket.Chat), with a link to the request; see `deploy/settings.env`.

To replace the token of another cluster, delete the Secret `kiny-token` there and run `deploy/add-cluster.sh` again.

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

## SCIM

Implements the subset of RFC 7643/7644 that Okta and Entra ID provisioning use:

- `GET/POST /scim/v2/Users`, `GET/PUT/PATCH/DELETE /scim/v2/Users/{id}`. Duplicate `userName` returns `409`.
- `GET/POST /scim/v2/Groups`, `GET/PUT/PATCH/DELETE /scim/v2/Groups/{id}`. PATCH supports `add`, `remove` and `replace` with `path: "members"` and `members[value eq "..."]`.
- Filters of the form `attr eq "value"` on `userName`, `displayName`, `externalId` and `id`; `startIndex`/`count` paging; `excludedAttributes=members`.
- Entra ID quirks such as capitalised ops (`"Replace"`) and string booleans (`"False"`).
- `ServiceProviderConfig` and `ResourceTypes`.

## Limits

- No TLS certificate hot reload; rotate certificates with a rolling restart.
- A Secret holds at most 1 MiB, of which 128 KB are kept for grants. The rest fits roughly 13,000 users with names, emails and three group memberships each. The default 32Mi memory limit is enough for about 10,000 of them; raise it to 48Mi beyond that. Every change rewrites the whole state, so SCIM write latency grows with its size under a tight CPU limit.
- SCIM filters support only `attr eq "value"`, which is enough for Okta and Entra ID provisioning.
- `MAX_CONNECTIONS_PER_IP` counts the source IP kiny sees. Behind SNAT (e.g. a `LoadBalancer` with `externalTrafficPolicy: Cluster`), many users share one IP; use `externalTrafficPolicy: Local` or raise the limit.
- resourceVersions are compared numerically. After an etcd restore that rewinds them, restart kiny so it reloads the Secret.
