# kiny

[![CI](https://github.com/sigee-min/kiny/actions/workflows/ci.yml/badge.svg)](https://github.com/sigee-min/kiny/actions/workflows/ci.yml)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

Company login and temporary access for on-premises Kubernetes clusters.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/dashboard-dark.webp">
  <img alt="The dashboard, showing my access and the time left" src="docs/dashboard-light.webp">
</picture>

- **One login** for `kubectl` in every cluster, with your IdP (OIDC and SCIM)
- **Access that ends by itself**: request, approve, give or hand over a role for a limited time
- **No database**: one small pod, its state in a Kubernetes Secret

## Use

Get `kinyctl` from the [releases](https://github.com/sigee-min/kiny/releases) or [build it](CONTRIBUTING.md), then log in once:

```bash
kinyctl login https://kiny.example.com:30443
```

Plain `kubectl` now works in every cluster you may use. For more rights, open the dashboard at `/kiny/` or type:

```bash
kinyctl request edit --cluster dev --for 2h --reason "fix the rollout"
```

`kinyctl help` lists the rest.

## Install

You need Kubernetes 1.30 or later.

1. At the IdP, register a public client with PKCE and the redirect URIs `https://<kiny>/kiny/auth/callback`, `http://localhost:8000` and `http://localhost:18000`.

2. Create the Secrets:

   ```bash
   kubectl -n kube-system create secret tls kiny-tls --cert=tls.crt --key=tls.key
   ```

   ```bash
   kubectl -n kube-system create secret generic kiny-scim-token --from-literal=token="$(openssl rand -hex 32)"
   ```

   ```bash
   kubectl -n kube-system create secret generic kiny-session-key --from-literal=key="$(openssl rand -hex 32)"
   ```

3. Edit `deploy/settings.env` (addresses) and `deploy/policy.json` (who may do what), then:

   ```bash
   kubectl apply -k deploy/
   ```

4. Point the IdP's SCIM provisioning at `https://<host>/scim/v2` with the token from step 2. This is the Service `kiny-scim`, open only to the namespace `ingress-nginx` until you change the NetworkPolicy.

To add another cluster, run this and put the line it prints into `policy.json`:

```bash
deploy/add-cluster.sh seoul-prod <its-kubectl-context>
```

> [!IMPORTANT]
> kiny can impersonate anyone in its clusters. Let only cluster administrators into its namespace, and keep an admin kubeconfig for each cluster in case kiny is down.

## More

- [Reference](docs/reference.md): policy, settings, networking, failures, audit log, limits
- [Design and measurements](docs/design.md)
- [Development and releases](CONTRIBUTING.md)

[Apache License 2.0](LICENSE)
