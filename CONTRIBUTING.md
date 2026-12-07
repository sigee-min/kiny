# Development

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

The end-to-end test needs Docker, kind and kubectl. It creates two clusters, deploys `deploy/` with a stand-in IdP and checks logins, requests, handovers, revocation across replicas, expiry, a hanging cluster, broken state and policy, and rolling updates. `tests/e2e/run.sh up` only sets up, for trying the dashboard at https://localhost:18443/kiny/; `down` removes it all.

To add a language, copy `web/lang/ko.json`, translate it, and add it to `LANGUAGES` in both `web/src/lib/i18n.tsx` and `src/portal.rs`; a test checks that it is complete.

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
