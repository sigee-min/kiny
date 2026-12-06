# syntax=docker/dockerfile:1
# Static musl build (ring only: no OpenSSL, no cmake) -> FROM scratch.
# Builds natively for the build platform (CI uses native amd64/arm64 runners).
FROM rust:1-alpine AS builder
RUN apk add --no-cache musl-dev gcc ca-certificates
WORKDIR /app

# Dependency layer: cached until Cargo.toml / Cargo.lock change.
COPY Cargo.toml Cargo.lock ./
RUN mkdir src && echo 'fn main() {}' > src/main.rs \
 && cargo build --release --locked \
 && rm -rf src

COPY src ./src
# COPY keeps the (older) context mtimes; bump them so cargo rebuilds the
# real crate instead of reusing the stub (independent of target/ layout).
RUN find src -name '*.rs' -exec touch {} + \
 && cargo build --release --locked \
 && cp target/release/scim-k8s-proxy /scim-k8s-proxy

# `docker buildx build --target binary --output type=local,dest=out .`
# exports just the static binary (used for GitHub Release assets).
FROM scratch AS binary
COPY --from=builder /scim-k8s-proxy /scim-k8s-proxy

FROM scratch
COPY --from=builder /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=builder /scim-k8s-proxy /scim-k8s-proxy
USER 65532:65532
EXPOSE 8443 8444
ENTRYPOINT ["/scim-k8s-proxy"]
