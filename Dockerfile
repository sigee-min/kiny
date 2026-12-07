# syntax=docker/dockerfile:1
# Static musl build (ring only: no OpenSSL, no cmake) -> FROM scratch.
# Builds natively for the build platform (CI uses native amd64/arm64 runners).
# The dashboard.
FROM node:22-alpine AS web
WORKDIR /web
COPY web/package.json web/package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY web ./
RUN npm run build

FROM rust:1-alpine AS builder
RUN apk add --no-cache musl-dev gcc ca-certificates
WORKDIR /app

# Dependency layer: cached until Cargo.toml / Cargo.lock change.
COPY Cargo.toml Cargo.lock ./
RUN mkdir -p src/bin && touch src/lib.rs \
 && echo 'fn main() {}' | tee src/main.rs > src/bin/kinyctl.rs \
 && cargo build --release --locked --bins \
 && rm -rf src

COPY build.rs ./
COPY src ./src
# The dashboard, embedded into the binary.
COPY web/lang ./web/lang
COPY --from=web /web/dist ./web/dist
# COPY keeps the (older) context mtimes; bump them so cargo rebuilds the
# real crate instead of reusing the stub (independent of target/ layout).
RUN find src -name '*.rs' -exec touch {} + \
 && cargo build --release --locked --bins \
 && cp target/release/kiny target/release/kinyctl /

# `docker buildx build --target binary --output type=local,dest=out .`
# exports just the static binaries (used for GitHub Release assets).
FROM scratch AS binary
COPY --from=builder /kiny /kinyctl /

FROM scratch
COPY --from=builder /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=builder /kiny /kiny
USER 65532:65532
EXPOSE 8443 8444
ENTRYPOINT ["/kiny"]
