# syntax=docker/dockerfile:1
FROM node:24-bookworm-slim AS ui
WORKDIR /build/web
COPY web/package.json web/package-lock.json ./
RUN --mount=type=cache,target=/root/.npm npm ci --no-audit --no-fund
COPY web/ ./
COPY examples/dn7-internal.rs /build/examples/dn7-internal.rs
COPY sdk/browser/ /build/sdk/browser/
RUN npm run build

FROM rust:1-bookworm AS builder
WORKDIR /build
COPY Cargo.toml Cargo.lock build.rs ./
COPY config/ config/
COPY migrations/ migrations/
COPY deploy/ deploy/
COPY src/ src/
COPY sdk/ sdk/
COPY web/public/icon-192.png web/public/icon-192.png
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/build/target \
    cargo build --locked --release --bin dn7-id && install -m 0755 target/release/dn7-id /dn7-id

FROM debian:bookworm-slim AS service
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates libssl3 && \
    rm -rf /var/lib/apt/lists/*
COPY --from=builder /dn7-id /usr/local/bin/dn7-id
COPY --from=ui /build/web/dist/ /app/web/
RUN chmod -R a+rX /app/web
WORKDIR /app
USER 10001:10001
ENV DN7_ASSETS=/app/web
EXPOSE 7000
ENTRYPOINT ["/usr/local/bin/dn7-id"]
CMD ["serve"]
