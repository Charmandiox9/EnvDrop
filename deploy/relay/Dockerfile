# Multi-stage build for envdrop-relay (build context: repository root).
# Requires Rust >= 1.95 per workspace Cargo.toml (`rust-version = "1.95"`).
FROM rust:1.95-slim-bookworm AS builder

WORKDIR /build

# Copy workspace manifests and crate sources
COPY Cargo.toml Cargo.lock ./
COPY crates/ ./crates/

RUN cargo build --release --locked -p envdrop-relay \
    && strip /build/target/release/envdrop-relay

# Minimal runtime image without toolchain, shells scripts, or persistent state
FROM debian:bookworm-slim AS runtime

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --gid 10001 envdrop \
    && useradd --uid 10001 --gid 10001 --no-create-home --shell /usr/sbin/nologin envdrop

COPY --from=builder /build/target/release/envdrop-relay /usr/local/bin/envdrop-relay

USER envdrop

ENV ENVDROP_RELAY_BIND=0.0.0.0:8080
ENV ENVDROP_TRUST_PROXY=true
ENV ENVDROP_LOG=info

EXPOSE 8080

ENTRYPOINT ["/usr/local/bin/envdrop-relay"]
