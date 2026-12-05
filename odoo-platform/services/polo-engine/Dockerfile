# syntax=docker/dockerfile:1.7
# Multi-stage production build for polo-engine (Odoo 18 Polo PreSales Rust engine)

FROM rust:1.86-slim-bookworm AS builder

WORKDIR /build

RUN apt-get update && apt-get install -y --no-install-recommends \
    pkg-config \
    ca-certificates \
    && rm -rf /var/lib/apt/lists/*

# Cache dependency compilation separately from source edits
COPY Cargo.toml Cargo.lock* ./
RUN mkdir -p src/bin \
    && echo "pub fn _stub() {}" > src/lib.rs \
    && echo "fn main() {}" > src/main.rs \
    && echo "fn main() {}" > src/bin/polo_bench.rs \
    && cargo build --release --bin polo-engine \
    && rm -rf src

# Build real source
COPY src ./src
RUN touch src/lib.rs src/main.rs \
    && cargo build --release --bin polo-engine \
    && strip /build/target/release/polo-engine

FROM debian:bookworm-slim AS runtime

RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates \
    curl \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --gid 10001 polo \
    && useradd --uid 10001 --gid 10001 --create-home --shell /usr/sbin/nologin polo

COPY --from=builder /build/target/release/polo-engine /usr/local/bin/polo-engine

ENV POLO_ENGINE_HOST=0.0.0.0 \
    POLO_ENGINE_PORT=8090 \
    RUST_LOG=polo_engine=info,tower_http=info

EXPOSE 8090

USER polo:polo

HEALTHCHECK --interval=15s --timeout=3s --start-period=5s --retries=3 \
    CMD curl -fsS http://127.0.0.1:8090/livez || exit 1

ENTRYPOINT ["/usr/local/bin/polo-engine"]
