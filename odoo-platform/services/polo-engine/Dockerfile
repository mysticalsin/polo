# syntax=docker/dockerfile:1.7
# Layer-cache-optimized, air-gap-reproducible, distroless non-root build for polo-engine.
# Dependency compilation is isolated from src/ edits with BuildKit cache mounts and `--locked`.

FROM rust:1.86-slim-bookworm AS builder

WORKDIR /build

# 1. Dependency-only pre-build layer (invalidated ONLY when Cargo.toml or Cargo.lock changes)
COPY Cargo.toml Cargo.lock ./
RUN --mount=type=cache,id=polo-engine-cargo-reg,target=/usr/local/cargo/registry,sharing=locked \
    --mount=type=cache,id=polo-engine-cargo-git,target=/usr/local/cargo/git,sharing=locked \
    --mount=type=cache,id=polo-engine-target,target=/build/target,sharing=locked \
    mkdir -p src/bin \
    && echo "pub fn _stub() {}" > src/lib.rs \
    && echo "fn main() {}" > src/main.rs \
    && echo "fn main() {}" > src/bin/polo_bench.rs \
    && cargo build --release --locked --bin polo-engine \
    && rm -rf src

# 2. Application source layer (1-line src edit reuses all compiled dependency crates!)
COPY src ./src
RUN --mount=type=cache,id=polo-engine-cargo-reg,target=/usr/local/cargo/registry,sharing=locked \
    --mount=type=cache,id=polo-engine-cargo-git,target=/usr/local/cargo/git,sharing=locked \
    --mount=type=cache,id=polo-engine-target,target=/build/target,sharing=locked \
    touch src/lib.rs src/main.rs \
    && cargo build --release --locked --bin polo-engine \
    && cp /build/target/release/polo-engine /tmp/polo-engine

# 3. Minimal distroless non-root runtime (zero shell, zero curl, read-only rootfs ready)
FROM gcr.io/distroless/cc-debian12:nonroot AS runtime

COPY --from=builder /tmp/polo-engine /usr/local/bin/polo-engine

ENV POLO_ENGINE_HOST=0.0.0.0 \
    POLO_ENGINE_PORT=8090 \
    RUST_LOG=polo_engine=info,tower_http=info

EXPOSE 8090

USER nonroot:nonroot

HEALTHCHECK --interval=15s --timeout=3s --start-period=5s --retries=3 \
    CMD ["/usr/local/bin/polo-engine", "--healthcheck"]

ENTRYPOINT ["/usr/local/bin/polo-engine"]
