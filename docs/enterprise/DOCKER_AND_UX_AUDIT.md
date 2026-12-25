# Polo 360° (Odoo 18 Community Platform) — Deep Technical Audit: Docker Layer-Caching & Frontend Design-Engineering Craft

**Audit Date:** 2026-12-25  
**Target Scope:** `/home/antigravity/mysticalsin/polo/odoo-platform/` (Read-Only Audit — Zero Source Files Modified)  
**Compliance Baseline:** Odoo 18.0 Community Edition (LGPL-3, plug-and-play zero-sidecar / zero-`pgvector` default), Bank-Grade Air-Gapped Security, `emil-design-eng`, `impeccable` (Operate Mode & `craft-floor.md`), WCAG 2.2 AA.

---

## Executive Summary & Audit Scorecard

This audit inspects every container build definition, orchestration manifest, and frontend surface in `odoo-platform/` across two disciplines:

1. **Part 1 — Container Build, Layer-Caching & Production Hardening:** All 4 service Dockerfiles (`polo-engine`, `polo-gateway`, `polo-ai`, `web`), `deploy/docker-compose.yml`, `deploy/odoo.conf`, `deploy/nginx.conf`, `web/nginx.conf`, `deploy/init-db.sql`, `.dockerignore` coverage, and the missing immutable Odoo 18 production image (`deploy/odoo/Dockerfile`).
2. **Part 2 — Frontend UX & Design-Engineering Craft:** Both user interfaces — the **Native Odoo 18 OWL 2 Cockpit** (`addons/polo_presales/static/src/cockpit/polo_cockpit.{js,xml,scss}`) and the **React 18 SPA** (`web/index.html`, `web/vite.config.ts`, `web/src/**`).

### Severity Summary

| Discipline | P0 (Critical / Blocker) | P1 (High) | P2 (Medium / Polish) | Key Systemic Finding |
| --- | :---: | :---: | :---: | --- |
| **Part 1: Docker & Compose** | **7** | **9** | **6** | Zero per-service `.dockerignore` leaks **1.81 GB** of local build artifacts into Docker daemon context; zero BuildKit `--mount=type=cache`; dev test deps (`pytest`, `respx`) shipped in `polo-ai` prod image; hardcoded `GOARCH=amd64` breaks ARM64; no immutable `deploy/odoo/Dockerfile`; Compose hardcodes `pgvector/pgvector:pg16` breaking vanilla Odoo plug-and-play; Nginx `add_header` inheritance drops security headers on SPA routes. |
| **Part 2A: OWL 2 Cockpit** | **5** | **8** | **6** | `onWillStart` awaits a 595-line monolithic snapshot RPC (blocking initial render & making the loading spinner unreachable dead code); dark mode badges drop to **1.93:1–2.37:1** contrast (and light amber fails AA at **4.33:1**); zero keyboard accessibility on clickable KPI cards/table rows; single-click irreversible `dismissBidFact`; zero `tabular-nums`; zero `⌘K` palette; zero 4-Eyes / Tenant Mode / Audit Chain UI. |
| **Part 2B: React 18 SPA** | **5** | **11** | **8** | Dark mode `brand` badges/pills/active nav drop to **2.99:1–3.07:1** (using `--brand-primary` `#00805e` instead of `--brand-deep` `#3fbe93`); API errors render in **green success banners** on Accounts & KAM pages; one-click irreversible GDPR Art. 17 erasure & SERUM Publish/Rollback; `transition-all` + layout `width` animation; `craft-floor.md` bans triggered (eyebrow kicker above `<h1>`, one-sided colored border strip on rounded quote box); `⌘K` lacks arrow/Enter navigation; `toggleIssueResolved` never persists to API; zero 4-Eyes / Tenant Mode / Audit Chain UI. |

### Verified Engineering Strengths (Preserve Strictly)

- **Zero External CDN / Google Fonts Leaks (Air-Gap Safe):** Verified via recursive scan across `web/index.html`, `web/src/**`, and `addons/**`: zero references to `fonts.googleapis.com`, `fonts.gstatic.com`, `unpkg`, `jsdelivr`, or external CDNs.
- **Zero-FOUC Pre-Paint Theme & RTL Script:** `web/index.html:13-33` resolves `data-theme` and `dir="rtl"` synchronously before first paint.
- **Exact 64-Bit Integer Money in React:** `web/src/lib/micros.ts:11-155` enforces `BigInt` arithmetic and `Intl.NumberFormat` without IEEE-754 precision loss.
- **Automatic Mutation Idempotency:** `web/src/lib/api.ts:115-117` injects `Idempotency-Key` UUIDs on every `POST`/`PUT`/`PATCH`/`DELETE`.
- **Frequency-Gated 0ms `⌘K` Open:** `web/src/components/AppShell.tsx:338-407` opens/closes the command palette instantaneously (0ms, matching Raycast / `emil-design-eng`).
- **Zero Python External Dependencies in Odoo Addons:** Verified across all 10 `addons/polo_*` manifests (`external_dependencies` absent; 100% Python stdlib + built-in Odoo 18 packages).
- **Shell-Less Public Endpoints:** `web/src/App.tsx:23-24` isolates `/book/:slug` and `/sign/:token` outside `<AppShell>`.

---

# PART 1 — DOCKERFILE, BUILD-CONTEXT & LAYER-CACHING AUDIT

## 1.1 Global `.dockerignore` Audit & Measured Build-Context Bloat

**Finding (P0 — Critical):** Only ONE `.dockerignore` file exists in the entire repository: `/home/antigravity/mysticalsin/polo/.dockerignore` (verified via `find /home/antigravity/mysticalsin/polo -name '.dockerignore'`).  
However, `odoo-platform/deploy/docker-compose.yml` sets every service's build context to its own subdirectory:
- `polo-engine`: `context: ../services/polo-engine` (`docker-compose.yml:79`)
- `polo-ai`: `context: ../services/polo-ai` (`docker-compose.yml:108`)
- `polo-gateway`: `context: ../services/polo-gateway` (`docker-compose.yml:176`)
- `web-spa`: `context: ../web` (`docker-compose.yml:221`)

Docker and BuildKit **never** read `.dockerignore` from parent directories above the build context. Because every service context lacks its own `.dockerignore`, Docker tars and streams local build artifacts into the daemon on **every single build**.

### Live Measured Build-Context Bloat (`du -sh` on Devbox)

| Build Context Directory | `.dockerignore` Present? | Unignored Local Bloat on Disk | Measured Size | Direct Impact |
| --- | :---: | --- | ---: | --- |
| `odoo-platform/services/polo-engine/` | **NO** | `target/` (Cargo debug/incremental/deps) | **1.3 GB** | 1.3 GB tarred & streamed to BuildKit before line 1 executes; `benches/` & `tests/` also sent. |
| `odoo-platform/services/polo-ai/` | **NO** | `.venv/` + `.pytest_cache/` + `app/__pycache__/` | **339 MB** | 339 MB sent to daemon; `__pycache__/*.pyc` copied into runtime image by `COPY app ./app`. |
| `odoo-platform/web/` | **NO** | `node_modules/` + `dist/` | **174 MB** | 174 MB sent to daemon on every build; `src/__tests__/` busts `npm run build` cache. |
| `odoo-platform/services/polo-gateway/` | **NO** | `bench/` (Node/Go loadgen) + `*_test.go` | **736 KB** | Copied into image builder by `COPY . .` (`Dockerfile:10`), busting Go compilation cache when tests/benchmarks change. |
| `odoo-platform/addons/` (future Odoo image) | **NO** | `**/__pycache__/` + `*/tests/` | **3.3 MB** | `.pyc` host bytecode & test suites leak into production Odoo layers. |
| **Total Wasted Context Transfer / Build** | **0 / 5** | — | **~1.81 GB** | Multi-minute tar overhead & frequent false cache misses in local & CI builds. |

---

## 1.2 Layer-by-Layer Dockerfile & Compose Trace

### Service 1: `odoo-platform/services/polo-engine/Dockerfile` (Rust 1.86 / Axum)

| Lines | Instruction | Audit Defect & Cache-Invalidation Analysis | Severity |
| --- | --- | --- | :---: |
| `1` | `# syntax=docker/dockerfile:1.7` | Enables BuildKit mount syntax, **yet zero `--mount=type=cache` directives are used anywhere in the file.** | P1 |
| `4, 28` | `FROM rust:1.86-slim-bookworm` / `FROM debian:bookworm-slim` | Mutable tags without `@sha256:` digests; supply-chain drift & non-reproducible air-gap builds. | P1 |
| `8–11` | `RUN apt-get update && apt-get install -y --no-install-recommends pkg-config ca-certificates` | (1) No `--mount=type=cache,target=/var/cache/apt` or `/var/lib/apt/lists`. (2) `pkg-config` is **unnecessary** — `Cargo.toml:21-41` contains 100% pure-Rust crates (`aes-gcm`, `axum`, `yrs`, `tokio`, `regex`, etc.) with zero C `-sys` dependencies. | P2 |
| `14` | `COPY Cargo.toml Cargo.lock* ./` | Good separation from `src/`, **but** wildcard `Cargo.lock*` silently allows unlocked builds if lockfile is absent. | P1 |
| `15–20` | Stub `src/lib.rs`, `src/main.rs`, `src/bin/polo_bench.rs` + `RUN cargo build --release --bin polo-engine` | (1) Missing `--locked` (non-reproducible builds, breaks air-gap vendoring). (2) Missing BuildKit cache mounts for `/usr/local/cargo/registry`, `/usr/local/cargo/git`, and `/build/target`: **any 1-crate bump in `Cargo.lock` re-downloads every crate and recompiles the entire graph from scratch**, AND permanently bloats the builder image cache with ~1 GB of `target/` artifacts. (3) Manual stubbing is fragile (`cargo-chef` cleanly computes dependency recipes automatically). | P0 |
| `23–26` | `COPY src ./src` + `RUN touch src/lib.rs src/main.rs && cargo build --release --bin polo-engine && strip ...` | (1) Missing `--locked` and missing target cache mount; also `Cargo.toml:49-50` sets `lto = "thin"` & `codegen-units = 1` so incremental/dependency artifacts must remain cached to keep 1-line edit rebuilds under ~10s. (2) `strip` on line 26 is **redundant** because `Cargo.toml:51` already declares `strip = "symbols"`. | P1 |
| `28–36, 48` | `FROM debian:bookworm-slim` + `apt-get install ca-certificates curl` + `HEALTHCHECK CMD curl ...` | **Bloated runtime image (~95 MB) + unnecessary attack surface (`bash`, `apt`, `curl`, `libcurl`, `openssl`).** Verified via grep across `services/polo-engine/src` and `Cargo.toml`: `polo-engine` performs **ZERO outbound HTTPS calls**. Compiling a static musl binary (or dynamic `distroless/cc-debian12:nonroot`) with a tiny built-in `--healthcheck` subcommand removes Debian, shell, `curl`, and `ca-certificates` entirely, shrinking runtime from **~95 MB to ~6 MB** (`distroless/static-debian12:nonroot`, UID `65532`). | P0 |

---

### Service 2: `odoo-platform/services/polo-gateway/Dockerfile` (Go 1.24 / Chi + WebSocket + MCP)

| Lines | Instruction | Audit Defect & Cache-Invalidation Analysis | Severity |
| --- | --- | --- | :---: |
| `2, 14` | `FROM golang:1.24-alpine` / `FROM alpine:3.20` | Unpinned tags without `@sha256:` digests; Alpine 3.20 is older minor (3.21 current) and ships BusyBox shell (`sh`, `wget`, `apk`). | P1 |
| `5` | `RUN apk add --no-cache ca-certificates git` | `git` is unnecessary for public/vendored Go modules (`go.mod` only pulls 5 standard Go modules via proxy); no `--mount=type=cache,target=/var/cache/apk`. | P2 |
| `7–8` | `COPY go.mod go.sum ./` + `RUN go mod download` | Missing `--mount=type=cache,target=/go/pkg/mod` and missing `go mod verify`. A 1-dependency bump re-downloads all modules from scratch. | P1 |
| `10` | `COPY . .` | **P0 Cache-Invalidation Bug:** Copies the entire context including `bench/` (`node_fanout.mjs`, `node_server.mjs`, `run_benchmark.sh`, `bench/cmd/**`) and all `*_test.go` files! Editing a benchmark script or unit test invalidates layer 10 and triggers a full Go compile. Must copy ONLY `cmd/` and `internal/` (plus `.dockerignore`). | P0 |
| `11` | `RUN CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build ...` | **Two P0 Defects:** (1) **Hardcoded `GOARCH=amd64`** breaks `linux/arm64` builds (AWS Graviton, Apple Silicon, ARM banking appliances). Must use `ARG TARGETOS=linux` / `ARG TARGETARCH`. (2) **Missing `--mount=type=cache,target=/root/.cache/go-build`** and `/go/pkg/mod`: a 1-line edit in `internal/api/handlers_crm.go` recompiles the Go standard library + all dependencies from zero instead of incremental ~1.5s linking! | P0 |
| `14–25` | `FROM alpine:3.20` + `wget` healthcheck | Ships BusyBox shell + `wget` (~10 MB + shell CVE surface). Because `polo-gateway` builds a static `CGO_ENABLED=0` binary that DOES need `ca-certificates` (for Clerk JWKS / webhooks / DocuSign HTTPS) and `tzdata`, **`gcr.io/distroless/static-debian12:nonroot`** (~2 MB) already includes both `ca-certificates` and `tzdata` plus non-root UID `65532` with **zero shell**. Add a `--healthcheck` flag in `cmd/polo-gateway/main.go` (or rely on K8s HTTP probes `/livez`, `/readyz`). | P1 |

---

### Service 3: `odoo-platform/services/polo-ai/Dockerfile` (Python 3.12 / FastAPI + Scikit-Learn + OCR)

| Lines | Instruction | Audit Defect & Cache-Invalidation Analysis | Severity |
| --- | --- | --- | :---: |
| `1` | `FROM python:3.12-slim AS base` | (1) Missing `# syntax=docker/dockerfile:1.7`. (2) **Single-stage build** — no builder/runtime split; pip & setuptools metadata remain in production image. | P0 |
| `9–13` | `RUN apt-get update && apt-get install -y --no-install-recommends curl tesseract-ocr ocrmypdf` | (1) No BuildKit apt cache mount. (2) `ocrmypdf` + `tesseract-ocr` pulls ~350–500 MB (Ghostscript, Leptonica, PNG/TIFF/JBIG2, Tesseract traineddata) unconditionally into every build even when OCR is disabled/offloaded; should provide a multi-target Dockerfile (`runtime-lite` vs `runtime-ocr`). (3) `curl` is installed solely for healthcheck when Python stdlib `urllib.request` is already present. | P1 |
| `19–20` | `COPY pyproject.toml requirements.txt ./` + `RUN pip install --no-cache-dir -r requirements.txt` | **Three P0 Defects:** (1) **`requirements.txt:9-11` ships dev/test packages (`pytest>=8.3.0`, `pytest-asyncio>=0.24.0`, `respx>=0.21.1`) into the production container!** Meanwhile `pyproject.toml:11-27` already cleanly separates runtime vs `[dev]` dependencies, yet `pyproject.toml` is copied on line 19 and never used — editing `[tool.pytest.ini_options]` busts the `pip install` layer cache! (2) Floating `>=` version ranges with zero lockfile / SHA-256 hashes (non-reproducible, air-gap hostile). (3) `PIP_NO_CACHE_DIR=1` + `--no-cache-dir` without `--mount=type=cache,target=/root/.cache/pip` forces full re-download of `numpy` + `scikit-learn` + `scipy` (~150 MB) on every dependency edit. | P0 |
| `22, 24` | `COPY app ./app` then `RUN chown -R polo:polo /app` | **Layer Duplication Defect:** `chown -R` in a separate `RUN` triggers overlayfs copy-up of every file in `/app`, duplicating layer bytes on disk. Use `COPY --chown=10001:10001 app ./app` instead. | P1 |
| `30` | `HEALTHCHECK ... curl -fsS http://127.0.0.1:8000/healthz` | **Healthcheck Route Drift:** `Dockerfile:30` probes `/healthz`, while `deploy/docker-compose.yml:135` overrides it to `/livez` (both routes exist in `app/main.py:535,544`, but probing `/livez` for liveness and `/healthz` for readiness should be explicit and consistent). | P2 |
| `32` | `CMD ["sh", "-c", "uvicorn app.main:app ..."]` | **PID 1 Signal Swallowing Bug:** Without `exec`, `/bin/sh` stays PID 1 and does **not** forward `SIGTERM` to `uvicorn`, causing every rolling restart to hang until the 10s `SIGKILL` timeout and dropping active SSE/RFP extractions! Must be `CMD ["sh", "-c", "exec uvicorn ..."]` or a direct exec-form entrypoint. | P0 |

---

### Service 4: `odoo-platform/web/Dockerfile` & `odoo-platform/web/nginx.conf` (React 18 + Vite 6 + Nginx)

| Lines | Instruction | Audit Defect & Cache-Invalidation Analysis | Severity |
| --- | --- | --- | :---: |
| `1` | Missing `# syntax=docker/dockerfile:1.7` | Disables BuildKit cache mount features unless builder defaults to newer syntax. | P2 |
| `5–6` | `COPY package.json package-lock.json* ./` + `npm ci` | Good separation from `src/`, **but** missing `--mount=type=cache,target=/root/.npm` (re-downloads full npm graph on any package bump). Also missing `web/.dockerignore` sends **174 MB `node_modules/`** into BuildKit before line 5 even runs. | P0 |
| `8–9, 18` | `COPY tsconfig.json vite.config.ts index.html ./` + `COPY src ./src` + `RUN npm run build` | `COPY src ./src` includes `src/__tests__/` (6 Vitest specs). Editing any test file invalidates `COPY src` and triggers a full `tsc --noEmit && vite build`! Exclude `src/__tests__` via `web/.dockerignore` (tests run in CI/test target, not prod bundle stage). | P1 |
| `21–27` | `FROM nginx:1.27-alpine` + manual `sed` + `chown -R` | Reinventing unprivileged Nginx with fragile `sed` hacks instead of using official **`nginxinc/nginx-unprivileged:1.27-alpine`** (which `deploy/docker-compose.yml:233` already uses for edge `web`!). | P1 |
| `web/nginx.conf:10–14, 24–34` | `add_header` in `server {}` AND `add_header Cache-Control` in `location /assets/` & `location /` | **P0 Security Bug (Nginx Header Inheritance Trap):** In Nginx, defining **any** `add_header` inside a `location` block **silently cancels ALL `server`-level `add_header` directives** for that location! Consequently, `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, and `Permissions-Policy` (`web/nginx.conf:11-14`) are **NOT sent** on `/` or `/assets/*`! Must include a shared `security-headers.conf` snippet inside each `location` block (and add bank-grade `Content-Security-Policy` + `Strict-Transport-Security`). | P0 |

---

### Service 5: `odoo-platform/deploy/docker-compose.yml`, `odoo.conf`, `nginx.conf`, `init-db.sql` & Missing `deploy/odoo/Dockerfile`

| File:Line | Configuration Observed | Audit Defect & Production Risk | Severity |
| --- | --- | --- | :---: |
| `deploy/odoo/Dockerfile` | **DOES NOT EXIST** | `docker-compose.yml:49,65-66` uses mutable `image: odoo:18.0` with host bind mounts (`../addons:/mnt/extra-addons:ro`, `./odoo.conf:/etc/odoo/odoo.conf:ro`). Cannot ship an immutable, signed, SBOM-verified OCI image to Kubernetes or air-gapped banks; Python bytecode isn't precompiled (breaks read-only rootfs). | P0 |
| `docker-compose.yml:3`, `init-db.sql:15,57,74` | `image: pgvector/pgvector:pg16` + unconditional `CREATE EXTENSION vector` | **Violates Plug-and-Play Vanilla Odoo 18 Architecture:** Vanilla Odoo 18 mode requires zero `pgvector` and zero sidecars (`addons/polo_presales/__manifest__.py:14-15`), yet the default compose stack forces `pgvector` and starts all 5 sidecars (`polo-engine`, `polo-ai`, `polo-gateway`, `web-spa`, `web`). Default profile should run vanilla `postgres:16-bookworm` + `odoo`; sidecars + `pgvector` should be behind Compose `profiles: [accelerated]`. | P0 |
| `docker-compose.yml:10,35,63,209-210` | Host port bindings without `127.0.0.1:` (`15432`, `16379`, `18069`, `14000`, `14001`) | Exposes PostgreSQL, Redis, Odoo, and MCP ports on `0.0.0.0` (all host NICs), unlike `polo-engine:97` and `polo-ai:133` which correctly bind `127.0.0.1:`. | P0 |
| `docker-compose.yml:1–262` | Zero `mem_limit`, `cpus`, `pids_limit`, `read_only`, `cap_drop: [ALL]`, `no-new-privileges` | **Noisy-Neighbor OOM & Privilege Risk:** A single large PDF OCR job in `polo-ai` or unthrottled Odoo worker can OOM-kill PostgreSQL on the same host. | P1 |
| `docker-compose.yml:39` | `redis-cli -a "$REDIS_PASSWORD" ping` | Leaks `REDIS_PASSWORD` in `/proc/<pid>/cmdline` and triggers Redis CLI warning on stderr. Must pass via `REDISCLI_AUTH` env var (`redis-cli ping`). | P1 |
| `docker-compose.yml:89,193` | `DATABASE_URL=...sslmode=disable` | Plaintext DB transport; unacceptable for bank SaaS/on-prem. Default to `sslmode=${PG_SSLMODE:-verify-full}` in production overlays. | P1 |
| `deploy/odoo.conf:22` & `deploy/nginx.conf:176-200` | `workers = 0` + Nginx proxies `/longpolling` & `/websocket` to `polo_odoo:8069` | Multi-worker production Odoo (`workers >= 2`) serves websockets on **`gevent_port = 8072`**, NOT `8069`. Proxying `/websocket` to `8069` breaks live Odoo Discuss/Chatter/bus notifications in multi-worker production! | P1 |
| `deploy/odoo.conf:11` & `docker-compose.yml` | `db_maxconn = 64` per Odoo process, zero PgBouncer | Multi-worker Odoo + `polo-engine` + `polo-gateway` + `polo-ai` + `hindsight` directly connecting to PG will exhaust `max_connections` under tenant burst. Add PgBouncer in `transaction` pooling mode (with `SET LOCAL` per-transaction RLS — never session `SET`!). | P1 |
| `docker-compose.yml:3,24,49,144,233` | Floating tags (`pg16`, `7-alpine`, `18.0`, `latest`, `alpine`) | Non-reproducible images; breaks air-gapped digest mirroring & CVE attestation. | P1 |

---

## 1.3 Cache-Invalidation Matrix: 1-Line Code Change (Before vs. After)

| Target Service | Trigger | Current Layers Invalidated & Cost | Optimized Blueprint Impact |
| --- | --- | --- | --- |
| **`polo-engine`** | 1-line edit in `src/evidence.rs` | Streams **1.3 GB** context -> misses `COPY src` -> recompiles `polo-engine` (deps cached in layer, **but** any `Cargo.toml` edit re-downloads + recompiles ALL 20+ crates from scratch without cache mounts). | Context **< 300 KB** -> `cargo-chef` + BuildKit cargo/target cache mounts -> only `polo_engine` crate relinks (**~4–8s**); 1-crate bump only builds the delta crate! |
| **`polo-gateway`** | 1-line edit in `internal/api/router.go` | Misses `COPY . .` -> recompiles stdlib + all 5 external Go modules from zero (no `/root/.cache/go-build` mount). Editing `bench/*` or `*_test.go` ALSO triggers full rebuild! | Context **< 500 KB** (excludes `bench/`, `*_test.go`) -> BuildKit `go-build` cache -> incremental link (**~1–2s**); test/bench edits = **0s** (100% cache hit). |
| **`polo-ai`** | 1-line edit in `app/main.py` | Streams **339 MB** `.venv` -> `COPY app` + full `chown -R` copy-up duplication. Editing `pyproject.toml` pytest config busts `pip install` and re-downloads 150 MB `numpy`/`scikit-learn`! | Context **< 200 KB** -> locked `requirements.prod.txt` + BuildKit pip cache + `COPY --chown` -> 1-line edit copies 1 tiny layer (**< 1s**, zero copy-up); `pyproject.toml` test edit = **0s**. |
| **`web-spa`** | 1-line edit in `src/pages/DashboardPage.tsx` | Streams **174 MB** `node_modules` -> runs `tsc && vite build`. Editing any `src/__tests__/*.test.tsx` ALSO triggers full prod build! | Context **< 600 KB** (excludes `node_modules`, `dist`, `src/__tests__`) -> BuildKit `/root/.npm` cache -> only Vite bundle & final static copy run (**~3–5s**); test edit = **0s**. |
| **`odoo` (new)** | 1-line edit in `addons/polo_presales/...` | No immutable image exists (bind mount only). | Pinned `odoo:18.0` base + config cached -> ONLY final `COPY --chown=odoo:odoo addons/` + `compileall` (~3.3 MB) rebuilds (**~2s**). |

---

## 1.4 Optimized Production Multi-Stage Blueprints

### A. Per-Context `.dockerignore` Files (Eliminates 1.81 GB Context Waste)

```gitignore
# odoo-platform/services/polo-engine/.dockerignore
target/
benches/
tests/
.git/
*.md
.env*
```

```gitignore
# odoo-platform/services/polo-gateway/.dockerignore
bench/
**/*_test.go
.git/
*.md
.env*
```

```gitignore
# odoo-platform/services/polo-ai/.dockerignore
.venv/
venv/
.pytest_cache/
**/__pycache__/
*.py[cod]
tests/
.git/
*.md
.env*
```

```gitignore
# odoo-platform/web/.dockerignore
node_modules/
dist/
coverage/
src/__tests__/
.vite/
.git/
*.md
.env*
```

```gitignore
# odoo-platform/.dockerignore (used by deploy/odoo/Dockerfile with context: ..)
*
!addons/
!deploy/odoo.conf
addons/**/__pycache__/
addons/**/*.py[cod]
addons/*/tests/
```

---

### B. Optimized `odoo-platform/services/polo-engine/Dockerfile`

```dockerfile
# syntax=docker/dockerfile:1.7
# Pin base digests in CI/production lockfile (example tag shown; replace with @sha256:...)
ARG RUST_IMAGE=rust:1.86-slim-bookworm
ARG CHEF_IMAGE=lukemathwalker/cargo-chef:0.1.71-rust-1.86-slim-bookworm
ARG RUNTIME_IMAGE=gcr.io/distroless/cc-debian12:nonroot

FROM ${CHEF_IMAGE} AS planner
WORKDIR /build
COPY Cargo.toml Cargo.lock ./
COPY src ./src
RUN cargo chef prepare --recipe-path recipe.json

FROM ${CHEF_IMAGE} AS builder
WORKDIR /build
COPY --from=planner /build/recipe.json recipe.json

# Layer 1: Compile external dependencies only (invalidated strictly on Cargo.lock delta)
RUN --mount=type=cache,target=/usr/local/cargo/registry,sharing=locked \
    --mount=type=cache,target=/usr/local/cargo/git,sharing=locked \
    --mount=type=cache,target=/build/target,sharing=locked \
    cargo chef cook --release --locked --bin polo-engine --recipe-path recipe.json

# Layer 2: Compile application source only (1-line edit -> ~4-8s relink)
COPY Cargo.toml Cargo.lock ./
COPY src ./src
RUN --mount=type=cache,target=/usr/local/cargo/registry,sharing=locked \
    --mount=type=cache,target=/usr/local/cargo/git,sharing=locked \
    --mount=type=cache,target=/build/target,sharing=locked \
    cargo build --release --locked --bin polo-engine \
    && cp /build/target/release/polo-engine /usr/local/bin/polo-engine

# Distroless nonroot runtime (~20 MB, UID 65532, zero shell, zero curl)
# Pair with built-in `--healthcheck` CLI flag in main.rs or K8s HTTP livenessProbe /livez.
FROM ${RUNTIME_IMAGE} AS runtime
COPY --from=builder --chmod=0555 /usr/local/bin/polo-engine /usr/local/bin/polo-engine

ENV POLO_ENGINE_HOST=0.0.0.0 \
    POLO_ENGINE_PORT=8090 \
    RUST_LOG=polo_engine=info,tower_http=info

EXPOSE 8090
USER 65532:65532
ENTRYPOINT ["/usr/local/bin/polo-engine"]
```

> **Static musl option:** Compiling for `${TARGETARCH}-unknown-linux-musl` allows switching `RUNTIME_IMAGE` to `gcr.io/distroless/static-debian12:nonroot` (~2 MB total base), eliminating glibc completely.

---

### C. Optimized `odoo-platform/services/polo-gateway/Dockerfile`

```dockerfile
# syntax=docker/dockerfile:1.7
ARG GO_IMAGE=golang:1.24.2-alpine3.21
ARG RUNTIME_IMAGE=gcr.io/distroless/static-debian12:nonroot

FROM --platform=$BUILDPLATFORM ${GO_IMAGE} AS builder
ARG TARGETOS=linux
ARG TARGETARCH
WORKDIR /src

# Layer 1: Dependency graph (cached across builds via BuildKit mod cache)
COPY go.mod go.sum ./
RUN --mount=type=cache,target=/go/pkg/mod \
    go mod download && go mod verify

# Layer 2: Only production Go packages (excludes bench/, *_test.go via explicit paths + .dockerignore)
COPY cmd ./cmd
COPY internal ./internal
RUN --mount=type=cache,target=/go/pkg/mod \
    --mount=type=cache,target=/root/.cache/go-build \
    CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} \
    go build -trimpath -ldflags="-s -w" -o /out/polo-gateway ./cmd/polo-gateway

# ~2 MB distroless static image: includes ca-certificates + tzdata + nonroot (65532), zero shell
FROM ${RUNTIME_IMAGE} AS runtime
COPY --from=builder --chmod=0555 /out/polo-gateway /usr/local/bin/polo-gateway

EXPOSE 4000 4001
USER 65532:65532
ENTRYPOINT ["/usr/local/bin/polo-gateway"]
```

---

### D. Optimized `odoo-platform/services/polo-ai/Dockerfile`

```dockerfile
# syntax=docker/dockerfile:1.7
ARG PYTHON_IMAGE=python:3.12.9-slim-bookworm

# Stage 1: Isolated venv builder (no dev deps: pytest/respx strictly excluded)
FROM ${PYTHON_IMAGE} AS builder
WORKDIR /build
RUN python -m venv /opt/venv
ENV PATH="/opt/venv/bin:$PATH"

# Use hash-locked production requirements generated from pyproject.toml [project.dependencies]
# (`uv pip compile pyproject.toml --generate-hashes -o requirements.prod.lock`)
COPY requirements.prod.lock ./
RUN --mount=type=cache,target=/root/.cache/pip \
    pip install --require-hashes --no-deps -r requirements.prod.lock

# Stage 2A: Minimal runtime without heavy OCR binaries (~220 MB lighter for API-only deployments)
FROM ${PYTHON_IMAGE} AS runtime-lite
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PATH="/opt/venv/bin:$PATH" \
    POLO_AI_HOST=0.0.0.0 \
    POLO_AI_PORT=8000

RUN groupadd --gid 10001 polo \
    && useradd --uid 10001 --gid 10001 --shell /usr/sbin/nologin --create-home polo

WORKDIR /app
COPY --from=builder --chown=10001:10001 /opt/venv /opt/venv
# Single layer copy with ownership (eliminates `chown -R` copy-up duplication)
COPY --chown=10001:10001 app ./app

USER 10001:10001
EXPOSE 8000
HEALTHCHECK --interval=15s --timeout=5s --start-period=20s --retries=5 \
    CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/livez', timeout=3)"]
# `exec` ensures uvicorn receives PID 1 SIGTERM cleanly!
CMD ["sh", "-c", "exec uvicorn app.main:app --host ${POLO_AI_HOST:-0.0.0.0} --port ${POLO_AI_PORT:-8000}"]

# Stage 2B: OCR-enabled runtime (opt-in target: `--target runtime-ocr`)
FROM runtime-lite AS runtime-ocr
USER root
RUN --mount=type=cache,target=/var/cache/apt,sharing=locked \
    --mount=type=cache,target=/var/lib/apt/lists,sharing=locked \
    apt-get update && apt-get install -y --no-install-recommends \
        tesseract-ocr \
        ocrmypdf
USER 10001:10001
```

---

### E. Optimized `odoo-platform/web/Dockerfile` & Fixed `web/nginx.conf`

```dockerfile
# syntax=docker/dockerfile:1.7
ARG NODE_IMAGE=node:22.14-alpine3.21
ARG NGINX_IMAGE=nginxinc/nginx-unprivileged:1.27-alpine

FROM ${NODE_IMAGE} AS builder
WORKDIR /app

# Layer 1: Dependencies cached in BuildKit npm store
COPY package.json package-lock.json ./
RUN --mount=type=cache,target=/root/.npm \
    npm ci --no-audit --no-fund

# Layer 2: Config & sources (src/__tests__ excluded via web/.dockerignore)
COPY tsconfig.json vite.config.ts index.html ./
COPY src ./src

ARG VITE_API_BASE_URL=/api/v1
ARG VITE_ODOO_URL=/odoo
ARG VITE_OFFLINE_PREVIEW=false
ENV VITE_API_BASE_URL=${VITE_API_BASE_URL} \
    VITE_ODOO_URL=${VITE_ODOO_URL} \
    VITE_OFFLINE_PREVIEW=${VITE_OFFLINE_PREVIEW}

RUN npm run build

# Official unprivileged Nginx (UID 101, port 8080, zero sed/chown hacks)
FROM ${NGINX_IMAGE} AS runtime
COPY --chown=101:101 nginx.conf /etc/nginx/conf.d/default.conf
COPY --from=builder --chown=101:101 /app/dist /usr/share/nginx/html

EXPOSE 8080
HEALTHCHECK --interval=15s --timeout=3s --start-period=5s --retries=3 \
    CMD ["wget", "-qO-", "http://127.0.0.1:8080/healthz"]
```

**Mandatory `web/nginx.conf` Security Header Fix:** Extract `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, `Permissions-Policy`, and `Content-Security-Policy` (`default-src 'self'; font-src 'self'; img-src 'self' data:; connect-src 'self' wss:; ...`) into `/etc/nginx/snippets/security-headers.conf` and `include` it inside **both** `location /assets/` and `location /` so `add_header Cache-Control` no longer suppresses server-level security headers.

---

### F. New Immutable Production `odoo-platform/deploy/odoo/Dockerfile`

Preserves 100% plug-and-play Odoo 18 Community compatibility (zero `pip install`, zero `pgvector`, zero mandatory sidecars):

```dockerfile
# syntax=docker/dockerfile:1.7
# Build context: odoo-platform/ (paired with odoo-platform/.dockerignore)
# Replace tag with immutable @sha256 digest in CI/air-gapped registries.
ARG ODOO_IMAGE=odoo:18.0

FROM ${ODOO_IMAGE} AS runtime
USER root

# Optional enterprise / air-gapped bank private CA injection directory
# Copy corporate root CAs into deploy/odoo/certs/*.crt before building if needed.
RUN mkdir -p /etc/odoo /mnt/extra-addons /var/lib/odoo \
    && chown -R odoo:odoo /mnt/extra-addons /var/lib/odoo

# Layer 1: Hardened Odoo config (rarely changes -> cached)
COPY --chown=odoo:odoo deploy/odoo.conf /etc/odoo/odoo.conf

# Layer 2: All 10 Polo LGPL-3 addons (zero pip deps; 1-line addon edit only rebuilds this ~3.3 MB layer!)
COPY --chown=odoo:odoo addons/ /mnt/extra-addons/

# Precompile Python bytecode so container runs cleanly with `read_only: true` rootfs
RUN python3 -m compileall -q /mnt/extra-addons \
    && chown -R odoo:odoo /mnt/extra-addons

USER odoo
EXPOSE 8069 8072
HEALTHCHECK --interval=15s --timeout=5s --start-period=30s --retries=6 \
    CMD ["python3", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8069/web/health', timeout=3)"]
```

### G. Compose & CI Registry Cache Hardening Checklist

1. **Vanilla vs. Accelerated Compose Profiles:** Default `docker compose up` starts ONLY `postgres:16-bookworm` (no `pgvector`) + `odoo` (built from `deploy/odoo/Dockerfile`). Put `polo-engine`, `polo-ai`, `polo-gateway`, `web-spa`, `redis`, `web`, and a `postgres-pgvector` override under `profiles: [accelerated]`.
2. **Production Odoo Multi-Worker Routing:** Set `workers = 5` and `gevent_port = 8072` in production `odoo.conf` and add an `upstream polo_odoo_gevent { server odoo:8072; }` block in `deploy/nginx.conf` for `/websocket` and `/longpolling`.
3. **Loopback Port Binding & Container Hardening:** Bind all internal DB/cache/Odoo/gateway ports to `127.0.0.1:...`, add `read_only: true`, `tmpfs: [/tmp]`, `cap_drop: [ALL]`, `security_opt: [no-new-privileges:true]`, and explicit `mem_limit` / `cpus` / `pids_limit` per service.
4. **Redis Healthcheck Secret Hygiene:** Replace `redis-cli -a "$REDIS_PASSWORD" ping` (`docker-compose.yml:39`) with `REDISCLI_AUTH="${REDIS_PASSWORD}" redis-cli ping`.
5. **CI Registry Layer Caching (`docker-bake.hcl`):** Use `cache-from = ["type=registry,ref=<registry>/polo-<svc>:buildcache"]` and `cache-to = ["type=registry,ref=<registry>/polo-<svc>:buildcache,mode=max"]` so ephemeral CI runners and air-gapped Harbor registries achieve sub-10s incremental builds.

---

# PART 2 — FRONTEND DESIGN-ENGINEERING & UX CRAFT AUDIT

## 2.1 Air-Gap, Font & External Asset Audit

| Surface | Files Inspected | External CDN / Google Fonts Leaks | Font Craft Assessment |
| --- | --- | :---: | --- |
| **React 18 SPA** | `web/index.html`, `web/vite.config.ts`, `web/src/index.css`, `web/src/styles/tokens.css`, all 14 `.tsx` files | **0 leaks (PASS)** | `index.css:15-17` lists `'Inter'` without self-hosting it; on air-gapped Linux VDI desktops this falls back to generic `Helvetica`/`Arial`/DejaVu. `PublicSignPage.tsx:157` hardcodes inline `fontFamily: 'Georgia, serif'`. **Action:** Operate mode permits platform sans, OR bundle self-hosted `InterVariable.woff2` + `JetBrainsMono-Variable.woff2` in `web/public/fonts/` with zero external network calls. |
| **OWL 2 Cockpit** | `addons/polo_presales/static/src/cockpit/polo_cockpit.{js,xml,scss}`, `static/description/index.html`, `addons/*/controllers/` | **0 leaks (PASS)** | Inherits Odoo 18 backend font cleanly; mixes FontAwesome 4 (`<i class="fa ..."/>`) with zero icons elsewhere. **Action:** Replace FA4 glyphs with uniform 1.5px inline SVG icons (matching React's Lucide stroke weight) for zero icon-font dependency and crisp dark-mode parity. |

---

## 2.2 Mathematically Verified WCAG 2.2 AA Contrast Audit

Computed directly from shipped hex/RGBA tokens over real surface backgrounds (`>= 4.5:1` required for normal text, `>= 3.0:1` for UI components/icons):

| Surface & Selector | Token Pair (Foreground / Blended Surface) | Contrast Ratio | WCAG 2.2 AA Verdict | File:Line |
| --- | --- | ---: | :---: | --- |
| **React Dark** `StatusBadge[tone="brand"]` | `#00805e` on `#152c26` (`rgba(63,190,147,0.18)` over `#0c0c0e`) | **2.99 : 1** | **FAIL** (needs `>= 4.5:1`) | `StateViews.tsx:8`, `tokens.css:135,138` |
| **React Dark** Active Nav Icon & Brand Pills | `#00805e` on `#132a23` (`--sidebar-active` over `#09090b`) | **3.07 : 1** | **FAIL (text) / Marginal (UI)** | `AppShell.tsx:172`, `AccountsCockpitPage.tsx:183,238`, `PipelineKanbanPage.tsx:388`, `RfpWorkspacePage.tsx:444`, `SerumGovernancePage.tsx:343` |
| **React Dark** `Command` Icon in `⌘K` Header | `#00805e` on `#0c0c0e` | **3.95 : 1** | **Weak** (use `--brand-fg` `#3fbe93` -> **8.38:1**) | `AppShell.tsx:363` |
| **React Dark** Fixed Brand Foreground Token | `#3fbe93` (`--brand-deep`) on `#152c26` | **6.34 : 1** | **PASS (AA+)** | Target fix: introduce `--brand-fg` |
| **React Dark** Range Slider Hardcoded Accent | `#006b4f` (`accent-[#006b4f]`) on `#0c0c0e` | **2.68 : 1** | **FAIL** (needs `>= 3.0:1`) | `BidNoBidPage.tsx:184` |
| **OWL 2 Dark** `.o_polo_badge` | `#006b4f` on `#213239` (over Odoo Dark `#262a36`) | **2.04 : 1** | **CRITICAL FAIL** | `polo_cockpit.scss:33-44` |
| **OWL 2 Dark** `.o_polo_badge_info` | `#1d4ed8` on `#26314c` | **1.93 : 1** | **CRITICAL FAIL** | `polo_cockpit.scss:46-50` |
| **OWL 2 Dark** `.o_polo_badge_warn` | `#b45309` on `#3f352f` | **2.37 : 1** | **CRITICAL FAIL** | `polo_cockpit.scss:52-56` |
| **OWL 2 Light** `.o_polo_badge_warn` | `#b45309` on `#faebd9` (`rgba(217,119,6,0.14)` over `#fff`) | **4.33 : 1** | **FAIL** (needs `>= 4.5:1`) | `polo_cockpit.scss:52-56` |
| **OWL 2 Dark** `.o_polo_badge_danger` | `#b91c1c` on `#3f2934` | **2.06 : 1** | **CRITICAL FAIL** | `polo_cockpit.scss:58-62` |

---

## 2.3 Complete 9-State Coverage Matrix

| State | Native Odoo 18 OWL 2 Cockpit | React 18 SPA |
| --- | --- | --- |
| **1. Default** | Present, but leaks raw enum keys & ADR codes; zero `tabular-nums`. | Clean token foundation, but leaks internal tech jargon & hits `craft-floor` bans. |
| **2. Hover** | Ungated by `@media (hover: hover) and (pointer: fine)`; sticky hover on tablets. | Ungated hover transitions; `DataTable` rows have `transition-colors` (`DataTable.tsx:218`) with **no hover background rule**! |
| **3. Focus** | **BROKEN:** Clickable KPI `<div>`s (`xml:119–161`) and clickable `<tr>` rows (`xml:215–903`) lack `tabindex`, `role`, keyboard handlers, and `:focus-visible`. | Strong global `:focus-visible` (`index.css:29-33`), **but** `RecordSheet` & `⌘K` lack focus trap and focus restoration on close; `AppShell.tsx:370` sets `outline-none` on palette input. |
| **4. Active (Press)** | **MISSING:** Zero `:active { transform: scale(0.97) }` across all tabs, buttons, cards. | **MISSING:** `.polo-btn-primary` declares `transform 80ms ease` (`index.css:74`) but **never applies `transform: scale(0.97)`**; `.polo-btn-secondary` has zero `:active` state. |
| **5. Loading** | **BROKEN / DEAD CODE:** `onWillStart` awaits full RPC (`polo_cockpit.js:37-39`), so `polo_cockpit.xml:107-110` never mounts initially; uses blocking `fa-spinner fa-spin`; global `state.busy` freezes entire UI on any 1-row mutation. | Generic `LoadingState` (`StateViews.tsx:84-103`) shows spinning icon + flat `h-10` bars regardless of page layout (high CLS on load); zero SWR/prefetch/AbortController. |
| **6. Error** | Inline alert on initial error + toast on action error; no Retry button in `polo_cockpit.xml:103-105`. | **P0 BUG:** `AccountsCockpitPage.tsx:127,251` and `KamCockpitPage.tsx:76,103,130,154` render **caught API errors inside green `--success-tint` / `--success` banners**! `ErrorState` leaks `"polo-gateway"` (`StateViews.tsx:109`). |
| **7. Empty** | 16 bare muted-text empty messages with zero explanation and zero next-step CTA. | `DataTable` & `AccountsCockpitPage` have `EmptyState`, **but** `KamCockpitPage`, `AccountsCockpitPage` inner blocks, `RfpWorkspacePage` issues, and `SerumGovernancePage` render empty voids with no guidance or CTA. |
| **8. Disabled** | Global `state.busy` disables unrelated controls; zero inline explanation of why actions are locked. | Disabled buttons (`RfpWorkspacePage:78,87,393`, `BidNoBidPage:119`, `PublicSignPage:184`) mostly omit accessible inline rationale (only 1 uses hover-only `title`). |
| **9. Success** | Odoo notification toast (no Undo for reversible actions); memory notice prints developer debug string (`polo_cockpit.js:290`). | Inline page-shifting banners (cause CLS, never auto-dismiss, no global Toast/Undo queue). |

---

## 2.4 Comprehensive `emil-design-eng` & `impeccable` Craft Findings Table

| Surface / File:Line | Before | After | Why |
| --- | --- | --- | --- |
| **OWL 2** `polo_cockpit.js:37-39`, `polo_cockpit.xml:107-110` | `onWillStart(async () => { await this.loadSnapshot(); });` + `<i class="fa fa-spinner fa-spin"/>` | Mount immediately (`onMounted`), render geometry-matched 0-CLS KPI + table skeletons, and fetch active tab slice via split RPCs (`get_tab_overview`, `get_tab_gam`, etc.) with stale-while-revalidate cache. | `onWillStart` blocks initial render until a 595-line RPC across ~20 models finishes (violating Doherty <100ms/<400ms and making line 107 unreachable dead code). |
| **OWL 2** `polo_cockpit.js:209-271` | Global `this.state.busy = true` on every row action + full `await this.loadSnapshot()` refetch of all 7 tabs. | Track per-record `busyIds: Set<number>`, apply optimistic state immediately with rollback on error, and show a 5s timed **Undo** toast before committing `dismissBidFact` / `rejectKamDraft`. | One-click terminal dismissal violates error tolerance; freezing the entire cockpit and re-querying 20 models for 1 row feels sluggish. |
| **OWL 2** `polo_cockpit.js:63-70` | `const amount = Number(micros || 0) / 1_000_000;` | Use `BigInt` quotient/remainder currency formatting mirroring `web/src/lib/micros.ts`. | `Number()` loses precision on large 64-bit integer `value_micros`, breaking bank-grade monetary parity with the React SPA. |
| **OWL 2** `polo_cockpit.scss:33-62` | Hardcoded light hex colors (`#006b4f`, `#1d4ed8`, `#b45309`, `#b91c1c`) with no dark-mode overrides. | Define semantic foreground tokens for both light (darken amber to `#8a5a00`, 5.28:1) and dark (`#3fbe93`, `#93c5fd`, `#fcd34d`, `#fda4af`, all >= 6.0:1) scoped to Odoo's dark theme / `prefers-color-scheme: dark`. | Light amber fails WCAG AA (4.33:1) and all 4 badges fail catastrophically in Odoo Dark Mode (1.93:1–2.37:1). |
| **OWL 2** `polo_cockpit.scss:79,182` | `transition: background-color 0.15s ease, border-color 0.15s ease;` (no `:active`, no custom curve, no `@media (hover: hover)`). | Define `--polo-ease-out: cubic-bezier(0.23, 1, 0.32, 1)`, add `transform 150ms var(--polo-ease-out)`, `:active { transform: scale(0.97); }`, wrap `:hover` in `@media (hover: hover) and (pointer: fine)`, and add `@media (prefers-reduced-motion: reduce)`. | Built-in `ease` lacks punch; pressable controls need tactile `scale(0.97)` feedback; touch tablets get sticky hover states; motion-sensitive users lack protection. |
| **OWL 2** `polo_cockpit.scss:126-130`, `polo_cockpit.xml:192,225-226,304-308,342,713,831` | Zero `font-variant-numeric: tabular-nums` across KPI cards and numeric table columns. | Apply `font-variant-numeric: tabular-nums` to `.o_polo_kpi_value`, `.o_polo_stage_row > :last-child`, and all right-aligned `td.text-end` / score badges. | Prevents horizontal digit jitter during live refreshes and keeps vertical decimal alignment scan-ready in Operate mode. |
| **OWL 2** `polo_cockpit.scss:147-151`, `polo_cockpit.xml:190` | `t-attf-style="width: {{ stageWidthPct(st.value_micros) }}%;"` | Set `width: 100%; transform-origin: inline-start; transform: scaleX({{ ratio }}); transition: transform 220ms var(--polo-ease-out);` | Animating/updating `width` triggers layout + paint; `transform: scaleX()` runs strictly on the GPU compositor. |
| **OWL 2** `polo_cockpit.xml:41-100` | `<button role="tab">` without `aria-selected`, `aria-controls`, `role="tabpanel"`, or Arrow key navigation. | Wire `t-att-aria-selected`, `t-att-aria-controls`, roving `tabindex`, `ArrowLeft`/`ArrowRight`/`Home`/`End` handlers, and matching `role="tabpanel"` containers. | Completes WAI-ARIA Tabs pattern for keyboard & screen-reader parity. |
| **OWL 2** `polo_cockpit.xml:119-167,215-903` | Clickable `<div class="o_polo_card o_polo_table_row_click">` and `<tr class="o_polo_table_row_click">` with `t-on-click` only. | Use semantic `<button>` for interactive KPI cards and add `tabindex="0"` + `Enter`/`Space` key handler + `:focus-visible` ring on interactive rows. | Currently 100% unreachable by keyboard-only users (WCAG 2.1.1 Level A failure). |
| **OWL 2** `polo_cockpit.xml:12-13,230,656,687,919`, `polo_cockpit.js:290` | Raw jargon: `"Standalone Zero-Sidecar Mode"`, `tier_d_no_ai`, `"Pure-Python ADR-0004 Noisy-OR"`, `"Retained (standalone, sync=local, scrubbed=...)"`. | Map all enum keys via a human label dictionary (`NDA Tier-D · Local Only`, `At Risk`, `Pending Review`), rename to `"Evidence Confidence Scorer"` & `"Deployment Mode"`, and use verb-first microcopy. | Eliminates internal engineering leakage and enforces product-language clarity (`craft-floor.md`). |
| **OWL 2** `polo_cockpit.xml:28,35,108` | Legacy FontAwesome 4 `<i class="fa fa-cog"/>` without `aria-hidden="true"`, zero icons on tabs/badges. | Ship a lightweight uniform 1.5px SVG icon template partial (`polo_presales.Icon`) with `aria-hidden="true"` matching React's Lucide stroke geometry. | Creates visual consistency across both surfaces and prevents screen readers announcing icon glyphs. |
| **OWL 2** `polo_cockpit.xml:525,997,1108-1133` | Nested bordered cards (`.border.rounded` and `.o_polo_feature_card` `10px` radius inside `12px` card with `16px` padding). | Replace nested cards with clean hairline dividers (`border-bottom`) or concentric radius (`outer: 14px, padding: 8px -> inner: 6px`). | Fixes visual corner pinching and `craft-floor.md` nested-card anti-pattern. |
| **OWL 2** `polo_cockpit.xml:195,236,313,513,556,741,807,913` | Bare muted text (`"No opportunities found."`) with zero action. | Structured empty states explaining what belongs here + a primary verb-first CTA (`"Create Opportunity"`, `"Flag Global Account"`). | Empty states should teach the workflow and remove dead ends (`operate.md`). |
| **OWL 2** `polo_cockpit.js` / `xml` (Global) | No `⌘K` / `Ctrl+K` command palette in OWL Cockpit. | Add an instant (0ms) `⌘K` / `Ctrl+K` modal searching all 66 features (`F01–F66`), tabs, and recent opportunities with Arrow + Enter selection. | Delivers keyboard-first speed (F03) and parity with the React SPA. |
| **React** `web/src/styles/tokens.css:95-131` | Missing `--ease-out`, `--ease-in-out`, `--ease-drawer`, and `--brand-fg` tokens. | Add `--ease-out: cubic-bezier(0.23, 1, 0.32, 1)`, `--ease-in-out: cubic-bezier(0.77, 0, 0.175, 1)`, `--ease-drawer: cubic-bezier(0.32, 0.72, 0, 1)`, and `--brand-fg` (`#006b4f` light / `#3fbe93` dark). | Centralizes custom motion physics and eliminates the dark-mode contrast defect across 7 components. |
| **React** `web/src/components/StateViews.tsx:8`, `AppShell.tsx:172,363`, `AccountsCockpitPage.tsx:183,238`, `PipelineKanbanPage.tsx:388`, `RfpWorkspacePage.tsx:444`, `SerumGovernancePage.tsx:343` | `color: 'var(--brand-primary)'` over `var(--brand-primary-tint)` / `var(--sidebar-active)` / dark card. | Switch foreground color to `var(--brand-fg)` (keeps `--brand-primary` strictly for solid button fills with white text). | Fixes WCAG 2.2 AA dark-mode contrast failure from **2.99:1 → 6.34:1** (badges) and **3.07:1 → 6.51:1** (active nav). |
| **React** `web/src/pages/BidNoBidPage.tsx:184` | `className="w-full accent-[#006b4f]"` | `style={{ accentColor: 'var(--brand-fg)' }}` | Hardcoded light hex fails dark-mode UI contrast (2.68:1 → 8.38:1). |
| **React** `web/src/pages/RfpWorkspacePage.tsx:423-424` | `className="h-full transition-all"` + `style={{ width: `${progressPct}%` }}` | `style={{ width: '100%', transformOrigin: 'inline-start', transform: `scaleX(${progressPct / 100})`, transition: 'transform 220ms var(--ease-out)' }}` | Removes explicit `transition: all` violation and avoids layout thrash on every SSE progress tick. |
| **React** `web/src/index.css:68-107` | `.polo-btn-primary` declares `transform 80ms ease` but has **no `transform: scale(0.97)` on `:active`**; `.polo-btn-secondary` has no `:active`; `:hover` lacks `@media (hover: hover) and (pointer: fine)`. | Apply `transition: background-color 150ms var(--ease-out), border-color 150ms var(--ease-out), transform 140ms var(--ease-out);`, add `:active:not(:disabled) { transform: scale(0.97); }` on both button classes, and gate `:hover` behind `@media (hover: hover) and (pointer: fine)`. | Gives immediate physical press feedback without sticky touch hover states (`emil-design-eng`). |
| **React** `web/src/index.css:48-57` | `@media (prefers-reduced-motion: reduce)` sets `transition-duration: 0.01ms !important` on `*`. | Disable `transform`/slide animations and spinning keyframes while preserving gentle `opacity 150ms ease` and `background-color 150ms ease` state cues. | Reduced motion means eliminating vestibular movement, not stripping comprehension cues (`emil-design-eng`). |
| **React** `web/src/index.css:8-27` | Browser surfaces unstyled (default `::selection`, `caret-color`, `text-underline-offset`, scrollbars). | Theme `::selection` (`--brand-primary-tint` / `--fg-primary`), `caret-color: var(--brand-fg)`, `text-underline-offset: 3px`, and subtle palette scrollbars. | Satisfies `craft-floor.md` browser-surface polish. |
| **React** `web/src/components/AppShell.tsx:294-326` | Odoo dropdown mounts abruptly with no `transform-origin`, no animation, and **never closes on outside click**. | Anchor with `transform-origin: top right` (RTL: `top left`), animate `scale(0.96) + opacity 0 -> 1` in `150ms var(--ease-out)` (exit `120ms`), and bind outside `pointerdown` dismissal + Escape + focus return. | Popovers must originate from their trigger and dismiss predictably (`emil-design-eng`). |
| **React** `web/src/components/AppShell.tsx:338-407` | `⌘K` palette has **no ArrowUp/ArrowDown/Enter keyboard navigation**, lacks focus trap/restoration, and hardcodes `⌘K` (`line 247`) on non-Mac OSes. | Add `activeIndex` roving state with `ArrowDown`/`ArrowUp`/`Enter` (0ms highlight shift!), restore focus to trigger on close, and render OS-aware `⌘K` / `Ctrl K` (or `<Command />` icon). | Keyboard-first command palettes must be 100% operable without touching a mouse. |
| **React** `web/src/components/AppShell.tsx:69-74` | `connectRealtimeSocket(() => {}, (status) => setWsStatus(status))` | Wire incoming `presence`, `lock`, `notification`, and `rfp_event` frames to a lightweight realtime store / query invalidator. | Currently drops every WebSocket message on the floor after establishing the socket. |
| **React** `web/src/components/RecordSheet.tsx:39-104` | Instant unmount/mount (`if (!open) return null;`) with no slide transition, no focus trap, and no trigger focus return. | Keep mounted during transition (or use `<dialog>` / `@starting-style`), slide from `translateX(100%)` (RTL: `-100%`) at `250ms var(--ease-drawer)` (exit `200ms`), fade overlay opacity, trap Tab focus, and restore focus to invoking row on close. | Drawers are occasional surfaces that benefit from spatial directionality and must obey dialog accessibility (`emil-design-eng`). |
| **React** `web/src/components/StateViews.tsx:84-103` | `LoadingState` renders spinning `<RefreshCw className="animate-spin" />` + generic uniform `h-10` bars for every page. | Remove spinner; ship page-matched 0-CLS skeleton components (`DashboardSkeleton`, `KanbanSkeleton`, `TableSkeleton`, `MatrixSkeleton`) reserving exact card/column/row dimensions. | Eliminates Cumulative Layout Shift and replaces "watch it wait" spinners with spatial previews (`operate.md`). |
| **React** `web/src/pages/DashboardPage.tsx:25-40` (+ all 6 other pages) | Bare `useState` + `useEffect` calling `poloApi.get*()` with **no `AbortSignal`**, no SWR cache, and no nav hover-prefetch. | Adopt TanStack Query (or a 60-line SWR cache hook) passing `AbortSignal`, keeping prior data warm on route revisit (`staleTime: 30_000`), and prefetching routes on `NavLink` `onMouseEnter`/`onFocus`. | Prevents race-condition state updates on fast navigation and makes tab switching sub-100ms (Doherty threshold). |
| **React** `web/src/pages/AccountsCockpitPage.tsx:127,247-255` & `KamCockpitPage.tsx:76,103,130,150-158` | Caught error strings written to `feedback` and rendered unconditionally with `backgroundColor: 'var(--success-tint)', color: 'var(--success)'`. | Replace `feedback: string` with typed `{ tone: 'success' | 'error' | 'warning'; text: string }` routed through a global `<Toaster />` with `role="alert"` for errors and `role="status"` for success. | **Severe trust bug:** displaying failed mutations in green deceives bank operators into thinking failed writes succeeded. |
| **React** `web/src/pages/RfpWorkspacePage.tsx:247-258` | `toggleIssueResolved` only mutates client React state without calling any API. | Persist via `poloApi.updateReviewIssue(workspace.id, issueId, { resolved })` with optimistic update, rollback on error, and Undo toast. | Resolving Gate 2 blocking issues currently vanishes on reload and desynchronizes from backend `_check_gate2_blocking_issues()`. |
| **React** `web/src/pages/RfpWorkspacePage.tsx:120-127` | `<blockquote className="m-0 p-3 rounded-lg border-s-2" style={{ borderInlineStartColor: 'var(--brand-primary)' }}>` | Remove the one-sided `border-s-2`; use a full subtle border `border` (`var(--border-subtle)`) + tinted surface + leading `<Quote />` icon already present on line 130. | Explicitly banned by `craft-floor.md` ("A bar down one side of a rounded box, any color or state"). |
| **React** `web/src/pages/PublicBookingPage.tsx:115-118` | `<div className="text-xs font-semibold uppercase tracking-wider polo-brand-text">{page.organizationName}</div>` directly above `<h1>{page.meetingTitle}</h1>`. | Delete the eyebrow kicker above `<h1>`; place `page.organizationName` inside the metadata row beneath `<h1>` alongside host/duration/timezone. | Eyebrow/kicker labels above headings are an unconditional ban in `craft-floor.md`. |
| **React** `web/src/pages/SerumGovernancePage.tsx:213,240`, `PipelineKanbanPage.tsx:246,268`, `KamCockpitPage.tsx:201,211` | Nested cards with broken radius math (`rounded-[10px]` outer `.polo-card` wrapping `rounded-xl` = `12px` inner card in SERUM, or `10px` inside `10px` in Kanban). | Enforce concentric radius rule (`innerRadius = outerRadius - padding`, e.g., outer `14px` + `6px` inset -> inner `8px`) or use flat tinted columns without outer card border. | Eliminates pinched corners and establishes cohesive visual hierarchy (`make-interfaces-feel-better` / `craft-floor.md`). |
| **React** `web/src/pages/SerumGovernancePage.tsx:20-27`, `KamCockpitPage.tsx:19-24` | Non-sequential numbering (`1. Agents` .. `8. Dust MCP Gateway`, and `4. Dropped` as if it were sequential step 4). | Remove decorative numeric prefixes (`Agents`, `Loops`, `Model Router`, ..., `Dropped`). | `craft-floor.md` bans decorative section numbers unless sequence carries required meaning. |
| **React** `web/src/pages/AccountsCockpitPage.tsx:406` | `<span>• {a.summary}</span>` raw unicode bullet inside `<li>`. | Use semantic `list-disc ps-4` or a uniform 12px Lucide `<CheckSquare />` / `<Circle />` icon. | `craft-floor.md` bans unicode glyphs standing in for UI iconography/markers. |
| **React** `web/src/pages/SerumGovernancePage.tsx:280-296,433-442`, `RfpWorkspacePage.tsx:85-93`, `KamCockpitPage.tsx:228-238` | Single-click execution of irreversible **GDPR Art. 17 Erasure**, **SERUM Publish/Rollback**, **Terminal BidFact Dismiss**, and **KAM Drop/Convert**. | **Tiered Error Tolerance:** (a) Timed 5s **Undo Toast** (delayed commit) for BidFact Dismiss & KAM stage moves; (b) **4-Eyes Maker-Checker Confirmation Modal** with typed/reason attestation for GDPR Art. 17 Erasure, SERUM Production Publish/Rollback, and Gate 2 Final Approval. | Balances speed (undo-over-confirm for reversible/daily actions) with bank-grade safety (explicit dual-control confirm for irreversible regulatory actions). |
| **React** `web/src/pages/DashboardPage.tsx:101,119,155`, `AccountsCockpitPage.tsx:150,172,263`, `PipelineKanbanPage.tsx:164,407,421`, `RfpWorkspacePage.tsx:235,289,353,508-510`, `SerumGovernancePage.tsx:85,113,331`, `StateViews.tsx:109` | Internal jargon in UI: `"Exact Micros"`, `"crm.lead stage_key"`, `"res.partner #12"`, `"Raw Micros (BigInt)"`, `"value_hash"`, `"approval_confirmed=true"`, `"ADR-0003 & ADR-0004"`, `"Verified SEC-05 fix"`, `"NULL tombstones"`, `"Redis cache invalidation"`, `"polo-gateway"`. | Translate to crisp business microcopy (`"Weighted Pipeline"`, `"Open in Odoo CRM"`, `"Blocked from re-proposal"`, `"Unable to reach Polo services — check connection and retry"`, move raw IDs/ADRs into a collapsed `"Technical Audit Details"` disclosure). | Eliminates leaking internal tickets, schema names, and microservice names (`craft-floor.md`). |
| **React** `web/src/components/DataTable.tsx:132,218`, `BidNoBidPage.tsx:149,255`, `RfpWorkspacePage.tsx:67,378`, `AccountsCockpitPage.tsx:361` | Missing `tabular-nums` on dynamic row counts, char counters, confidence percentages, and rebate bps; `DataTable` clickable rows have `transition-colors` with no hover surface change. | Add `tabular-nums` to all numeric counters/percentages and add hover background tint (`--surface-hover`) gated by `@media (hover: hover) and (pointer: fine)` on clickable table rows. | Prevents layout jitter during typing/filtering and makes row interactivity unmistakable. |
| **React** `web/src/pages/BidNoBidPage.tsx:37`, `RfpWorkspacePage.tsx:167` | Hardcoded `'opp-142'` and `'ws-142'` fetch targets. | Bind to URL route/query param (`/bid-matrix?opp=...`, `/rfp?ws=...`) with an inline workspace/opportunity selector dropdown (matching `AccountsCockpitPage.tsx:154-165`). | Enables real multi-opportunity piloting rather than locking users onto one hardcoded record. |

---

## 2.5 Enterprise Bank UX Surfaces Blueprint (Missing in BOTH Surfaces)

Verified via codebase scan (`grep -rn "verify_chain\|four_eyes\|maker_checker\|deployment_mode\|tenant_isolation"` -> **0 matches** in `addons/` and `web/src/`). Both the OWL 2 Cockpit and React 18 SPA require three mandatory bank-grade governance surfaces:

### 1. 4-Eyes Maker-Checker Approval Queue UI
- **Backend Coupling:** Extend `polo.approval.gate` (`addons/polo_rfp/models/polo_approval_gate.py`) + SERUM publish/rollback + GDPR Art. 17 erasure to enforce `maker_uid != checker_uid` (database check constraint + server-side `AccessError` if `self.env.user.id == record.create_uid.id`).
- **UI Placement:**
  - **React SPA:** Dedicated `/approvals` route in the 56px nav rail (with live tabular pending badge count) + inline Maker-Checker banner inside `SerumGovernancePage`, `RfpWorkspacePage`, and `BidNoBidPage`.
  - **OWL 2 Cockpit:** New `"Approvals (4-Eyes)"` tab (or pinned section at top of Overview & SERUM tabs) displaying live `polo.approval.gate` + pending SERUM/GDPR dual-control requests.
- **Interaction Contract:**
  - Every queued item shows: **Action Category** (`GDPR Art. 17 Erasure` | `SERUM Prod Publish` | `RFP Gate 2 Final` | `Bid Override`), **Maker Identity & UTC Timestamp**, **Structured Before/After Diff** (progressive disclosure), and **Compliance Impact Badge**.
  - **Self-Approval Poka-Yoke:** When `currentUser.id === item.makerId`, the `Approve` button renders disabled with an inline non-hover caption: *"Initiated by you — a second authorized reviewer must approve (4-Eyes Policy)."*
  - **Checker Action:** Clicking `Approve as Checker` opens a focused confirmation dialog requiring a rationale (min 15 chars for regulatory actions), displaying the actor's identity and immutable audit receipt notice.

### 2. Tenant Isolation & Deployment Mode Indicator
- **Purpose:** Replace the ambiguous `"Standalone Zero-Sidecar Mode"` / `"REST Ready"` pills with an unambiguous security-posture indicator required by bank CISO/audit teams.
- **Canonical States (Single Persistent Topbar Pill with Origin-Aware Inspection Popover):**
  1. **`Air-Gapped On-Prem · Zero Egress`** (Brand/Success semantic badge + Shield icon): confirms zero external LLM/CDN/DNS egress, local sovereign models only, local filestore.
  2. **`SaaS Silo · Dedicated DB`** (Info semantic badge + Database icon): confirms physically isolated PostgreSQL database & tenant KMS key.
  3. **`SaaS Pooled · RLS Enforced`** (Neutral/Brand badge + Lock icon): confirms shared cluster with active PostgreSQL Row-Level Security (`FORCE ROW LEVEL SECURITY`, non-superuser app role) & `company_id` isolation.
- **Popover Inspection Details (Progressive Disclosure):** Clicking the badge opens an origin-anchored popover showing: `Tenant / Company ID`, `Isolation Tier`, `External AI Egress Policy (Blocked / NDA-Gated)`, `PII Envelope Encryption Status (Active / Key Version)`, and `Active Acceleration Modules`.

### 3. Cryptographic Audit Chain Verification Trigger
- **Backend Gap Verified:** `addons/polo_core/models/polo_audit_log.py:81-101` installs an append-only PostgreSQL trigger (`polo_audit_log_immutable_trg`), **but currently lacks** `prev_hash` / `entry_hash` SHA-256 chain columns and a `verify_audit_chain(company_id)` RPC!
- **UI Placement:** Inside **OWL 2 Tab 6 (`Memory & SERUM`)** next to the `Audit Log` launcher (`polo_cockpit.xml:1068`) AND inside **React `SerumGovernancePage`** above/beside the EU AI Act Invocation Ledger.
- **Interaction Contract:**
  - Displays last verification status (`Chain Verified · 14,820 events · 2m ago · Root 9f4a…c21e`, using `tabular-nums` + monospace hash).
  - Verb-first button: **`Verify Audit Chain`** (with optimistic `"Verifying 14,820 entries..."` progress state, interruptible/idempotent, zero layout shift).
  - **Verified State:** Green status pill + copyable cryptographic attestation JSON (UTC timestamp, checked sequence range, genesis-to-head SHA-256 hash).
  - **Tamper Detected State (Fail-Loud):** High-contrast `--danger` alert banner naming the exact broken `entry_uuid`, expected vs. computed SHA-256 hash, and `"Export Forensic Report"` CTA.

---

## 2.6 Concrete Architectural Improvement Blueprints

### Blueprint A — Native Odoo 18 OWL 2 Cockpit (`addons/polo_presales/static/src/cockpit/`)
1. **Split Monolithic Snapshot into Tab-Scoped RPCs:** Keep a fast `<50ms` `get_cockpit_header_and_kpis()` RPC (aggregates via `read_group` SQL instead of iterating every `crm.lead` in Python at `polo_presales_engine.py:1071-1097`) and lazy-load tab payloads (`get_tab_gam`, `get_tab_kam`, `get_tab_rfp`, `get_tab_engagement`, `get_tab_governance`) on tab activation + `onMouseEnter` prefetch-on-intent!
2. **Non-Blocking Mount + 0-CLS Skeletons:** Move initial fetch from `onWillStart` to `onMounted`; render exact-height CSS shimmer placeholders for the 9-KPI grid and table rows so mount time is `<16ms` and CLS = `0.00`.
3. **Design-Engineering SCSS Upgrade (`polo_cockpit.scss`):**
   - Add `:root` / dark-mode custom properties (`--polo-ease-out`, `--polo-fg-brand`, `--polo-fg-info`, `--polo-fg-warn`, `--polo-fg-danger`, `--polo-surface-hover`).
   - Add `font-variant-numeric: tabular-nums` to all KPIs, percentages, dates, and currency cells.
   - Add `:active { transform: scale(0.97); }`, `@media (hover: hover) and (pointer: fine)`, and `@media (prefers-reduced-motion: reduce)`.
   - Replace `width` bars with GPU `transform: scaleX()` bars; remove nested card radius clashes.
4. **Full Keyboard Parity & `⌘K` Modal:** Convert KPI cards to `<button>`, wire roving `tabindex` + Arrow keys on tabs, add `Enter`/`Space` on table rows, and bind `Cmd/Ctrl+K` to a 0ms OWL command palette searching all 66 features + actions.
5. **Timed Undo Toast & Per-Row Pending State:** Replace global `state.busy` with `busyRowKeys` and wrap `dismissBidFact` / `rejectKamDraft` in a 5-second undoable commit window (while routing Gate 2 / SERUM / GDPR to the 4-Eyes Maker-Checker flow).

### Blueprint B — React 18 SPA (`odoo-platform/web/src/`)
1. **Token & CSS Hardening (`tokens.css` + `index.css`):**
   - Add `--brand-fg`, `--ease-out`, `--ease-in-out`, `--ease-drawer`.
   - Fix all 7 dark-mode `--brand-primary` foreground call sites to `--brand-fg` and `BidNoBidPage:184` slider accent.
   - Add tactile `:active:not(:disabled) { transform: scale(0.97); }`, touch-safe `@media (hover: hover) and (pointer: fine)`, gentle `prefers-reduced-motion`, and themed browser surfaces (`::selection`, `caret-color`, `text-underline-offset`).
2. **Data Layer & Perceived Speed (`lib/queryCache.ts` or `@tanstack/react-query`):**
   - Add SWR caching (`staleTime: 30s`), wire `AbortSignal` into every fetch, prefetch routes on sidebar hover/focus, and wire `AppShell.tsx:70` WebSocket handler to trigger surgical cache invalidations.
   - Replace `LoadingState` spinner with route-specific 0-CLS skeleton components.
   - Wire `RfpWorkspacePage.tsx:247` (`toggleIssueResolved`) to a real PATCH/POST API endpoint with optimistic rollback.
3. **Motion & Interactive Components:**
   - Replace `RfpWorkspacePage.tsx:423` `transition-all` + `width` with `transform: scaleX(...)` + `var(--ease-out)`.
   - Upgrade `RecordSheet.tsx` with `250ms var(--ease-drawer)` slide, focus trap, and focus restoration.
   - Upgrade `AppShell.tsx` Odoo popover with `transform-origin`, `150ms var(--ease-out)` scale+opacity, and outside-click close; add Arrow/Enter roving selection to `⌘K` (0ms open/close preserved).
4. **Trust, Error Tolerance & Craft Floor:**
   - Ship a cohesive `<Toaster />` (Sonner pattern: CSS transitions, timer pause on tab hide, Undo action button) — immediately fixing the green error banners in `AccountsCockpitPage` and `KamCockpitPage`.
   - Delete banned eyebrow kicker (`PublicBookingPage:115`), remove banned one-sided border strip (`RfpWorkspacePage:122`), fix nested card radii (`SerumGovernancePage:240`, `PipelineKanbanPage:246`, `KamCockpitPage:201`), remove decorative numbers (`1..8`, `1..4`), replace unicode `•` (`AccountsCockpitPage:406`), and strip all leaked engineering jargon (`SEC-05`, `ADR-0004`, `polo-gateway`, `res.partner`, `value_hash`, `NULL tombstones`).
   - Add the 3 Enterprise Bank UX Surfaces (`4-Eyes Maker-Checker Queue`, `Tenant Isolation & Deployment Mode Indicator`, `Audit Chain Verification Trigger`).

---

## 2.7 Prioritized Remediation Roadmap & Verification Gates

| Wave | Scope | Concrete Verification Gate |
| --- | --- | --- |
| **Wave 1 — P0 Blockers (Security, Caching, Contrast, Data Loss)** | (1) Add all 5 `.dockerignore` files + BuildKit cache mounts + `TARGETARCH` + remove `pytest`/`respx` from `polo-ai` prod + `exec uvicorn` + fix `web/nginx.conf` `add_header` trap + create `deploy/odoo/Dockerfile` + Compose `accelerated` profile & `127.0.0.1` bindings. (2) Fix dark-mode WCAG contrast bugs in BOTH surfaces (`--brand-fg` & OWL dark palette). (3) Fix green-styled error banners (`AccountsCockpitPage`, `KamCockpitPage`), persist `toggleIssueResolved`, remove `onWillStart` blocking in OWL 2, and guard irreversible GDPR/SERUM actions behind confirmation. | `docker buildx build` context size `< 5 MB` per service; 1-line edit rebuild `< 10s`; `curl -I` on `/` & `/assets/*` returns all 5 security headers; automated contrast check `>= 4.5:1` across light & dark modes; `pytest`/`respx` absent from `polo-ai` image. |
| **Wave 2 — P1 Craft, Motion, Keyboard & Enterprise Bank UX** | (1) Ship 4-Eyes Maker-Checker Queue UI, Tenant Isolation Mode Pill, and Audit Chain Verification Trigger across both OWL 2 & React SPA. (2) Implement SWR + `AbortSignal` + 0-CLS page skeletons + timed Undo Toast + Arrow/Enter `⌘K` (both surfaces) + OWL keyboard row/card accessibility. (3) Fix `craft-floor.md` bans (eyebrow kicker, one-sided border, concentric radii, `tabular-nums`, jargon cleanup). | Lighthouse CLS `< 0.05`, INP `< 100ms`; full keyboard-only E2E walkthrough passes (Tab, Arrows, `⌘K`, Enter, Escape) with zero trapped/lost focus; zero `transition: all` in CSS/TSX. |
| **Wave 3 — P2 Polish & Air-Gap Hardening** | (1) Distroless static images with built-in `--healthcheck` CLI flags (`polo-engine`, `polo-gateway`), pinned `@sha256` digests, `docker-bake.hcl` CI registry cache, PgBouncer transaction pool + Odoo multi-worker `gevent_port = 8072`. (2) Self-hosted `.woff2` typography bundle, browser-surface styling (`::selection`, `caret-color`), touch-device `@media (hover: hover) and (pointer: fine)` validation, and uniform SVG icons in OWL 2. | Trivy/Grype 0 Critical/High OS CVEs on distroless images; air-gapped network-disabled browser check logs 0 failed external requests; slow-motion (10%) animation inspection confirms zero snapping or corner pinching. |
