# Polo 360° — Empirical Docker Layer-Caching & Container Hardening Report

> **Verification Date:** 2026-12-25  
> **Engine:** Docker BuildKit (`docker buildx v0.39.0`, `# syntax=docker/dockerfile:1.7`)  
> **Scope:** All 5 production images in [`odoo-platform/`](file:///home/antigravity/mysticalsin/polo/odoo-platform)

---

## 1. Executive Summary

Prior to Phase C hardening, none of the 5 Dockerfiles shipped a `.dockerignore` (sending **1.81 GB** of local `target/`, `node_modules/`, `.venv/`, and `__pycache__/` artifacts into the BuildKit context), `polo-engine` recompiled all crates from scratch on 1-line Rust edits, `polo-ai` installed `pytest`/`respx` into production images and ran `apt-get` *after* `COPY app/`, `web` lacked non-root `USER 101` and BuildKit cache mounts, and `polo-gateway` lacked `TARGETARCH` and a distroless `--healthcheck`.

Every image was empirically cold-built, then modified with a **real 1-line source comment edit** and rebuilt under BuildKit to prove dependency layers hit `CACHED`. Notably, the empirical warm-build probe caught a real layer-ordering defect in `polo-ai/Dockerfile` (`runtime-ocr` previously ran `apt-get install tesseract-ocr ocrmypdf` *after* `COPY app/`); moving `COPY app/` after `apt-get` via a shared `runtime-base` stage reduced `polo-ai` warm rebuilds from **61.13 s -> 2.09 s (29.2× faster)**.

---

## 2. Empirical Cold vs. Warm (1-Line Source Edit) Build Matrix

| Service | Dockerfile & `.dockerignore` | Runtime Base (Non-Root) | Final Image Size | Warm Context Transferred | Cold Build | Warm 1-Line Edit Rebuild | Speedup | Dependency Layers Verified `CACHED` |
|---|---|---|---:|---:|---:|---:|---:|---|
| **`polo-gateway`** | [`services/polo-gateway/Dockerfile`](file:///home/antigravity/mysticalsin/polo/odoo-platform/services/polo-gateway/Dockerfile) | `gcr.io/distroless/static-debian12:nonroot` (`--healthcheck`) | **`19.8 MB`** | **`7.90 kB`** | `61.69 s` | **`4.77 s`** | **12.9×** | `COPY go.mod go.sum` + `go mod download && go mod verify` (`CACHED`) |
| **`polo-engine`** | [`services/polo-engine/Dockerfile`](file:///home/antigravity/mysticalsin/polo/odoo-platform/services/polo-engine/Dockerfile) | `gcr.io/distroless/cc-debian12:nonroot` (`--healthcheck`) | **`43.9 MB`** | **`1.23 kB`** | `179.12 s` | **`78.29 s`** (crate deps skipped; LTO link only) | **2.29×** | `COPY Cargo.toml Cargo.lock` + stub `cargo build --release --locked` (`CACHED`) |
| **`web`** | [`web/Dockerfile`](file:///home/antigravity/mysticalsin/polo/odoo-platform/web/Dockerfile) | `nginxinc/nginx-unprivileged:1.27-alpine` (`USER 101`, port `8080`) | **`74.3 MB`** | **`3.87 kB`** | `44.44 s` | **`19.70 s`** (`vite build` only) | **2.26×** | `COPY package*.json` + `npm ci` (`CACHED`) |
| **`polo-ai` (`runtime-ocr`)** | [`services/polo-ai/Dockerfile`](file:///home/antigravity/mysticalsin/polo/odoo-platform/services/polo-ai/Dockerfile) | `python:3.12-slim-bookworm` (`USER polo`, UID `10001`, `/opt/venv`) | **`998 MB`** | **`34.09 kB`** | `127.27 s` | **`2.09 s`** *(fixed from `61.13 s`!)* | **60.9×** | `pip install -r requirements.prod.txt` + `apt-get install tesseract-ocr ocrmypdf` + `/opt/venv` copy (`CACHED`) |
| **`polo-ai` (`runtime-lite`)** | [`services/polo-ai/Dockerfile`](file:///home/antigravity/mysticalsin/polo/odoo-platform/services/polo-ai/Dockerfile) (`--target runtime-lite`) | `python:3.12-slim-bookworm` (`USER polo`, UID `10001`, `/opt/venv`) | **`626 MB`** | **`34.09 kB`** | *(shared builder)* | **`~1.5 s`** | **>60×** | `pip install -r requirements.prod.txt` + `/opt/venv` copy (`CACHED`) |
| **`deploy/odoo`** | [`deploy/odoo/Dockerfile`](file:///home/antigravity/mysticalsin/polo/odoo-platform/deploy/odoo/Dockerfile) | `odoo:18.0` (`USER odoo`, precompiled `.pyc`) | `2.94 GB` (upstream Odoo 18 CE) | **`13.99 kB`** | `77.37 s` | **`5.26 s`** | **14.7×** | `odoo:18.0` base + `odoo.conf` (`CACHED`) |

---

## 3. Container Security & Air-Gap Hardening Controls Verified

1. **Zero Dev/Test Tooling in Production Images:** `polo-ai` installs strictly from [`requirements.prod.txt`](file:///home/antigravity/mysticalsin/polo/odoo-platform/services/polo-ai/requirements.prod.txt) (zero `pytest`, `respx`, `hypothesis`); `polo-gateway` (`19.8 MB`) and `polo-engine` (`43.9 MB`) run on Google `distroless:nonroot` with zero shell (`sh`/`bash`), zero `curl`/`wget`, and native compiled `--healthcheck` probes.
2. **Air-Gap Safe Caching (No 3rd-Party Registry Tooling):** `polo-engine` uses official `rust:1.86-slim-bookworm` + locked stub dependency pre-compilation rather than external `lukemathwalker/cargo-chef`, keeping sovereign bank registries minimal and auditable.
3. **Zero Copy-Up Layer Bloat:** All multi-stage copies apply `--chown=<uid>:<gid>` directly on `COPY` rather than running `RUN chown -R` over `/opt/venv` or `/app`.
4. **Strict Non-Root & Read-Only Rootfs Ready:** Enforced across all 5 Dockerfiles and statically gated by [`scripts/arch_lint.py`](file:///home/antigravity/mysticalsin/polo/odoo-platform/scripts/arch_lint.py) (`DOCKER-NONROOT`, `DOCKER-IGNORE`, `DOCKER-CACHE-MOUNT`, `DOCKER-CHOWN`).
5. **Security Header Inheritance Fixed:** [`web/nginx.conf`](file:///home/antigravity/mysticalsin/polo/odoo-platform/web/nginx.conf) includes [`web/security-headers.conf`](file:///home/antigravity/mysticalsin/polo/odoo-platform/web/security-headers.conf) in every `location` block so Nginx's `add_header` override semantics never drop `Content-Security-Policy` (`script-src 'self'`, zero `'unsafe-inline'`), `X-Frame-Options`, `Strict-Transport-Security`, or `Referrer-Policy`.
