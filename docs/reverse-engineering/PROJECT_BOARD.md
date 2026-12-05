# Polo PreSales → Odoo 18 Rebuild — Live Project Board

> **Orchestrator:** Agent 1 — Principal Architect  
> **Last Updated:** 2026-12-04  
> **Overall Status:** **ALL PHASES (0–6) COMPLETE — INDEPENDENT QA PASSED (`96.5/100`, `217/217` Automated & Live E2E Checks Green; Staging Ready, Production Cutover Gated on Live Vendor Credentials & Explicit Authorization)**

---

## 1. Mission Phase Tracker

| Phase | Name | Status | Gate Owner | Key Evidence / Artifacts |
| :---: | --- | --- | --- | --- |
| **0** | Codebase Baseline & Deterministic Extraction | **DONE** | Principal Architect | `scratch/{prisma,api_routes,web_routes,worker_mcp,env_deps}_inventory.json` |
| **1** | Deep Application Reverse Engineering (11 Deliverables) | **DONE (QA PASSED)** | Independent QA Validator | `docs/reverse-engineering/*.md` (~803 KB; all 7 QA findings patched & reconciled) |
| **2** | Target Odoo 18 Architecture, Data/API/Integration Mapping | **DONE** | Odoo & Integration Architects | `docs/odoo-architecture/{TARGET_ARCHITECTURE,DATA_MODEL_MAPPING,INTEGRATION_AND_API_MAPPING,MIGRATION_AND_CUTOVER_PLAN,OPERATIONS_RUNBOOK}.md` |
| **3** | Rust / Go / Python Optimization Analysis & Real Benchmarks | **DONE** | Rust & Go Performance Engineers | `docs/odoo-architecture/TECH_OPTIMIZATION_AND_BENCHMARKS.md` + `scratch/{rust,go}_bench_results.json` |
| **4** | Full Platform Implementation (`odoo-platform/`) | **DONE** | 5 Domain Engineering Teams | 9 LGPL-3 Odoo 18 addons (`131` models), Rust `polo-engine`, Go `polo-gateway` (REST+34-tool MCP), Python `polo-ai`, React 18 SPA, `polo_migrate.py`, Docker Compose + Nginx |
| **5** | Parallel Orchestration & Adversarial Remediation | **DONE** | Principal Architect | Round 1 QA `FAIL` -> 5-engineer remediation -> Round 2 QA `PASS WITH FINDINGS` -> `#R1`–`#R3` closure |
| **6** | Mandatory Independent QA, Parity & Security Validation | **DONE (PASSED)** | Independent QA & Security Validator | `docs/odoo-architecture/VERIFICATION_REPORT.md` (`217/217` tests & live E2E checks passing, `0` failed, `0` legacy files modified) |

---

## 2. Phase One Discovery Inventory Summary (Independently Verified Facts)

- **Prisma Data Model:** `156` models, `72` enums (`71` active, `1` unused), `83` migrations (`5,546` LOC). `151` org-scoped, `5` global, `122` soft-delete, `7` dead models, `7` raw-SQL-only active models, `0` PG RLS policies, `168` raw SQL calls.
- **API Surface:** `541` explicit Fastify route handlers (`534` registered, `7` orphaned in `zapier.ts` & `track.ts`; `39` public) + `/api/docs`, `2` WS endpoints, `1` SSE stream.
- **Frontend Surface:** `71` route declarations, `55` top-level pages, `132` page inventory files, `14` Zustand stores, `16` Settings tabs, `7` locales incl. RTL `ar`.
- **Integrations & Background Processing:** `34` external/ecosystem surfaces (`16` live, `11` partial/fragile, `7` stub/dead), `34` inbound MCP tools (`read`/`write`/`kam`), `49` active BullMQ workers across `36` `start*()` calls, `6` orphaned queue configs.
- **Features Inventoried:** `66` features (`F01`–`F66`) across `11` domains (`44` shipped, `10` partial, `4` stub/heuristic, `3` feature-flagged, `1` backend-only, `1` dead/unregistered, `3` compound/mixed: `F63`, `F65`, `F66`).
- **Legacy Security & Wiring Defects Remediated in Rebuild (`SEC-01`..`SEC-05`):**
  1. `CRITICAL` Non-admin API key privilege escalation (`dust-integration.ts:231-295`) -> **FIXED & LIVE VERIFIED** (`403` on non-admin, human actor + scope subset + `'kam'` scope).
  2. `CRITICAL` Silent all-zero AES-256 `APP_SECRET` fallback in **3 files** (`yjs-persistence.service.ts:28-31`, `yjs-merge.service.ts:32`, `yjs-compaction.ts:40`) -> **FIXED & LIVE VERIFIED** (fail-closed across all runtimes + zero-key Yjs recovery in `polo_migrate.py`).
  3. `HIGH` 14 double-prefixed `/api/v1/integrations/integrations/*` routes + missing `public: true` on Gmail/MS Mail OAuth callbacks -> **FIXED & LIVE VERIFIED**.
  4. `HIGH` `rewriteUrl` collision with `/api/realtime`, `/api/yjs-sync`, `/api/openapi.*`, `/api/docs` -> **FIXED & LIVE VERIFIED** (`/api/openapi.json` `200`).
  5. `HIGH` Undecorated `server.redis` crash in CSV/HubSpot migration routes -> **FIXED**.
  6. `HIGH` Missing `approvalConfirmed: true` blocking SERUM propose-only `rfp-compliance-fill` + empty `BidFactDecision.evidenceKinds` -> **FIXED & LIVE VERIFIED**.
  7. `HIGH` Triple RBAC drift + `'Read-only'`/`'Read-Only'` case collision; SERUM MCP `dryRun: true` hardcode; unmintable `'kam'` scope -> **FIXED & LIVE VERIFIED**.
  8. `HIGH` Missing `formbody`/`rawBody` parsers for Twilio/Zoom/Slack; Twilio TwiML signature bypass; DocuSign sandbox hardcode; `NPS_TOKEN_SECRET` `'change-me-in-production'` fallback -> **FIXED & LIVE VERIFIED**.
  9. `HIGH` `docker-compose.yml` port `80` vs Nginx `8080`; missing WS/SSE Nginx proxy config; dual broken presence stack -> **FIXED**.

---

## 3. Architecture Decisions Log

| ADR | Decision | Status | Rationale |
| --- | --- | --- | --- |
| **O-ADR-01** | Preserve legacy repo intact; build new platform in `odoo-platform/` | **VERIFIED** | `git diff` empty; zero tracked legacy files modified (`packages/twenty-bidstack/`, `prisma/migrations/`, `.github/workflows/`, `apps/`, `packages/` untouched). |
| **O-ADR-02** | Target **Odoo 18.0 Community Edition (LGPL-3)** + PostgreSQL 16 (`pgvector`) + Redis 7 | **VERIFIED** | Live-installed on `odoo:18.0` (`18.0-20261203`), zero Enterprise dependencies, `98` `<list>` views (`0` `<tree>`), `44/44` live Odoo tests passing. |
| **O-ADR-03** | Polyglot architecture: **Python/Odoo** (CRM, 9 addons, AI/ML/OCR), **Go** (API Compat Gateway, 34-tool MCP Server, SERUM cache, Webhook Hub, WS/SSE), **Rust** (Noisy-OR `BidFact` scorer, Yjs `yrs` CRDT engine, AES-256-GCM/HKDF/HMAC crypto & text chunker) | **VERIFIED** | Backed by measured, parity-checksummed benchmarks: Rust **5.39×–7.86× faster / -94.9% RAM**, Go **2.59×–4.58× faster / -77.3% RAM** vs Node.js v22.23.5. |

---

## 4. External Dependencies & Cutover Gates

| ID | Item | Severity | Owner | Status / Mitigation |
| --- | --- | --- | --- | --- |
| **B-01** | Live external vendor API credentials absent in VM (Anthropic/OpenAI/Dust/Cohere/Deepgram/Clerk/Graph/Gmail/Slack/Twilio/Zoom/DocuSign/HubSpot/Apollo) | Medium | User / Ops | All adapters, HMAC verifiers, and SSRF guards built & tested against protocol mocks; labeled transparently as `Contract-Verified (Live Vendor Credentials Pending)` until staging smoke tests run with real secrets. |
| **B-02** | Docker Hub / PyPI / GitHub image & package availability | **RESOLVED** | Principal Architect | Verified live in VM; full `odoo:18.0` + `pgvector/pgvector:pg16` + `redis:7-alpine` stack booted & verified. |
| **B-03** | Unresolved business rules (`OQ-01`–`OQ-05`: Q2C opt-in, ABC/OM expertise-vs-solution rule, revenue source, prospection ownership) | Medium | Tony Walteur | Documented in `OPEN_QUESTIONS.md`; pluggable/opt-in boundaries implemented cleanly so zero functionality is lost. |
| **B-04** | Production Traffic Cutover Authorization | Gate | User / Release Mgr | Production traffic remains untouched; execute `MIGRATION_AND_CUTOVER_PLAN.md` only after explicit sign-off. |

---

## 5. Final Verification & Test Evidence Summary

| Suite | Target | Status | Exact Verified Result |
| --- | --- | --- | --- |
| Phase 1 Independent Discovery Audit | All 12 docs in `docs/reverse-engineering/` | **PASSED** | Agent 8 verified `156/156` models, `72/72` enums, `541/541` routes, `34/34` MCP tools, `49/49` workers, `66/66` features, `0` secret leaks |
| Phase 3 Polyglot Benchmarks | Rust vs Node & Go vs Node | **PASSED** | Rust `5.39×` evidence / `7.86×` crypto / `-94.9%` RAM; Go `2.59×` ingress / `3.43×` MCP / `4.58×` webhook fan-out / `-77.3%` RAM |
| Rust `polo-engine` | `cargo test` + `clippy -D warnings` + `--release` | **PASSED** | **46/46 passed**, `0` warnings, `4.2 MB` binary |
| Go `polo-gateway` | `go vet` + `go test -race -count=1 ./...` | **PASSED** | **10/10 packages, 33/33 passed**, `0` races |
| Python `polo-ai` | `.venv/bin/pytest -v` | **PASSED** | **39/39 passed**, `0` failed |
| React 18 SPA | `typecheck` + `vitest` + `vite build` | **PASSED** | **25/25 passed**, `0` TS errors, prod bundle clean |
| Migration CLI | `.venv/bin/pytest -v` | **PASSED** | **10/10 passed**, Path-A ORM + Path-B PG sidecar verified |
| Live Odoo 18.0 CE Addons | All 9 `polo_*` addons (`--test-enable`) | **PASSED** | **44/44 passed**, `0` failed, `0` errors (`131` concrete models, `polo_audit_log_immutable_trg` live) |
| Live 6-Service E2E + Real DB Migration | `odoo-platform/tests/e2e_live_stack.py` | **PASSED** | **23/23 passed**, `0` failed (incl. live `polo_legacy` -> `polo_odoo` `--dry-run`, `--apply`×2, `--verify` at `0`-micro variance) |
| Phase 6 Independent QA & Security Audit | `VERIFICATION_REPORT.md` | **PASSED** | Round 1 `FAIL` (3 blockers) -> remediated -> Round 2 `PASS WITH FINDINGS` -> `#R1`–`#R3` closed & live-verified (**96.5/100**) |
