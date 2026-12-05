# Technical Debt & Architectural Risk Audit — BidStack 360° / Polo PreSales

> **Reverse-Engineered From Ground Truth:** Forensic audit of `/home/antigravity/mysticalsin/polo` (HEAD `0ddf0a5`), cross-checked against `docs/qa/known-issues.md`, `docs/refactor/file-size-debt.md`, `production-readiness/GAP_AUDIT_2026-06-28.md`, `production-readiness/UNKNOWN_ITEMS.md`, `walteur-kit/demo-feedback-status.md`, `MISTAKES.md` (3,345 lines / 464 entries), `SPEC.md`, and `docs/ARCHITECTURE.md`.
> **Objective:** Quantify concrete liabilities across dead code, duplicated domains, package bloat, test gaps, performance bottlenecks, security/tenancy risks, config/doc drift, and map clear elimination opportunities for the **Odoo + Python / Go / Rust** rebuild.

---

## 1. Executive Risk Summary

The codebase exhibits classic **hyper-velocity AI/wave-driven sprawl**: 156 Prisma models, 541 explicit API handlers, 49 active BullMQ workers crammed into 1 Node.js process, 9,393 lines of hand-written CSS, 95 TS/TSX files violating the repo's own 400-line cap, and ~20,000+ lines of custom deploy-evidence scripts built to compensate for missing cloud automation. While core bid/presales engineering (especially the recent propose-only `BidFact` ledger, `table-kit`, and PII encryption middleware) is solid, the surrounding platform carries severe structural duplication, dead surfaces, and operational fragility.

| Severity | Count of Debt Themes | Top Representative Findings |
| :--- | :---: | :--- |
| **P0 — Critical / Blocker** | **5** | Zero PostgreSQL RLS (168 raw SQL calls manually scoped); PII backfill never executed on live DB + `User.email` & 4 comms models plaintext; `ERP_ENABLED` single global Odoo client leaks cross-tenant if enabled; Single-process 49-worker Node monolith + Chromium-in-API OOM/CPU hazard; No verified production backups / unvalidated Azure Bicep draft |
| **P1 — High** | **8** | 2 completely unregistered route modules (`track.ts`, `zapier.ts`) + 7 dead API services + dead `@bidstack/integrations` package; 4 overlapping Company/Account models & route trees; Dual Presence stacks with live WS wire-stripping bug; All 3 SDKs (Go/Python/Ruby) drifted against nonexistent `/deals` & pagination contracts; Nginx missing WS `Upgrade` headers + 30s SSE kill + `docker-compose.yml` `80:80` vs `8080` port bug; `PublicBookingPage` rendered inside `AppShell`; 95 TS/TSX files > 400 LOC after BS-R1 claimed "COMPLETE"; Customer Success (6 tables + 5 queues) completely headless (0 UI) |
| **P2 — Medium** | **7** | Massive unused dependencies (`apps/api` carrying worker PDF/OCR parsers; `expo-server-sdk` unused); 43/55 top-level web pages & 68/151 API route files lack unit tests + flaky full API suite; 73 sequential Prisma-inside-`for`-loop sites; Half-migrated frontend (3 table systems, `Sheet` on 1 page, `nuqs` on 4 surfaces, triple-nested `<PageTransition>`); 31 dead `.env.example` vars & ~197 undocumented code/script env vars; 61 non-seed hardcoded Mantu references; Severe doc-vs-code drift (`SPEC.md`, `ARCHITECTURE.md`) |
| **P3 — Low / Hygiene** | **4** | Duplicate RBAC role `'Read-only'` vs `'Read-Only'`; Orphaned 660-LOC `AgentProviderCredentialsCard.tsx` & `WorkspaceSection.original.tsx`; Non-buildable `apps/docs/` shell; ~11+ MB of committed QA screenshots/artifacts (`.tmp-screens/`, `.audit-screens/`, `.swarm_state/`, `_relay/`, `scratch_img/`, `packages/db/tmp_check.sql`) |

---

## 2. Dead Code, Unregistered Routes, Orphaned Files & Repo Clutter

Every item below was verified via full-repository cross-reference (zero live callers/imports outside tests):

| Artifact | Location | Size / Scope | Verified Ground Truth |
| :--- | :--- | :--- | :--- |
| **Email Open/Click Tracking Routes** | `apps/api/src/routes/track.ts` | 157 LOC, 2 endpoints | `createTrackRoutes` is **never imported or registered** in `server.ts` or `server.routes.ts`. `GET /track/email/open/:token` and `/click/:token` return 404. No worker consumes `track-open` jobs. |
| **Zapier API Routes** | `apps/api/src/routes/integrations/zapier.ts` | 5 endpoints + 4 Prisma models | **Never imported or registered** in `server.routes.ts`. `integrations/zapier-app/` and Prisma `ZapierApp`/`Trigger`/`Action`/`Subscription` tables are dead end-to-end. |
| **7 Orphaned API Services** | `apps/api/src/services/{calls/analysis,cs/churn-detection,microsoft-graph,slack,territories/lead-routing,territories/territories,yjs-merge}.service.ts` | 7 files | **Zero imports** anywhere in `apps/` or `packages/`. Several (`analysis`, `churn-detection`, `yjs-merge`) were copy-pasted into `apps/worker/src/` and abandoned in `apps/api`. |
| **Dead Workspace Package** | `packages/integrations/` (`@bidstack/integrations`) | `OdooPlugin`, `SalesforcePlugin`, `MicrosoftPlugin` | **Zero imports** anywhere in `apps/` or `packages/`. Only referenced in `apps/worker/Dockerfile:27` `COPY`. |
| **Orphaned Frontend Component** | `apps/web/src/pages/integrations/AgentProviderCredentialsCard.tsx` | **660 LOC** | Exported component with **zero imports** anywhere in `apps/web/src/`. |
| **Stray Backup File** | `apps/web/src/components/settings/WorkspaceSection.original.tsx` | 3.1 KB | Old `.original.tsx` backup committed beside `WorkspaceSection.tsx`; zero imports. |
| **Unused Root Nginx Config** | `nginx.conf` (repo root) | 25 LOC (port 80) | `Dockerfile:135` copies `apps/web/nginx.conf` (port 8080); root `nginx.conf` is dead. |
| **Dead Compose Volume Mount** | `docker-compose.yml:81` | `./apps/api/src:/app/apps/api/src:ro` | Mounted into production compiled `api` target (`CMD ["node", "dist/main.js"]`) — never read at runtime. |
| **Non-Buildable Docs App** | `apps/docs/` | 7 `.md` files + 1 `.mjs` script | Missing `package.json`, Astro/Starlight config, and build scripts. Cannot be built or served. |
| **Committed Scratch / QA Clutter** | `.tmp-screens/` (9.8 MB PNGs), `.audit-screens/`, `.swarm_state/` (1.1 MB Lighthouse JSONs), `_relay/`, `scratch_img/` (own `package-lock.json`!), `packages/db/{tmp_check.sql,migration.sql,scripts/deleteNotes.cjs}` | > 11 MB | Temporary agent/QA artifacts checked directly into Git. |

---

## 3. Duplicate & Overlapping Domain Implementations

1. **Four Overlapping Account / Company Surfaces**:
   - `apps/api/src/routes/companies.ts`: CRUD on `Company` keyed by UUID `id`.
   - `apps/api/src/routes/accounts.ts`: Key Accounts (`Company.tier === 'key'`) & Top-10 (`Company.topAccountRank`).
   - `apps/api/src/routes/kam-accounts.ts`: KAM Key Accounts using a **different discriminator** (`Company.kamStatus !== 'identified'`).
   - `apps/api/src/routes/crm/companies.ts` (778 LOC): Operates on `CompanyEnrichment` + `CompanyFieldOverride` + Tech Stack keyed by normalized string `companyKey` instead of `Company.id`!
   - Meanwhile `Opportunity.customer`, `Note.accountId`, and `FileAttachment.accountId` remain un-FK'd free-text strings.
2. **Dual Presence Architectures (One Actively Broken)**:
   - DB-backed polling (`UserPresence` + `GET/POST /api/v1/presence`, 15s poll in `usePresence.ts`).
   - Redis/WS stack (`plugins/realtime.ts` + `routes/realtime.ts`): entity route `/presence/entity/:type/:id` has **zero frontend consumers**; org route `/presence/org` is polled by `useOrgPresence()` (`hooks/useUsers.ts`), yet `plugins/realtime.ts:135` hardcodes `name: ''` AND has a live Zod serialization mismatch (`{ userId, presence: unknown }` vs flat object) silently stripping all fields except `userId` (`usePresence.ts:1-19`).
3. **Duplicate Microsoft Integration Routes**:
   - `apps/api/src/routes/microsoft.ts` (126 LOC, registered at `server.routes.ts:242`) is explicitly a placeholder (`Email/Calendar connect/disconnect are placeholders`), even though `apps/api/src/routes/integrations/microsoft-mail.ts` (`server.routes.ts:271`) ships the real Microsoft Graph OAuth flow.
4. **Legacy vs. Custom Analytics Reports**:
   - Static `apps/api/src/routes/reports.ts` (`/reports/{pipeline,leads,service-desk,tasks}`) coexists on the same `/reports/*` prefix with dynamic `apps/api/src/routes/analytics-reports.ts` (`/reports/:id`), relying on Fastify radix-tree static-route precedence.
5. **Duplicate & Overlapping RBAC Roles**:
   - `packages/db/src/seed.rbac.ts` seeds **14 roles** including a **case-duplicate pair**: `'Read-only'` (line 247) AND `'Read-Only'` (Wave 4 section), plus overlapping pairs (`Sales` vs `Account Executive`, `Manager` vs `Sales Manager`) and a vestigial `Finance` role kept after quote-to-cash removal.
6. **Three Frontend Table Systems & Incomplete Design-System Migration**:
   - New `components/table-kit/*` + `nuqs` (used on `ProposalsPage`, `ReferencesPage`, `BidNoBidPage`, `ComplianceMatrix`) coexists with legacy `components/ui/Table.tsx`, `components/ui/SpotlightTable.tsx`, and raw `useSearchParams`.
   - URL-bound `<Sheet>` (`useSheetParam`) is used on **1 page only (`ProposalsPage`)**.
   - Settings tabs (`Integrations`, `Webhooks`, `Audit log`, `RFP Analytics`, `Roles`) duplicate standalone routes (`/integrations`, `/webhooks`, `/audit-log`, `/admin/rfp`, `/roles`).
   - `<PageTransition>` is **triple-nested** (`App.tsx:80` → `AppRoutes.tsx:80` → `BidRoutes.tsx:43`).
7. **Three Product Architectures & Brand Identity Split**:
   - Preserved `packages/twenty-bidstack/` (excluded Twenty CRM overlay) vs. standalone Node/Prisma CRM vs. opt-in Odoo MCP proxy (`packages/odoo-mcp-client/`).
   - Naming fragmented across **Polo PreSales** (UI sidebar, Chrome extension, OpenAPI description), **BidStack 360°** (`SPEC.md`, `AGENTS.md`, `@bidstack/*` packages, Docker user `bidstack`, `bidstack-locale` cookie), **BIDCRM** (`AGENTS.md` layout, comments), and **Mantu** (hardcoded vendor/tenant).

---

## 4. Unused Dependencies, Container & Bundle Bloat

| Package / Image | Verified Bloat / Unused Dependency | Impact |
| :--- | :--- | :--- |
| `apps/api/package.json` | **`pdf-parse`, `mammoth`, `node-pptx-parser`, `word-extractor`, `simple-statistics`** (used only in `apps/worker`), plus **`@opentelemetry/core`, `lib0`** (0 source imports) | Bloats API image & supply-chain CVE surface with heavy document parsers API never imports. |
| `apps/worker/package.json` | **`expo-server-sdk`** (0 imports — native push unimplemented), **`@sentry/profiling-node`** (only imported in `apps/api/src/instrument.ts`), **`lib0`** (0 imports) | Dead dependencies & native profiling binary overhead. |
| `apps/web/package.json` | **`@sentry/browser`** (uses `@sentry/react`), **`@tiptap/core`** (no direct import); `recharts` pulls **`@reduxjs/toolkit`, `react-redux`, `redux`, `immer`** (contradicting `AGENTS.md` "No Redux"); `react-simple-maps` vs `victory-vendor` pulls **dual `d3@2.x` + `d3@3.x` copies** | Forces a fragile 60-line version-pinned `manualChunks` block in `apps/web/vite.config.ts:172-240` to avoid Rollup circular chunk runtime crashes (`vendor → charts → vendor`). |
| `Dockerfile` (`api` target) | Installs Alpine **`chromium`**, `freetype`, `harfbuzz`, `nss`, `ttf-freefont` inside the Fastify API container (`Dockerfile:99`) | Massive image size; spawning headless Chromium inside a 512 MB API pod risks OOM kills during PDF renders. |
| `Dockerfile` (`worker` target) | Installs **`ocrmypdf`, `tesseract-ocr`, `ghostscript`, `qpdf`, `python3`, `py3-pip`** AND copies the **entire unpruned `worker-builder` `/app` workspace** (`COPY --from=worker-builder /app ./`, line 166) | Ships full `devDependencies`, TypeScript sources, and test fixtures into the production worker container. |

---

## 5. Test Coverage Gaps, Flakiness & Broken Contracts

Total repository test count is **423 test files** (`apps/web`: 178 incl. 55 Playwright E2E specs; `apps/api`: 146; `apps/worker`: 53; `packages/shared`: 21; `apps/mcp-server`: 9; `packages/db`: 8; others: 8), yet major structural blind spots remain:

1. **Frontend Unit Test Gap**: Only **12 of 55 top-level pages (21.8%)** have unit tests; **43 top-level pages** — including `OpportunityDetailPage`, `PipelinePage`, `BidNoBidPage`, `ProposalsPage`, `RfpPipelinePage`, `PublicSignPage`, `PublicBookingPage`, `CalendarPage`, `CallsPage`, `WorkflowsPage`, `AnalyticsDashboardPage`, `ReportBuilderPage`, `AuditLogPage`, `RolesPage`, `IntegrationsPage`, `IntakePage`, `AccountsPage`, `CompaniesPage`, `ContactsPage`, `LeadsPage`, `TasksPage`, `ServiceDeskPage`, `SerumMissionControlPage` — have **zero unit tests**.
2. **Backend Route & Worker Test Gaps**: **68 of 151 non-test API route files** lack matching unit test files (notably `ai-assistant.ts`, `custom-fields.ts`, `custom-objects.{defs,records}.routes.ts`, `document-templates.ts`, `signatures.ts`, `public-sign.ts`, `calls.{read,write}.routes.ts`, `bookings*.ts`, `email-templates.ts`, `gmail.ts`, `microsoft-mail.ts`, `slack.ts`, `workflows.ts`, `competitors.ts`, `sales-toolkits.ts`, `monitoring.ts`, `lead-rot.ts`, `rfp-pipeline-stream.ts`).
3. **Zero-Test Packages & Apps**: **0 tests** in `packages/sdk-go`, `apps/chrome-extension`, `apps/docs`, `packages/integrations`, `packages/eslint-rules`, and `packages/twenty-bidstack`.
4. **Dead Coverage Thresholds & Flaky Full Suite**:
   - `GAP_AUDIT_2026-06-28.md` §4 confirms Vitest coverage thresholds are dead config (`vitest run` executed without `--coverage`).
   - `MISTAKES.md` (2026-06-27) logs that the full `apps/api` Vitest suite is **intermittently flaky** due to cross-file env/global leakage and default hook timeouts on full-server DB tests; 10× consecutive green CI proof has never been captured (`UNKNOWN_ITEMS.md`).
5. **Broken Polyglot SDK Contracts**:
   - All 3 SDKs (`packages/sdk-go`, `packages/sdk-python`, `packages/sdk-ruby`) expose a `Deals` resource calling `/deals` (**404 — API uses `/opportunities`**) and pass `?page=&perPage=` expecting `{ data, meta }` when the live API uses cursor pagination `?cursor=&limit=` returning `{ items, nextCursor }`.

---

## 6. Incomplete, Stubbed, Backend-Only & Half-Wired Features

| Category | Verified Code Evidence |
| :--- | :--- |
| **Backend-Only (0 Frontend UI)** | **Customer Success Suite** (`routes/cs.ts`, 5 worker queues in `queues/cs.ts`, 6 Prisma models `Subscription`/`RenewalOpportunity`/`HealthScore`/`NpsSurvey`/`ChurnSignal`/`ExpansionOpportunity` — **0 hits in `apps/web/src/`**); **GDPR Art. 17 Erasure** (`routes/erasure.ts` — 0 UI hits); **Sillage Account Signals** (`routes/sillage-signals.ts` — 0 UI hits). |
| **Stubbed / Rule-Based Placeholders** | `POST /opportunities/:id/brief` (`opportunities.transitions.ts` stub); `POST /tags/suggest` (`tags.ts:289` keyword stub); `POST /lead-rot/:id/recover` (`lead-rot.ts:117` rule stub); `services/project-reference.service.ts` (`TODO(Spotlight Ref)` ingestion stub); `routes/sillage-signals.ts` (`env.ts:206` placeholder); `lib/infosearch-client.ts` (sample data fallback, `TODO(InfoSearch)`); `services/ai-assistant.{email,deals,contacts}.service.ts` (heuristic stubs); `apps/mcp-server/src/tools/crm-tools.ts:36,329` (synthesizes `AiInsight` in memory and skips `CompanyEnrichment` search with stale "model is pending" comments!). |
| **Unimplemented Push Stack** | Web Push (`web-push` package absent; `VAPID_*` env vars dead) and Mobile Native Push (`NativePushToken` table + `expo-server-sdk` dep have 0 routes and 0 code imports). |
| **Half-Wired UI Flows** | `App.tsx:40` renders `/book/:slug` and `/sso-callback` inside `AppShell`; `/custom-objects/:id` binds wrong route param (`:id` vs `:objectKey/:recordId`); `/custom-objects/new` uses `RequireAuth` instead of `RequireAdmin`; `PipelinePage` hard-caps at 50 deals; `LeadKanbanView` is unrouted; `CalendarPage` cannot edit/delete events; scheduled report config is display-only; report "Run" button result surfacing incomplete (`GAP_AUDIT_2026-06-28.md` §4). |
| **Product-Blocked Decisions** | `walteur-kit/demo-feedback-status.md` lists 6 unresolved business blocks: revenue data source (`SHOW_REVENUE_BLOCK`), expertise-vs-solution OM rule (blocks ABC/OM API pull), global consultant sector data (~50% wrong outside FR), SAR-review PPT standardization, prospection capture ownership (DOS vs in-tool), and Mantu Group Data+AI+Security validation gate. |

---

## 7. File-Size Debt Regression & `MISTAKES.md` Systemic Patterns

Despite `docs/refactor/file-size-debt.md` declaring **BS-R1 "COMPLETE"** on 2026-05-28, file-size debt has massively regressed past `AGENTS.md`'s 400-line cap:
- **95 non-test TS/TSX files exceed 400 LOC**; **14 exceed 700 LOC**.
- **Top Monolith Offenders**:
  1. `scripts/verify-deploy-evidence.mjs` — **7,707 LOC** (+ `run-deploy-evidence-bundle.mjs` 2,561 LOC + 14 other evidence scripts totaling **~20,000+ LOC** of custom release-ceremony code).
  2. `apps/web/src/index.css` — **6,056 LOC** + `apps/web/src/styles/cockpit.css` — **3,337 LOC** (**9,393 LOC** of hand-written CSS directly contradicting `AGENTS.md`: *"Tailwind utility-first"*).
  3. `packages/db/prisma/schema.prisma` — **5,546 LOC** (156 models, 72 enums, 83 migrations in one monolithic schema).
  4. `apps/web/src/components/cockpit/TechStackCard.tsx` — **3,495 LOC** (single React component!).
  5. `apps/web/src/components/settings/SerumControlPlaneSection.tsx` — **2,271 LOC** & `apps/api/src/routes/serum.ts` — **2,260 LOC** & `packages/db/src/serum-runtime-policy.ts` — **1,577 LOC** (**6,108 LOC** for SERUM alone).
  6. `apps/worker/src/queues/company-enrich-apollo.ts` — **1,517 LOC**; `apps/web/src/components/account-intel/ContractAgreementsCard.tsx` — **880 LOC**; `apps/worker/src/queues/migration.ts` — **782 LOC**; `apps/api/src/routes/crm/companies.ts` — **778 LOC**; `apps/api/src/routes/crews.ts` — **762 LOC**; `apps/web/src/pages/PublicSignPage.tsx` — **760 LOC**.

**Systemic Themes in `MISTAKES.md` (3,345 lines, 358 KB, 464 headings):**
1. **Multi-tenant & PII Security Regressions**: Bulk `createMany` bypassing PII middleware, `soft-delete` middleware breaking `upsert`-revival and GDPR re-erasure, cross-tenant IDORs missed by author tests, raw OAuth tokens passed on queue payloads.
2. **Nginx / Docker / Deployment Drift**: Edge cache locations shadowing security headers, MCP port mismatch, compose omitting encryption keys, stale React Query localStorage cache serving phantom IDs.
3. **AI-Swarm Process Entropy**: Parallel fixer agents inventing unrequested features outside scope, reverting unrelated approved WIP, blindly running `sed -i` across CI files, stale `@bidstack/shared` dist builds, and wall-clock-pinned test fixtures rotting into failures.

---

## 8. Performance, Concurrency & Infrastructure Bottlenecks

1. **Single-Process Node.js Worker Bottleneck (`apps/worker/src/main.ts`)**: **49 active BullMQ workers** share **1 Node.js event loop**, **1 `IORedis` connection**, and a **512 MB memory limit** in `docker-compose.prod.yml` (`2Gi` in Bicep draft). CPU/memory-intensive workloads (PDF parsing, `ocrmypdf`/`tesseract`/`ghostscript` subprocesses, pure-JS `simple-statistics` ML training, vector embedding batches, CSV migrations, multi-agent LLM crews) contend with latency-sensitive webhooks, SMS, calendar sync, and deadline alerts.
2. **Chromium Inside Fastify API (`Dockerfile:99`)**: Spawning headless Chromium inside `apps/api` (512 MB limit) for Document Template & Signed PDF rendering couples heavy browser rendering to synchronous API availability.
3. **Sequential DB Queries Inside Loops**: Automated scan found **73 sites** with `await prisma.*` inside `for` loops across API routes/services (e.g., `opportunities.ts:446`, `rfp-pipeline.ts:574`, `kam-drafts.ts:211,228`, `custom-fields.ts:334`, `accounts.ts:372`, `yjs-persistence.service.ts:95,133`), creating N+1 latency amplification under load.
4. **Nginx & Cross-Origin Realtime Breakages**:
   - `apps/web/nginx.conf` omits `proxy_set_header Upgrade $http_upgrade; proxy_set_header Connection "upgrade";` on `/api`, breaking `/api/realtime` and `/api/yjs-sync` behind Nginx; `proxy_read_timeout 30s` kills SSE streams (`/rfp/:orchestrationId/stream`).
   - `docker-compose.yml:94` maps `80:80` while `apps/web/nginx.conf` listens on `8080`.
   - `apps/web/src/lib/yjs-client.ts:123` hardcodes `window.location.host` instead of `VITE_API_URL`, breaking Yjs in cross-origin deploys.
5. **Unproven Production Load & Scale**: k6 tests (`baseline.js`, `spike.js`, `soak.js`) have never been run against staging; no read replica (`DATABASE_URL_REPLICA` in `.env.example` is dead config).

---

## 9. Security, Multi-Tenancy & Privacy Gaps

1. **No Database-Level Tenant Isolation (Zero RLS)**: **0 `CREATE POLICY` statements** across 83 Prisma migrations; **162 raw SQL calls** (`$queryRaw`/`$executeRaw`) across **62 files** manually carry `orgId`. Only an opt-in Prisma broad-op guard (`BIDSTACK_TENANT_SCOPE_GUARD`) exists (`GAP_AUDIT_2026-06-28.md` §3).
2. **Unproven PII-at-Rest Backfill & Coverage Gaps**:
   - `scripts/encrypt-existing-pii.ts` and `scripts/encrypt-webhook-secrets.ts` have never been executed on a live release DB.
   - `User.email` + **4 models (`SmsMessage`, `SmsConsent`, `ActivityAttendee`, `CalendarEvent`) + `KamSession` transcripts** remain plaintext outside `PII_MAP`.
3. **Global-Only ERP Multi-Tenant Leak Risk**: `apps/api/src/routes/erp-integration.ts:6-12` instantiates one process-global `ErpMcpClient`. Enabling `ERP_ENABLED=true` on any multi-tenant instance exposes one Odoo backend across all orgs.
4. **Unverified Production Backups & Cloud Posture**: Zero automated `pg_dump`/cron backup jobs in `infra/`, `scripts/`, or `.github/`; `infra/azure/main.bicep` (958 LOC) has never been `what-if`'d; live IAM/TDE/TLS/restore RTO/RPO remain **UNKNOWN**.

---

## 10. Hardcoded Business Rules, Env Var Drift & Documentation Contradictions

### 10.1 Hardcoded Tenant & Business Rules
- **61 non-seed Mantu references** across backend & frontend: `STUB_CLERK_ORG = 'org_seed_mantu'` (`auth.ts:42`, `webhooks.ts:244`), hardcoded `mantuacademy.360learning.com` (`lms-360learning.ts:53`), `domain === 'mantu.com' ? 9900 : 7200` confidence boost (`apps/mcp-server/src/tools/crm-tools.ts:190`), OpenAPI `bidstack.mantu.com` / `platform@mantu.com` (`plugins/openapi.ts:37-96`), and UI brand `Mantu · Bid & presales` (`Sidebar.tsx:101`).
- Hardcoded 23-model ERP allowlist (`erp-integration.ts:75-99`) and hardcoded `TOP_ACCOUNTS_MAX` / 50-deal pipeline board cap.

### 10.2 Environment Variable Drift (`.env.example` vs. Code)
- `.env.example` declares **331** vars; code references **423** vars.
- **31 truly unreferenced dead vars** in `.env.example`: `DATABASE_URL_REPLICA`, `MAX_REPLICA_LAG_SECONDS`, `DD_API_KEY`, `DD_PROFILING_ENABLED`, `DD_VERSION`, `BACKUP_ENCRYPT_KEY`, `BACKUP_PARALLELISM`, `BACKUP_S3_*`, `DRILL_SLACK_WEBHOOK`, `ECB_RATES_URL`, `GOOGLE_OAUTH_*`, `NOTIFICATION_FROM_EMAIL`, `ODOO_LOCALE`, `ODOO_MCP_ENABLE_METHOD_CALLS`, `ODOO_YOLO`, `PORT_WEB`, `TECH_STACK_MCP_BUILTWITH_TOOL`, `TECH_STACK_MCP_WAPPALYZER_BEARER_TOKEN`, `VAPID_SUBJECT`, `VITE_DUST_ENABLED`, `VITE_VAPID_PUBLIC_KEY`.
- **~197 undocumented app/script/E2E vars in code**, including live production-relevant flags: `SHAREPOINT_ENABLED`, `SHAREPOINT_{TENANT_ID,CLIENT_ID,CLIENT_SECRET,SITE_ID,DRIVE_ID}`, `RFP_PROPOSE_FACTS`, `BRANDFETCH_LOGO_TOKEN`, `LOGO_DEV_TOKEN`, `DEMO_PROVISION_TIMEOUT_MS`, `SERUM_CONFIG_ENVIRONMENT`, `AI_AUDIT_RETENTION_{CRON,DAYS}`, `DOCUMENT_EXTRACT_{CONCURRENCY,RATE_MAX}`, `WORKER_SHUTDOWN_TIMEOUT_MS`, `VITE_AUTH_MODE`, `VITE_SSO_GOOGLE_{ENABLED,LABEL}`, `VITE_SSO_ALLOWED_EMAIL_DOMAINS`, plus ~140 `BIDSTACK_*` deploy-evidence variables.

### 10.3 Verified Documentation vs. Source Code Contradictions

| Document & Claim | Actual Verified Source Code Ground Truth |
| :--- | :--- |
| **`SPEC.md` §4 & `docs/refactor/file-size-debt.md`**: Ships `/api/sales/orders/*`, `/api/sales-dashboard/*`, `invoices.ts`, `rfp-nocobase.ts`, `sales-intelligence.service.ts` | **100% REMOVED** from codebase (`0` Prisma models, `0` routes, `0` pages). Only read-only `erp-integration.ts` (`ERP_ENABLED=false`) and `exchange-rates.ts` remain. |
| **`docs/ARCHITECTURE.md`**: "6 MCP tools per `mcp.tools.md`" | **`apps/mcp-server` registers 34 MCP tools** across 3 scopes (`read`, `write`, `kam`) using `@modelcontextprotocol/sdk` `^1.29.0` (only `packages/odoo-mcp-client` is hand-rolled JSON-RPC). |
| **`docs/ARCHITECTURE.md`**: "6 roles in `packages/shared/src/rbac/matrix.ts`" | `packages/shared/src/rbac/matrix.ts` **does not exist**. `packages/db/src/seed.rbac.ts` seeds **14 roles** (with duplicate `'Read-only'`/`'Read-Only'`) and **53 permissions**. |
| **`docs/ARCHITECTURE.md`**: "SAML 2.0 SSO via `passport-saml` at `/api/v1/auth/saml/login`" | **`0` occurrences** of `passport-saml` or `/auth/saml` in repo. SSO runs solely via Clerk (`SsoCallbackPage`). |
| **`docs/ARCHITECTURE.md`**: "WorkflowBuilderPage drag-and-drop via `@xyflow/react`" | **`0` occurrences** of `@xyflow/react`. `WorkflowsPage.tsx` is a plain CRUD list + `NewWorkflowDialog` form. |
| **`docs/ARCHITECTURE.md`**: "Web Push (VAPID) via `push_subscriptions`; `manifest.webmanifest`; tracking at `/integrations/email/track/:pixelId/open.gif`" | `web-push` is **not installed**; manifest is `manifest.json`; tracking lives in **unregistered dead file** `routes/track.ts` at `/track/email/open/:token`. |
| **`docs/refactor/file-size-debt.md`**: "Status: COMPLETE — backlog fully resolved" | **95 TS/TSX files > 400 LOC** and **14 > 700 LOC** (`TechStackCard.tsx` 3,495 LOC, `serum.ts` 2,260 LOC, `verify-deploy-evidence.mjs` 7,707 LOC). |
| **`AGENTS.md`**: "Tailwind utility-first", "No Redux" | **9,393 LOC** of hand-written CSS (`index.css` + `cockpit.css`); Redux Toolkit shipped transitively via Recharts (`@reduxjs/toolkit`). |

---

## 11. Strategic Opportunities for the Odoo + Python / Go / Rust Rebuild

This audit reveals why maintaining a 156-table custom TypeScript CRM monolith is unsustainable — roughly **60–65% of the codebase reinvents commodity ERP/CRM primitives** poorly while starving the genuinely differentiated **Bid & Pre-Sales Intelligence** core.

| Current Polo Layer | Current Liability | Target Rebuild Placement | Concrete Payoff |
| :--- | :--- | :--- | :--- |
| **Core CRM, Accounts, Contacts, Leads, Opportunities, Pipeline, Activities, Mail/Calendar Sync, Helpdesk, Documents, Custom Fields, Multi-Currency, Sales Orders/Quotes/Invoicing, RBAC & Record Rules** (~85 Prisma models, ~250 API routes, 4 overlapping Company trees) | 4 duplicate Company/Account models; un-FK'd `Opportunity.customer`; 0 DB RLS; broken MS/email/calendar edge cases; removed quote-to-cash | **Odoo Native Core (`crm`, `contacts`, `mail`, `calendar`, `helpdesk`, `sale`, `account`, `documents`, `ir.rule` multi-company)** | Eliminates ~55% of custom schema, routes, and sync bugs immediately; restores native quote-to-cash + PostgreSQL `ir.rule` row-level security + unified `res.partner` golden record + built-in chatter/activities/templates/PDF QWeb (kills Chromium-in-API!). |
| **RFP Automation Pipeline, Sandboxed OCR, Document Parsing, Compliance Matrix, Propose-Only `BidFact` Ledger, Bid/No-Bid + MemOS, Predictive ML, Multi-Agent Crews, AI Assistant, Competitor/Enrichment Intel** (`apps/worker` OCR/PDF/ML/LLM queues + `apps/api` AI routes) | Node.js spawning Python/Tesseract/Ghostscript subprocesses + pure-JS `simple-statistics` + 38 queues in 1 event loop | **Dedicated Python Service(s) (FastAPI + Celery/Temporal/Arq + native `pymupdf`/`ocrmypdf`/Docling + `pgvector` + `scikit-learn`/`xgboost` + LangGraph/MCP)** | Native Python ecosystem for PDF/OCR, embeddings, XGBoost, and multi-agent LLM orchestration without Node↔Python IPC hacks; independently autoscale GPU/CPU OCR & LLM workers from fast CRM traffic. |
| **High-Throughput API Gateway / BFF, WebSocket Presence & Yjs CRDT Sync, Outbound Webhook Delivery, Rate Limiting, SSE Streaming, MCP Gateway** (`apps/api` WS/webhooks + `apps/mcp-server` + `webhook-delivery`) | Broken dual Presence stack; Nginx WS/SSE timeouts; Node memory overhead across replicas; 6,108-LOC SERUM policy monolith | **Go or Rust Edge / Realtime / Worker Plane (e.g., Go Chi/Fiber or Rust Axum + `yrs` / Yjs CRDT + Redis Streams/NATS + native MCP server)** | Single-digit-MB static binaries, lock-free concurrency for thousands of WebSocket/SSE/Yjs rooms, rock-solid webhook fan-out with backpressure, and unified per-tenant MCP + SERUM policy enforcement. |
| **Frontend (`apps/web`)** | 9,393 LOC hand-written CSS; 3 table kits; 43/55 untested pages; triple `<PageTransition>`; 3,495-LOC `TechStackCard` | **Focused Pre-Sales Cockpit SPA (React/Vite + strict `table-kit` + `nuqs` + URL `<Sheet>` + Tailwind-only)** talking to Go/Rust BFF → Odoo + Python AI | Keep Polo's genuinely superior Bid/Pre-Sales UX (Bid/No-Bid Matrix, RFP Pipeline, Propose-Only `BidFact` Strip, KAM Cockpit, Account 360° Cockpit) while deleting commodity admin/CRM screens Odoo already provides. |
| **Dead & Over-Engineered Layers** | Unregistered `track.ts` & `zapier.ts`; headless Customer Success (0 UI); dead `@bidstack/integrations`; excluded `twenty-bidstack`; drifted SDKs; 20,000+ LOC custom deploy-evidence scripts; unvalidated Bicep | **Retire / Replace with Standard Cloud IaC & OpenAPI Codegen** | Delete ~30,000+ LOC of dead/ceremonial code; generate typed SDKs automatically from OpenAPI; replace 20k LOC custom evidence scripts with standard Terraform/Bicep + CI gates (Trivy/Checkov/k6). |
