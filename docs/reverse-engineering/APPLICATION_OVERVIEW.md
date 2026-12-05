# Application Overview — Polo PreSales (formerly BidStack 360° / BIDCRM)

> **Repository:** `mysticalsin/polo` (`/home/antigravity/mysticalsin/polo`, branch `demo`, 82 commits)  
> **Product Brand:** **Polo PreSales** (formerly **BidStack 360°**, working repo/package name `BIDCRM` / `@bidstack/*`)  
> **Vendor / Organization:** Mantu  
> **Phase One Discovery Standard:** Every statement below is grounded in direct inspection of the actual codebase (`apps/`, `packages/`, `integrations/`, `infra/`). Where documentation (`SPEC.md`, `README.md`, `docs/ARCHITECTURE.md`) diverges from shipped code, the code wins and the drift is explicitly called out.

---

## 1. What the Application Actually Is (Plain-English Explanation for a New Engineer)

**Polo PreSales** is an enterprise **Intelligent Bid, Pre-Sales & Key Account Management (KAM) Operating System** built for Mantu (a global consulting and engineering group).

Although it grew out of a CRM prototype (with legacy references to "BidStack 360° CRM" and a frozen Twenty CRM overlay in `packages/twenty-bidstack/`), **it is explicitly NOT a Quote-to-Cash or billing CRM**. In June 2026 (migration `20260612001000_remove_quote_to_cash_and_rfp_agents`), all 13 Quote-to-Cash tables (Quotes, Sales Orders, Products, Invoices, Stripe billing) were deliberately deleted from the application so that transactional Opportunity Management / invoicing stays in external corporate systems (**ABC / OM** and optionally **Odoo ERP**), while Polo focuses on **everything required to qualify, intelligence-enrich, decide, write, review, govern, and win complex B2B consulting bids and key accounts**:

1. **Account 360° & Pre-Sales Intelligence Cockpit:** Aggregates internal CRM/account data (opportunities, contacts, decision units, contracts/MSAs with OCR-extracted rate cards, comitology/governance meetings, cross-sell whitespace matrix, Spotlight project references, FTE sector volumetrics) alongside **clearly provenance-badged external intelligence** (Apollo.io, Seamless.AI, BuiltWith/Wappalyzer tech-stack MCP, Sillage buying signals, GDELT/Google News, Wikidata/Wikipedia/SEC/USAspending, and automated competitor research). The UI explicitly enforces *"le vrai du faux"* — visually distinguishing verified internal Mantu facts from external open-web signals.
2. **Bid / No-Bid Qualification & MemOS Calibration:** A 10-criteria weighted Bid/No-Bid decision matrix backed by **MemOS** (`packages/memos/`) — a 3-tier PostgreSQL memory store (L1 immutable traces, L2 crystallized policy rules, L3 expiring world-model facts) — plus ML predictive deal/lead scoring (logistic regression + optional Python XGBoost trainer) and org-wide Win/Loss reason pattern flagging.
3. **End-to-End RFP Automation Engine & Propose-Only `BidFact` Ledger:** Bid managers drop an RFP package (PDF/DOCX/PPTX/XLSX) into a **Bid Workspace**. A 10-queue BullMQ pipeline extracts text (sandboxed worker threads + OmniParse / local `ocrmypdf` + `tesseract`), extracts requirements, embeds requirements & past project references into PostgreSQL `pgvector` (`vector(1024)` via Cohere `embed-multilingual-v3.0`), matches references/success stories, populates the Compliance Matrix, drafts proposal sections, runs legal/risk scans, compiles the proposal, executes QA review, and pauses at a mandatory **human approval gate** — streaming live progress over SSE. In Round 2 (ADR-0003 / ADR-0004), the compliance agent shifts to a **propose-only** model writing immutable `BidFact(PROPOSED)` claims scored by deterministic noisy-OR evidence arithmetic (`CEILING=0.99`, `CONTRADICTED=0.45`, `VERIFIED>=0.85`, `PROBABLE>=0.55`, `POSSIBLE>=0.30`) with SHA-256 normalized dismissal deduplication and a human calibration flywheel (`BidFactDecision`).
4. **Key Account Management (KAM) Front Layer:** A complete operational loop for strategic accounts (`Company.kamStatus`): KAM consultants, workshop/call session transcript ingestion, AI-generated session drafts (`KamSessionDraft` — strictly human-gated before committing notes/tasks/initiatives), a 4-stage initiative funnel (`initiative → lead → opportunity | dropped`), atomic initiative-to-opportunity conversion with structured **ABC / OM handoff export payloads** (`KamHandoff`), and read-mirrored ABC prospection tracking (`KamProspection`).
5. **AI Agent Governance (`SERUM`) & Bidirectional Dust / MCP Ecosystem:**
   - **SERUM Control Plane** (`4,303+` LOC across DB policy engine, API, schemas, and Settings UI): Per-org, per-environment (`dev|staging|production`), versioned, approval-gated runtime policy controlling 8 surfaces (`agents`, `loops`, `model_router`, `tools`, `connectors`, `prompt_library`, `evals_quality_gates`, `dust_mcp_gateway`).
   - **Vendor-Independent LLM Layer:** Org-switchable across **5 direct LLM provider families** (`claude`, `openai`, `kimi`, `nvidia_nim`, `gemma`/Ollama) plus **Dust** workspace agents, with EU AI Act Art. 50 `AiInvocation` logging and 90-day automated retention purge.
   - **Bidirectional Dust + MCP Server (`apps/mcp-server`):** Exposes **34 MCP tools** (`19` core/legacy dotted, `7` canonical `crm_*`, `8` `kam_*`) over Streamable HTTP + legacy SSE with 3 non-hierarchical scopes (`read`, `write`, `kam`), dual Redis rate limits (`60/min`, `600/hr`), and SERUM enforcement — while outbound workers poll Dust data sources and consume HMAC-signed Dust webhooks.
6. **Full Operational CRM & Omnichannel Collaboration Layer:** Standard entities (`Company`, `Contact`, `Lead`, `Opportunity`, `Task`, `Note`, `Activity`, `CustomField`, `CustomObject`, `Tag`, `Territory`, `PipelineStage`, `SavedView`, `Duplicate`), omnichannel communications (Gmail & MS Graph Mail OAuth, Google & MS Calendar 2-way sync, public booking `/book/:slug`, Twilio SMS with TCPA consent & spend caps, Zoom/Teams/Twilio Voice call recording + Deepgram Nova-3 transcription + Claude analysis, Slack OAuth/Events/slash commands), HTML-to-PDF document templates + internal/DocuSign e-signatures (`/sign/:token`), rule-based Workflow Engine, custom Analytics Report Builder + Team Workload + Forecasts, real-time Presence & Yjs CRDT collaborative editing, Service Desk cases, headless Customer Success engine (health/churn/NPS/renewals/expansion), CSV/Salesforce/HubSpot Data Migration, and GDPR Art. 17/20 compliance.

---

## 2. Scale & Verified Codebase Footprint

| Layer / Metric | Verified Ground-Truth Count | Primary Evidence |
| --- | :---: | --- |
| **Total Codebase** | ~365,800 LOC (`apps/` + `packages/`) | 7 apps, 11 packages, 2 integration apps, Azure Bicep IaC |
| **Database Schema** | **156 Prisma models**, **72 enums**, **83 migrations** | `packages/db/prisma/schema.prisma` (5,546 lines), Postgres 16 + `pgvector`, `pg_trgm`, `citext`, `pgcrypto` |
| **REST / WS / SSE API** | **541 explicit route handlers** (+ `/api/docs`), **153 registrations** | `apps/api/src/server.ts`, `server.routes.ts` (534 active, 7 orphaned, 2 WS, 1 SSE, 39 public) |
| **Frontend SPA** | **71 route declarations**, **55 top-level pages**, **132 page files** | `apps/web/src/App.tsx`, 14 Zustand stores, 16 Settings tabs, 7 i18n locales (incl. RTL `ar`) |
| **Async Workers** | **49 active BullMQ workers** across 36 `start*()` calls | `apps/worker/src/main.ts` (+ 6 orphaned queue configs in `packages/shared`) |
| **Inbound MCP Server** | **34 MCP tools** (`read` / `write` / `kam`) | `apps/mcp-server/src/tools/index.ts`, `@modelcontextprotocol/sdk` `^1.29.0` |
| **External Integrations** | **34 surfaces** (16 live, 11 partial/fragile, 7 stub/dead) | `docs/reverse-engineering/INTEGRATION_REGISTER.md` |
| **RBAC & Security** | **14 seeded system roles**, **53 active permissions** | `packages/db/src/seed.rbac.ts`, `apps/api/src/plugins/{auth,rbac}.ts` |
| **Features Inventoried** | **66 discrete features** across 11 domains | `docs/reverse-engineering/FEATURE_INVENTORY.md` |
| **Automated Tests** | **423 test files** (incl. 55 Playwright E2E specs) | Vitest (`api`, `worker`, `mcp-server`, `shared`, `web`) + Playwright |
| **Environment Vars** | **331** in `.env.example` / **423** referenced in code | `.env.example` vs `apps/` + `packages/` |

---

## 3. Primary Value Proposition & Business Problem Solved

| Problem in Traditional CRMs (Salesforce / Odoo / Twenty out-of-the-box) | How Polo PreSales Solves It |
| --- | --- |
| Generic CRMs track pipeline dollars but provide **no structured Bid/No-Bid intelligence**, letting consulting teams waste weeks bidding on unwinnable RFPs. | 10-criteria weighted Bid/No-Bid matrix, MemOS policy calibration, ML win probability, Decision Unit influence mapping, Competitor Radar, and Win/Loss pattern alerts. |
| **RFP responses are manual, ungrounded, and risky** — copy-pasting old decks without verifying citations or legal clauses. | 10-stage automated RFP pipeline: OCR extraction → requirement parsing → pgvector Spotlight Reference matching → propose-only `BidFact` compliance ledger with deterministic noisy-OR evidence scoring → section drafting → legal scan → QA → mandatory human approval. |
| **Account intelligence is fragmented** across ERP, SharePoint, LMS, call transcripts, contracts, and web tools, with no trust boundary between verified internal data and noisy third-party enrichment. | Unified Account 360° Cockpit with explicit per-field provenance badges (Internal vs External), MSA/rate-card OCR extraction, Cross-Sell whitespace matrix, Comitology tracker, and curated/SERUM-gated connectors. |
| **Enterprise AI agents either have dangerous blanket write access or can't act at all.** | SERUM versioned AI governance plane + scoped MCP (`read` / `write` / `kam`) + human-gated staging (`KamSessionDraft`, `BidFact(PROPOSED)`, `AiInsight(pending)`). |
| **KAM workflows fall through the cracks** between client workshops and corporate Opportunity Management (ABC/OM). | Dedicated KAM operating loop: workshop transcript ingestion → human-reviewed draft → 4-stage initiative kanban → transactional handoff export to ABC/OM. |

---

## 4. Users & User Personas

Derived from `packages/db/src/seed.rbac.ts` (14 seeded system roles), `docs/KAM-PLAN.md`, `docs/rfp-bm-operator-guide.md`, and `walteur-kit/demo-feedback-status.md`:

| Persona | Seeded System Role(s) | Primary Surfaces & Daily Jobs |
| --- | --- | --- |
| **Bid Manager (BM)** | `Bid Manager`, `Presales` | Runs Opportunity 360°, Bid/No-Bid scoring, RFP document upload, Bid Workspace, Compliance Matrix & `BidFact` review, Proposal Composer, Reference Spotlight search, Competitor Radar, Legal/QA approval gates. |
| **Key Account Manager (KAM)** | `Account Executive`, `Sales Manager`, `Manager` | Runs Account 360° Cockpit, KAM Cockpit (`Initiatives`, `Consultants`, `Sessions`, `Drafts`, `Handoffs` to ABC/OM, `Prospections`), Contract Agreements/Rate Cards, Governance Comitology, Cross-Sell whitespace. |
| **Business Manager / Sales Rep / SDR** | `Sales`, `SDR`, `Account Executive` | Lead capture & BANT qualification, pipeline Kanban, contacts/decision unit, tasks/activities, email/calendar/booking, calls, sales toolkits (360Learning/SharePoint). |
| **Executive / Practice Director** | `Executive`, `Director`, `Sales Manager` | Org Dashboard, Global Sales / Sector & FTE Volumetrics, Team Workload & Capacity, Forecasts, Win/Loss org-wide pattern review, Custom Analytics Dashboards, KAM Director Sponsor oversight. |
| **Customer Success Manager** *(backend-ready)* | `Customer Success` | Account health scores, churn alerts, quarterly NPS campaigns, renewal opportunity creation, expansion signals (API + worker live; UI not yet built). |
| **Marketing / Enablement** | `Marketing` | Email templates, Sales Toolkits, References library, Analytics/Reports, Leads & Campaigns. |
| **Platform / Security Administrator** | `Admin` | Settings Hub (16 tabs), RBAC roles & `UserGroup` country scoping, API keys, SERUM AI Governance Control Plane, LLM & Data Provider credentials, Audit Logs, CSV/HubSpot Migrations, GDPR Export/Erasure, Operational Monitoring. |
| **Read-Only / Auditor / External Agent** | `Viewer`, `Read-only` / `Read-Only`, `API / MCP Service Key` | Read-only pipeline/account review; Dust AI agents invoking 34 MCP tools under `read` / `write` / `kam` scopes. |

---

## 5. Data Ownership & System-of-Record Boundaries

| Data Domain | System of Record Today | Integration Direction | Notes for Odoo Rebuild |
| --- | --- | --- | --- |
| **Companies, Contacts, Leads, Opportunities, Tasks, Notes, Activities** | Polo PostgreSQL (`packages/db`) | Bidirectional via Dust/MCP; Inbound CSV/SF/HubSpot | **Primary Odoo CRM Migration Target** (`res.partner`, `crm.lead`, `mail.activity`, `mail.message`). |
| **Bid/No-Bid, Bid Workspace, RFP Orchestrations, Requirements, `BidFact`, Proposals, References, Competitors, Win/Loss** | Polo PostgreSQL (+ `pgvector` embeddings) | Outbound LLMs / Cohere / OmniParse; Inbound Dust/MCP | **Custom Odoo Addons** (`polo_bid_management`, `polo_rfp_engine`) + Python/Rust AI/OCR/vector compute services. |
| **KAM Initiatives, Sessions, Drafts, Handoffs, Consultants** | Polo PostgreSQL | Outbound JSON export to ABC/OM; Inbound Dust MCP (`kam` scope) | **Custom Odoo Addon** (`polo_kam`) extending `res.partner` & `crm.lead`. |
| **KAM Prospections** | **External: ABC** | Read-mirror in Polo (`kam_prospections`) with manual fallback | Keep read-mirror contract in `polo_kam`. |
| **Transactional Quotes / Sales Orders / Invoices** | **External: ABC/OM & Odoo ERP** (dropped from Polo in June 2026) | Read-only MCP proxy (`ERP_ENABLED=false` global v0.1) | **Native Odoo `sale` / `account`** available natively in the Odoo rebuild if re-enabled! |
| **Contracts (MSAs + Rate Cards), Comitology, Cross-Sell, Sector FTEs** | Polo PostgreSQL (+ OCR extraction) | File upload → OCR/LLM prefill | **Custom Odoo Addon** (`polo_account_intel`) linked to `res.partner`. |
| **Identity & Enterprise SSO** | **External: Clerk** (delegates MS Entra ID SAML 2.0) | Inbound JWT + Svix org/user webhooks | Migrate to Odoo native OAuth2/OIDC/SAML (Entra ID) or keep Clerk JWT verification at API Gateway. |
| **AI Governance (`SERUM`), MemOS, EU AI Act Audit** | Polo PostgreSQL | Enforced across API, Worker, MCP | Preserve in dedicated Odoo governance module + high-speed Go/Rust policy gateway cache. |
| **Emails, Calendar Events, Calls, SMS, E-Sign Envelopes** | **External Providers** (MS Graph, Gmail, Google Cal, Zoom, Teams, Twilio, DocuSign) mirrored in Polo DB | Bidirectional sync + webhooks | Leverage Odoo native `mail`, `calendar`, `appointment`, `sign`/DocuSign + hardened Go integration hub. |
| **Files, Call Recordings, GDPR Exports** | Local FS or **AWS S3** (presigned URLs) | Outbound S3 SDK | Odoo `ir.attachment` (filestore/S3) + external object store for large call recordings & exports. |

---

## 6. Business-Critical Operations & Success Criteria

1. **Zero Data Leakage Across Tenants & Access Groups:** Strict multi-tenant isolation (`orgId` → Odoo `company_id` + PostgreSQL/Odoo `ir.rule` record rules) and in-tenant country/group scoping (`UserGroup`).
2. **Human-in-the-Loop AI Integrity (ADR-0003 / ADR-0004):** AI agents NEVER silently overwrite canonical compliance rows, KAM initiatives, or CRM insights. Every compliance claim is scored with exact noisy-OR evidence arithmetic and lands `PROPOSED`; every KAM session draft lands `PENDING`; every SERUM policy change requires versioned approval before publish.
3. **End-to-End RFP Pipeline Reliability:** Uploading an RFP PDF/DOCX triggers OCR, requirement extraction, pgvector reference retrieval, compliance proposal, section drafting, legal scan, compilation, QA review, and approval gating with real-time progress streaming and crash recovery (reaper).
4. **34-Tool MCP Contract Continuity:** External Dust agents and IDE clients continue calling all 34 MCP tools (`opportunities.*`, `crm_*`, `kam_*`, etc.) with exact scope enforcement (`read`/`write`/`kam`), SERUM gating, and `60/min` + `600/hr` fail-closed rate limiting.
5. **Account 360° Provenance & Cockpit Speed:** Presales and KAM teams see all 21 configurable account blocks with clear Internal vs External source badges, shareable URL-bound filters, dense keyboard-accessible tables, inline record sheets, and WCAG 2.2 AA dark/light UX (`--brand-primary: #006b4f` light).
6. **Auditability & Compliance:** Immutable mutation audit trail, EU AI Act Art. 50 AI invocation logging & retention purge, PII field encryption (`AES-256-GCM` + HKDF + keyed HMAC search hashes), and GDPR Art. 17/20 subject erasure & tenant portability export.

---

## 7. Major Doc-vs-Code Realities Discovered in Phase One

Any engineering team reading only `README.md`, `SPEC.md`, or `docs/ARCHITECTURE.md` would build the wrong system. Verified discrepancies include:

- **Rebrand & Focus Shift:** Brand evolved from `BidStack 360°` (general CRM) → **`Polo PreSales`** (pre-sales & bid piloting OS); Quote-to-Cash (13 tables) was removed, though `README.md`/`SPEC.md` still list Sales Orders & Invoicing.
- **Scale Expansion (15× larger than `SPEC.md`):** 156 Prisma models (not 10), 540 API handlers (not ~20), 34 MCP tools (not 6), 49 BullMQ workers (not 2), 14 seeded RBAC roles / 53 permissions (not 6 roles in `matrix.ts`).
- **Vaporware Documented Features:** Resend email, Web Push VAPID, Datadog APM, `@xyflow/react` visual workflow builder, `passport-saml`, Azure Blob Storage, and SAM.gov/Companies House fetchers do **not** exist in runtime code.
- **Live Wiring & Security Bugs in Current Codebase (to be FIXED, not reproduced, in Odoo rebuild):**
  - 14 double-prefixed integration routes (`/api/v1/integrations/integrations/*`), 7 orphaned routes (`zapier.ts`, `track.ts`), `rewriteUrl` collision with WS/OpenAPI routes, missing `server.redis` decoration on migration routes, missing `approvalConfirmed` on `rfp-compliance-fill`, privilege escalation via `POST /api/v1/integrations/api-keys`, silent all-zero `APP_SECRET` fallback in `yjs-persistence.service.ts`, and `docker-compose.yml` port `80` vs Nginx `8080`.

---

## 8. Complete Phase One Blueprint Index

| Document | Scope |
| --- | --- |
| [`APPLICATION_OVERVIEW.md`](./APPLICATION_OVERVIEW.md) | Executive product overview, business purpose, personas, SoR boundaries (this document) |
| [`FEATURE_INVENTORY.md`](./FEATURE_INVENTORY.md) | All **66 features** across 11 domains × **13 mandatory attributes** |
| [`CURRENT_ARCHITECTURE.md`](./CURRENT_ARCHITECTURE.md) | End-to-end architecture diagrams, all 7 apps / 11 packages, 71 routes, 132 pages, 3 deployment topologies |
| [`INTEGRATION_REGISTER.md`](./INTEGRATION_REGISTER.md) | All **32 external/ecosystem integrations**, **34 MCP tools**, **49 active BullMQ workers**, **6 orphaned queues** |
| [`API_CATALOG.md`](./API_CATALOG.md) | All **540 explicit Fastify route handlers** + `/api/docs`, WS/SSE, public endpoints, contracts & anomalies |
| [`DATA_DICTIONARY.md`](./DATA_DICTIONARY.md) | All **156 Prisma models** across 14 domains + **72 enums**, indexes, JSONB payloads, PII & overlaps |
| [`BUSINESS_WORKFLOWS.md`](./BUSINESS_WORKFLOWS.md) | All **15 end-to-end 10-step workflows**, Mermaid diagrams, hardcoded state machines, formulas & SLAs |
| [`PERMISSIONS_AND_SECURITY.md`](./PERMISSIONS_AND_SECURITY.md) | All **7 auth paths**, **14-role × 53-permission matrix**, crypto primitives, SERUM, GDPR/AI Act & vulnerabilities |
| [`TECHNICAL_DEBT.md`](./TECHNICAL_DEBT.md) | Dead code, domain duplication, test/perf/infra debt, doc drift & Odoo/Python/Go/Rust opportunities |
| [`REBUILD_ACCEPTANCE_MATRIX.md`](./REBUILD_ACCEPTANCE_MATRIX.md) | Feature-by-feature parity requirements, verification criteria & disposition plan for the Odoo rebuild |
| [`OPEN_QUESTIONS.md`](./OPEN_QUESTIONS.md) | Unresolved product, security, integration & cutover assumptions requiring owner confirmation |
| [`PROJECT_BOARD.md`](./PROJECT_BOARD.md) | Live master task board tracking discovery, architecture, implementation, tests, blockers & parity gaps |
