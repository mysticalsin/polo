# Target Architecture — Polo PreSales on Odoo 18.0 Community Edition

> **Phase:** Phase Two — Target System Architecture & Polyglot Service Topology  
> **Target Platform:** **Odoo 18.0 Community Edition (LGPL-3)** + **PostgreSQL 16 (`pgvector`)** + **Redis 7** + **Go `polo-gateway`** + **Rust `polo-engine`** + **Python `polo-ai`** + **Focused React Pre-Sales Cockpit SPA**  
> **Workspace Isolation:** All new target platform code lives strictly under `odoo-platform/` and architecture docs under `docs/odoo-architecture/`. Legacy `apps/`, `packages/`, `integrations/`, `infra/`, and `docs/reverse-engineering/` remain 100% untouched.  
> **Baseline Verification:** Grounded directly in Phase One reverse-engineering deliverables (`156` Prisma models, `72` enums, `541` API handlers, `34` MCP tools, `34` integration surfaces, `49` active BullMQ workers, `66` features `F01`–`F66`, `14` roles × `53` permissions, and all `6` critical security defects).

---

## 1. Architectural Strategy & Why Odoo 18.0 Community Edition

Phase One established that ~60–65% of the legacy 365,800-LOC Node/Fastify/Prisma monolith (`mysticalsin/polo`) re-implements commodity CRM/ERP primitives poorly (four overlapping Company/Account tables, un-FK'd string slugs, zero PostgreSQL RLS, Chromium-in-API PDF crashes, a single-process 49-worker Node monolith, and headless Customer Success), while its true strategic moat lies in **Intelligent Bid Piloting, RFP Automation (`BidFact` noisy-OR ledger), Account 360° Provenance, KAM Operations, and SERUM AI Governance**.

### 1.1 Runtime & Open-Source Stack Decisions

| Layer | Target Technology | Version / Spec | Architectural Rationale |
| :--- | :--- | :--- | :--- |
| **Core ERP / CRM Platform** | **Odoo Community Edition** | `18.0` (**LGPL-3**, Python 3.12, official `odoo:18.0` image) | Zero proprietary license fees or per-seat lock-in; full access to `res.partner`, `crm.lead`, `mail.thread`, `calendar.event`, `project.task`, `sale.order`, `account.move`, `ir.rule` multi-company record rules, QWeb PDF reports, OWL Pivot/Graph/Kanban views, and native `ir.cron` scheduler. |
| **Primary Relational + Vector DB** | **PostgreSQL + `pgvector`** | `16` (`pgvector/pgvector:pg16`, extensions: `vector`, `pgcrypto`, `pg_trgm`, `citext`) | Single ACID database hosting Odoo ORM tables, `polo_vector_embeddings` (`vector(1024)` HNSW cosine index), `polo_yjs_*` CRDT tables, DB-enforced PostgreSQL Row-Level Security (RLS) policies, and a PostgreSQL `BEFORE UPDATE OR DELETE` immutability trigger on `polo_audit_log`. |
| **Cache, Locks, Pub/Sub & Queues** | **Redis** | `7-alpine` (`--requirepass`, `noeviction`, AOF) | Backs Go gateway response caching, idempotency locks (`24h` TTL), fail-closed API & MCP rate limiting (`60/min` + `600/hr`), single-flight OAuth refresh locks, outbound Email/SMS Lua spend caps, real-time WS presence/locks fan-out, and Python `Arq` / Go Redis Streams async job queues. |
| **Edge / API Gateway / MCP / Integrations** | **Go (`polo-gateway`)** | Go `1.23+` (Chi/net/http, `nhooyr.io/websocket`, `go-redis`, `pgx`) | Single static binary delivering 100% `/api/v1/*` & `/api/*` backward compatibility, 34-tool MCP server (Streamable HTTP + SSE), fail-closed SERUM policy cache, raw-byte HMAC inbound webhooks, SSRF-pinned outbound webhook fan-out, unified WebSocket presence + SSE RFP streamer, and integration/ETL sync workers. |
| **Deterministic Compute, Crypto & CRDT** | **Rust (`polo-engine`)** | Rust `1.82+` (Axum/Tonic gRPC, `yrs`, `ring`/`aes-gcm`, `unicode-normalization`, `sha2`) | Memory-safe, microsecond-latency execution of ADR-0004 noisy-OR `BidFact` evidence scoring, Unicode NFKC + SHA-256 claim normalization, `yrs` (Yjs) CRDT room sync & compaction, per-company HKDF-SHA256 + AES-256-GCM PII/token crypto, and high-throughput text chunking/deduplication. |
| **AI, OCR, Embeddings & Predictive ML** | **Python (`polo-ai`)** | Python `3.12` (FastAPI, `arq`, `pymupdf`/Docling, `ocrmypdf`/`tesseract`, `scikit-learn`, `xgboost`, `httpx`) | Eliminates Node↔Python subprocess hacks; isolates CPU/RAM-heavy PDF/OCR parsing, 5-provider direct LLM routing + Dust execution, Cohere `embed-multilingual-v3.0` + `pgvector` hybrid retrieval, 10-stage RFP pipeline, multi-agent Crew runner, XGBoost deal/lead scoring, and Deepgram call analysis in independently scalable workers. |
| **Object Storage** | **S3-Compatible Object Store** | AWS S3 / Azure S3-Gateway / MinIO (dev) | Stores RFP PDFs/DOCX, signed envelopes, call recordings, ML model artifacts, and GDPR Art. 20 NDJSON.gz exports under strict `orgs/<company_legacy_uuid>/...` key prefixes with presigned URLs. Odoo `ir.attachment` points to filestore/S3 adapter. |
| **Specialized Pre-Sales UI** | **React Pre-Sales Cockpit SPA** | React `18`, Vite `6`, TypeScript `5.7`, Tailwind `4`, Radix UI, `nuqs`, React Query, Zustand | Preserves Polo's Apple-HIG dark/light UX (`#006b4f`, WCAG 2.2 AA, 7 locales incl. `ar` RTL, 56px rail, Account 360° Cockpit, Bid/No-Bid Matrix, RFP `BidFact` Strip, Proposal Composer, KAM Cockpit, unified `table-kit`, URL `<Sheet>`), talking strictly to `polo-gateway` and deep-linking to Odoo 18 Web Client for native ERP/CRM/admin/pivots. |

### 1.2 Exact Odoo 18.0 Community Modules Installed (14 Core Modules)

Only verified **Odoo 18.0 Community Edition (LGPL-3)** core modules are installed in the target database:

| # | Odoo 18 Community Module | Role in Polo PreSales |
| :-: | :--- | :--- |
| 1 | `base` | Multi-company (`res.company`), users (`res.users`), security groups (`res.groups`), row-level record rules (`ir.rule`), attachments (`ir.attachment`), sequences (`ir.sequence`), currencies & FX rates (`res.currency`, `res.currency.rate`), dynamic metadata (`ir.model`, `ir.model.fields`, `ir.filters`), scheduled jobs (`ir.cron`). |
| 2 | `web` | Odoo 18 OWL web client, Kanban/List/Form/Pivot/Graph/Calendar views, QWeb PDF report engine, JSON-RPC (`/jsonrpc`) & HTTP controller framework. |
| 3 | `mail` | Unified Chatter (`mail.thread`), scheduled activities (`mail.activity`), transactional email queue (`mail.mail`), reusable email templates (`mail.template`), in-app notifications (`mail.notification`), `@mentions`. |
| 4 | `bus` | Long-polling / real-time event bus (`bus.bus`) for Odoo web client notifications and live record updates. |
| 5 | `contacts` | Unified Account & Contact directory (`res.partner` with `is_company=True|False`, `parent_id` parent/subsidiary hierarchy, `res.partner.category` tags, duplicate merge wizard `base.partner.merge.automatic.wizard`). |
| 6 | `crm` | Leads & Opportunities (`crm.lead` with `type='lead'|'opportunity'`), configurable pipeline stages (`crm.stage`), sales teams (`crm.team`), tags (`crm.tag`), lost reasons (`crm.lost.reason`), pipeline reporting (`crm.lead.report`). |
| 7 | `calendar` | Native meeting calendar (`calendar.event`, `calendar.attendee`, `.ics` generation) extended by `polo_comms` for two-way Google/Microsoft delta sync and bid-deadline feeds. |
| 8 | `project` | Actionable tasks (`project.task`, `project.project`) linked to opportunities, KAM initiatives, accounts, and Service Desk cases. |
| 9 | `sale_management` | Native Quotations & Sales Orders (`sale.order`, `sale.order.line`) — **installed and opt-in per company** (hidden in Pre-Sales Pilot UI by default per OQ-01, solving F65 natively with full multi-company isolation!). |
| 10 | `account` | Native Invoicing, Journals & Accounting (`account.move`, `account.tax`) — **installed and opt-in per company** (provides authoritative revenue data when enabled, solving OQ-03 & F65). |
| 11 | `base_automation` | Declarative server actions & automated record rules (`base.automation`, `ir.actions.server`) backing the Workflow Automation Engine (`polo_comms`). |
| 12 | `auth_oauth` | Native OAuth 2.0 / OIDC login provider framework (`auth.oauth.provider`) enabling direct Microsoft Entra ID SSO alongside Clerk JWT gateway compatibility. |
| 13 | `portal` | Secure external portal access mixins (`portal.mixin`, signed access tokens) supporting partner collaboration, public signing (`/sign/:token`), public booking (`/book/:slug`), and public NPS (`/public/nps/:token`). |
| 14 | `utm` | Campaign, medium, and source attribution (`utm.source`, `utm.medium`, `utm.campaign`) linked natively to `crm.lead` for lead capture & marketing analytics. |

### 1.3 Strict Community Boundary — Odoo Enterprise Modules Explicitly NOT Used

To guarantee 100% LGPL-3 open-source deployability with zero paid Odoo Enterprise dependencies, the following **Odoo Enterprise-only modules are strictly forbidden** and explicitly replaced by custom `polo_*` Community addons and polyglot services:

| Forbidden Odoo Enterprise Module | Why Excluded | Exact Community / Polyglot Replacement in Polo |
| :--- | :--- | :--- |
| `sign` (Odoo Sign) | Enterprise-only proprietary license | **`polo_esign` addon + Go `polo-gateway`**: QWeb/WeasyPrint PDF templates, internal `/sign/:token` canvas flow (rate-limited), DocuSign RS256 OAuth (production + demo host configurable) + raw-byte Connect HMAC. |
| `documents` (Odoo Documents) | Enterprise-only proprietary license | **`polo_rfp` addon + `ir.attachment` + S3 + Python `polo-ai`**: Versioned `polo.bid.document` / `polo.document.version` with first-class `nda_tier`, sandboxed OCR extraction, and `SourceChunk` grounding. |
| `studio` (Odoo Studio) | Enterprise-only proprietary license | **`polo_core` addon (`polo.custom.field`, `polo.custom.object`) + native `ir.model.fields`**: Multi-company custom fields, custom objects, relations, and records with Zod/Python schema validation and RBAC. |
| `helpdesk` (Odoo Helpdesk) | Enterprise-only proprietary license | **`polo_cs` addon (`polo.service.case`) + native `project` & `mail`**: Full Service Desk ticket queue, SLA deadlines, CSAT, Chatter timeline, Kanban/List/Form views. |
| `marketing_automation` | Enterprise-only proprietary license | **`polo_comms` addon (`polo.workflow`) + `base_automation` + Go `polo-gateway`**: Trigger/condition/action workflows with real SMTP/Odoo email, Slack, SMS, task, and SSRF-safe webhook actions. |
| `crm_iap_lead_enrich` | Enterprise paid IAP credits | **`polo_account_intel` addon + Go `polo-gateway` + Python `polo-ai`**: Multi-provider enrichment (Apollo.io, Seamless.AI, BuiltWith/Wappalyzer MCP, Wikidata/SEC/USAspending, GDELT/News, Sillage) with explicit External vs Internal provenance & human overrides. |
| `spreadsheet_dashboard` | Enterprise-only proprietary license | **`polo_core` (`polo.analytics.*`, `polo.dashboard.widget`) + native Odoo Pivot/Graph views + React Cockpit SPA**: Custom BI report builder, 10 chart types, saved dashboards, scheduled `ir.cron` reports. |
| `voip` / `phone` | Enterprise-only proprietary license | **`polo_comms` addon (`polo.call.session`, `polo.sms.message`) + Go `polo-gateway` + Python `polo-ai`**: Zoom S2S, MS Teams, Twilio Voice & SMS webhooks, Deepgram Nova-3 transcription, and LLM call analysis. |
| `appointment` | Enterprise-only proprietary license | **`polo_comms` addon (`polo.booking.page`, `polo.booking`) + native `calendar.event`**: Shell-less Calendly-style public booking (`/book/:slug`), availability calculation, `.ics` export, and 2-way calendar sync. |
| `approvals` | Enterprise-only proprietary license | **`polo_rfp` (`polo.approval.gate`) + `polo_serum` (`polo.serum.config.version`) + `polo_kam` (`polo.kam.session.draft`)**: Domain-specific human-in-the-loop approval gates with TOCTOU-safe DB transaction locks and EU AI Act Art. 50 logging. |
| `knowledge` | Enterprise-only proprietary license | **React SPA TipTap + Rust `polo-engine` (`yrs` CRDT) + opt-in AppFlowy iframe (`F57`)**: Real-time collaborative proposal editing with validated `APP_SECRET` encryption and periodic compaction. |

---

## 2. Target System Architecture Diagram

```mermaid
flowchart TB
    subgraph Clients["Client Surfaces"]
        SPA["React Pre-Sales Cockpit SPA\n(odoo-platform/web)\nApple-HIG #006b4f, Dark/Light,\nAccount 360, Bid Matrix, BidFact Strip,\nKAM Cockpit, table-kit + nuqs + Sheet"]
        OdooUI["Odoo 18.0 Community Web Client\n(/odoo — OWL UI)\nNative CRM, Pivot/Graph BI,\nCS Kanban, Service Desk, Calendar,\nOpt-in Sales & Accounting"]
        ChromeExt["Chrome Extension (MV3)\nUpdated /api/v1 + X-API-Key"]
        McpClients["Dust AI Agents & MCP Clients\n(Streamable HTTP /mcp + SSE)"]
        ExtWebhooks["External Webhooks\n(Dust, Clerk, Slack, Twilio,\nZoom, Teams, Graph, DocuSign)"]
    end

    subgraph Edge["Ingress & Security Perimeter"]
        Ingress["Nginx / Azure Front Door + WAF\nTLS 1.3, CSP, HSTS, IP Restrictions\nWS Upgrade + 30m SSE Timeouts\nPort 8080 (Unprivileged)"]
    end

    subgraph Gateway["Go Edge & Integration Plane (odoo-platform/services/polo-gateway)"]
        GoBFF["Go polo-gateway (:4000)\n- /api/v1/* & /api/* BFF\n- Auth: Clerk JWT / Entra OIDC / API Key / Demo\n- 34-Tool MCP Server (:4001)\n- SERUM Policy Cache (Fail-Closed)\n- Raw-Byte Webhook Ingress & SSRF-Pinned Egress\n- Unified WS /api/realtime + SSE RFP Streamer\n- Sync Workers (Mail/Cal/SMS/Slack/ETL/GDPR)"]
    end

    subgraph CorePlatform["System of Record — Odoo 18.0 Community (odoo-platform/addons)"]
        Odoo["Odoo 18.0 Server (:8069, Python 3.12)\n14 Core Community Modules +\n9 Custom polo_* Addons:\npolo_core | polo_bid | polo_rfp | polo_kam\npolo_account_intel | polo_serum | polo_comms\npolo_esign | polo_cs\nQWeb/WeasyPrint PDF | ir.rule | ir.cron"]
    end

    subgraph Compute["Specialized Polyglot Compute Plane"]
        RustEng["Rust polo-engine (:50051 gRPC / :8090 HTTP)\n- ADR-0004 Noisy-OR BidFact Scorer\n- NFKC + Punct Strip + SHA-256 Normalizer\n- yrs (Yjs) CRDT Sync & Compaction\n- AES-256-GCM + HKDF-SHA256 + HMAC Crypto\n- Fast Text Chunking & Fuzzy Dedup"]
        PyAI["Python polo-ai (:8000 FastAPI + Arq Workers)\n- Sandboxed PDF/DOCX/PPTX/OCR + NDA Tier-D Gate\n- Pre-LLM PII Detector + XML Prompt Envelope\n- 5-Provider LLM Router + Dust Executor\n- Cohere embed-multilingual-v3.0 + pgvector Retrieval\n- 10-Stage RFP Pipeline & Multi-Agent Crews\n- XGBoost / LogReg ML Scoring + Deepgram Call AI"]
    end

    subgraph DataLayer["Shared Data, Cache & Storage Layer"]
        PG[("PostgreSQL 16 + pgvector\n- Odoo 18 ORM Tables (ir.rule + RLS)\n- polo_vector_embeddings (HNSW 1024d)\n- polo_yjs_documents & updates\n- polo_audit_log (Immutable Trigger)")]
        Redis[("Redis 7 (Auth + AOF)\n- Rate Limits (API + MCP 60/m, 600/h)\n- SERUM & RBAC Caches + Invalidations\n- OAuth Refresh Locks & Spend Caps\n- WS Presence / Entity Locks / PubSub\n- Arq & Go Integration Queues")]
        S3[("S3-Compatible Object Store\norgs/<company_uuid>/...\nRFP Docs, Recordings, Signed PDFs,\nML Artifacts, GDPR NDJSON.gz")]
    end

    subgraph External["External Vendors & Ecosystem"]
        ExtAI["5 LLM Families (Claude, OpenAI, Kimi, NIM, Gemma)\n+ Dust + Cohere + Deepgram + OmniParse"]
        ExtComms["MS Graph (Mail/Cal/Teams/SharePoint)\nGoogle (Gmail/Cal/Meet) | Slack | Twilio | Zoom | DocuSign"]
        ExtIntel["Apollo | Seamless | TechStack MCP | Sillage\nInfoSearch | 360Learning | Wikidata/GDELT/SEC | FX"]
        ExtAuth["Clerk / MS Entra ID OIDC | Sentry | OTEL | Prometheus"]
    end

    SPA -->|"HTTPS /api/v1/*, WS, SSE"| Ingress
    OdooUI -->|"HTTPS /odoo, /web"| Ingress
    ChromeExt -->|"HTTPS /api/v1/*"| Ingress
    McpClients -->|"JSON-RPC /mcp, /mcp/sse"| Ingress
    ExtWebhooks -->|"HTTPS Raw Body HMAC"| Ingress

    Ingress -->|"/api/*, /webhooks/*, /mcp*, /sign/*, /book/*"| GoBFF
    Ingress -->|"/odoo/*, /web/*, /longpolling/*"| Odoo

    GoBFF <-->|"Internal JSON-RPC / HTTP + RLS Read Pool"| Odoo
    GoBFF <-->|"gRPC (Crypto, BidFact, Yjs WS, Chunking)"| RustEng
    GoBFF <-->|"Internal REST + Redis Arq Enqueue"| PyAI
    PyAI <-->|"Internal JSON-RPC / Webhook Callback"| Odoo
    PyAI <-->|"gRPC (BidFact Scorer, Chunking, PII)"| RustEng

    Odoo --> PG
    GoBFF --> PG
    GoBFF --> Redis
    GoBFF --> S3
    RustEng --> PG
    RustEng --> Redis
    PyAI --> PG
    PyAI --> Redis
    PyAI --> S3

    GoBFF --> ExtComms
    GoBFF --> ExtIntel
    GoBFF --> ExtAuth
    PyAI --> ExtAI
    PyAI --> ExtIntel
    Odoo --> ExtAuth
```

---

## 3. Complete Specification of the 9 Custom Odoo 18 Addons (`odoo-platform/addons/`)

### 3.1 Addon Dependency DAG

```mermaid
flowchart LR
    Core["1. polo_core\n(base, web, mail, bus, contacts,\nauth_oauth, portal, utm)"]
    Serum["6. polo_serum\n(AI Governance, Crews, EU AI Act)"]
    Comms["7. polo_comms\n(calendar, base_automation,\nMail/Cal/Calls/SMS/Slack/Workflows)"]
    Bid["2. polo_bid\n(crm, project, sale_management, account,\nBid/No-Bid, MemOS, Win/Loss, Forecast)"]
    Kam["4. polo_kam\n(KAM Accounts, Initiatives, Drafts,\nABC Handoffs, Prospections)"]
    Intel["5. polo_account_intel\n(Account 360, Enrichment, Contracts,\nGovernance, Cross-Sell, Signals)"]
    Rfp["3. polo_rfp\n(RFP Pipeline, BidFact Ledger,\nProposals, References, pgvector)"]
    Esign["8. polo_esign\n(QWeb/WeasyPrint PDF, DocuSign,\nInternal /sign/:token)"]
    Cs["9. polo_cs\n(Subscriptions, Health, Churn, NPS,\nRenewals, Expansion, Service Desk)"]

    Core --> Serum
    Core --> Comms
    Core --> Bid
    Bid --> Kam
    Bid --> Rfp
    Core --> Intel
    Bid --> Intel
    Kam --> Intel
    Bid --> Esign
    Bid --> Cs
```

### 3.2 Detailed Addon Architecture (All 9 Modules)

| # | Addon (`odoo-platform/addons/...`) | Depends On | Native Odoo Models Extended | Custom Odoo Models Defined | Core Capabilities, Views, Crons & Security Fixes |
| :-: | :--- | :--- | :--- | :--- | :--- |
| **1** | **`polo_core`** | `base`, `web`, `mail`, `bus`, `contacts`, `auth_oauth`, `portal`, `utm` | `res.company`, `res.users`, `res.groups`, `res.config.settings`, `ir.attachment`, `ir.filters`, `mail.message`, `mail.activity`, `mail.notification`, `crm.tag`, `res.partner.category` | `polo.legacy.uuid.mixin` *(abstract)*, `polo.soft.delete.mixin` *(abstract)*, `polo.access.group`, `polo.audit.log`, `polo.api.key`, `polo.custom.field`, `polo.custom.field.value`, `polo.custom.object`, `polo.custom.object.record`, `polo.custom.object.relation`, `polo.saved.view`, `polo.territory`, `polo.lead.routing`, `polo.onboarding`, `polo.gdpr.export`, `polo.gdpr.erasure.log`, `polo.plugin`, `polo.org.settings`, `polo.notification.pref`, `polo.dashboard.widget`, `polo.analytics.report`, `polo.analytics.report.run`, `polo.analytics.dashboard`, `polo.analytics.dashboard.widget`, `polo.migration.job`, `polo.migration.mapping`, `polo.provider.health`, `polo.queue.health`, `polo.release.score`, `polo.comment`, `polo.mention` | **Multi-Company Org Parity:** Maps `Org` → `res.company`; provides `legacy_uuid` unique-per-company mixin & `active`/`deleted_at` soft-delete mixin.<br>**Unified RBAC (Fixes triple drift & role collision!):** Single canonical manifest seeding **13 clean non-colliding roles** (collapsing duplicate `'Read-only'`/`'Read-Only'` into one `Read-Only` role WITHOUT `audit-log:read`, plus 13 other roles = **14 role groups with explicit legacy alias mapping**) × **53 active permissions** via `res.groups` + `ir.rule` + `polo.access.group` country scoping (`scope_countries`, `scope_all`).<br>**Immutable Audit Log:** `polo.audit.log` backed by PostgreSQL `BEFORE UPDATE OR DELETE` trigger + `REVOKE UPDATE, DELETE`.<br>**Fixed API Key Security:** `polo.api.key` creation enforces `polo_core.group_polo_admin` + human-actor check + requested scopes ⊆ caller scopes + mintable `'kam'` scope.<br>**GDPR Art. 17 & 20 UI:** Full Admin Odoo forms & actions for subject erasure (all PII models, `NULL` tombstones) and tenant export.<br>**FX Cron:** `ir.cron` daily FX sync into `res.currency.rate` + scheduled analytics report runner. |
| **2** | **`polo_bid`** | `polo_core`, `crm`, `project`, `sale_management`, `account` | `crm.lead`, `crm.stage`, `crm.lost.reason`, `project.task` | `polo.pipeline`, `polo.decision.unit`, `polo.bid.score`, `polo.memos.trace`, `polo.memos.policy`, `polo.memos.world.model`, `polo.competitor`, `polo.competitor.insight`, `polo.win.loss`, `polo.forecast`, `polo.lead.rot.config`, `polo.predictive.score`, `polo.predictive.model`, `polo.bid.opportunity` | **Canonical Pipeline:** Seeds exact **7 stages** (`s1_lead`, `s1_ongoing`, `s2_sent`, `s3_technical_iteration`, `s4_negotiation`, `closed_won`, `closed_lost`) on `crm.stage` with `stage_key`, `forecast_category`, `is_won`, `is_lost`.<br>**OPP-xxxx & Exact Micros:** Sequential per-company `ir.sequence` (`OPP-0001`), exact 64-bit `value_micros` synchronized bidirectionally with `crm.lead.expected_revenue` (`Monetary`) + `currency_id`.<br>**Atomic Lead Conversion & Rot:** Transactional `convert_lead_atomic()` preventing double-mint (`409`); `ir.cron` lead-rot alerts (`7/14/21/30d`).<br>**Bid/No-Bid & MemOS:** Exact 10-criteria weighted scoring (`weights=100`, `bid>=75`, `caution>=50`, `no_bid<50`, override ≥30-char justification + Manager notification) + 3-tier MemOS (`L1` traces, `L2` policies, `L3` expiring world model).<br>**Decision Unit, Competitors, Win/Loss & Forecasts:** Relational models replacing denormalized `Opportunity.intel` duplicates; `ir.cron` bid-deadline alerts (`7/3/1d` + overdue). |
| **3** | **`polo_rfp`** | `polo_bid` | `crm.lead` *(workspace tab & smart buttons)* | `polo.bid.workspace`, `polo.bid.document`, `polo.document.version`, `polo.source.chunk`, `polo.rfp.orchestration`, `polo.rfp.crew.layout`, `polo.rfp.requirement`, `polo.compliance.row`, `polo.review.issue`, `polo.bid.fact`, `polo.bid.fact.citation`, `polo.bid.fact.decision`, `polo.approval.gate`, `polo.submission.package`, `polo.proposal`, `polo.proposal.section`, `polo.reference`, `polo.requirement.reference.match`, `polo.document.extraction` *(+ SQL-managed `polo_vector_embeddings`)* | **End-to-End RFP Workspace:** Full provenance chain `polo.bid.document` (first-class `nda_tier` column enforcing fail-closed Tier-D AI gate!) → `polo.document.version` → `polo.source.chunk` → `polo.rfp.requirement` → `polo.compliance.row`.<br>**Propose-Only `BidFact` Ledger (Fixes both ADR-0003 & ADR-0004 bugs!):** Immutable `polo.bid.fact` **explicitly stores `evidence_kinds` (`Char`/JSON array)**; every human decision writes `polo.bid.fact.decision` with exact `evidence_kinds` populated for Round-3 calibration; `DISMISSED` is terminal & blocks re-proposal via Rust SHA-256 `value_hash`; `accept` supersedes prior `APPLIED` and guards against concurrent human edits (`409`).<br>**Two Mandatory Human Gates:** Gate 1 (`approve_drafting`) and Gate 2 (`rfp_approve` — checks `0` unresolved `high`/`critical` `polo.review.issue` inside DB lock) + forwards `approval_confirmed=True` cleanly to `rfp-compliance-fill`.<br>**Unified References + `pgvector`:** Merges legacy `Reference` + `ProjectReference` (`draft→manager_review→validated→dispatched`) onto `polo.reference`, synced to `polo_vector_embeddings` (`vector(1024)` HNSW).<br>**Stuck-Run Reaper:** `ir.cron` every 5 min fails `queued`/`running` orchestrations >30 min without touching `awaiting_approval`/`paused`. |
| **4** | **`polo_kam`** | `polo_bid` | `res.partner` *(KAM account fields)*, `project.task` *(initiative link)* | `polo.kam.consultant`, `polo.kam.session`, `polo.kam.session.draft`, `polo.kam.initiative`, `polo.kam.handoff`, `polo.kam.prospection` | **KAM Account Model:** Extends `res.partner` with `account_tier` (`key\|top\|standard`), `top_account_rank`, `key_account_since`, `key_account_owner_id`, `key_account_notes`, `kam_status` (`identified..closed`), `kam_owner_model` (`presales_driven\|manager_driven`), `director_sponsor_id`.<br>**Human-Gated Transcript Loop:** `polo.kam.session` ingests transcripts; AI & MCP `kam` tools write **ONLY** to `polo.kam.session.draft(status='pending')`; approval strictly requires human actor (`require_human_actor`) before atomically committing notes/tasks/initiatives.<br>**4-Stage Initiative & ABC Handoff:** `polo.kam.initiative` enforces strict transitions (`initiative→lead→opportunity\|dropped`) + optimistic concurrency + atomic conversion minting `crm.lead` & 1:1 `polo.kam.handoff` JSON export (`draft→exported→confirmed`) with pluggable ABC/OM connector hook (OQ-02).<br>**Prospection Mirror:** `polo.kam.prospection` supports both ABC read-mirror sync and manual logging (OQ-04) + `ir.cron` KAM task staleness alerts. |
| **5** | **`polo_account_intel`** | `polo_core`, `polo_bid`, `polo_kam` | `res.partner` *(Account 360° golden record)* | `polo.account.enrichment`, `polo.company.field.override`, `polo.tech.stack`, `polo.account.solution`, `polo.account.product`, `polo.buying.signal`, `polo.contract.agreement`, `polo.governance.meeting`, `polo.governance.action`, `polo.cross.sell`, `polo.sector.metric`, `polo.sales.toolkit`, `polo.ai.insight` | **Eliminates 4-Way Split-Brain:** Consolidates all 4 legacy company surfaces onto `res.partner (is_company=True)` with strict `partner_id = Many2one('res.partner')` FKs on every satellite table — zero slug joins.<br>**Provenance & Overrides ("le vrai du faux"):** `polo.account.enrichment` tracks External provider attribution & `confidence_bps`; `polo.company.field.override` pins human-verified Internal values above automated enrichment.<br>**Contracts & Governance (Fixes missing RBAC!):** `polo.contract.agreement` stores MSA/SOW/NDA metadata, `countries`, `global_rebate_bps`, OCR-extracted `rate_card_json`, and `ir.attachment` PDF; `polo.governance.meeting` enforces `accounts:read` + country `ir.rule` scoping (closing legacy IDOR gap).<br>**Signals, Whitespace & Human-Gated Insights:** `polo.buying.signal` wires Sillage/GDELT/News into UI & Opportunity 360°; `polo.ai.insight` defaults to `status='pending'` (human review before activation). |
| **6** | **`polo_serum`** | `polo_core` | `res.company` *(active SERUM environment)* | `polo.serum.config.version`, `polo.serum.connector.test`, `polo.ai.invocation`, `polo.ai.assistant.session`, `polo.ai.assistant.feedback`, `polo.crew`, `polo.crew.agent`, `polo.crew.task`, `polo.crew.run` | **SERUM Control Plane:** Versioned, env-scoped (`dev\|staging\|production`), approval-gated runtime policy across all **8 UI surfaces / 9 policy domains** (`agents`, `loops`, `model_router`, `tools`, `connectors`, `prompt_library`, `evals_quality_gates`, `dust_mcp_gateway`, `retrieval`).<br>**Secret-Leak Guard & Test Evidence:** Python ORM `create()`/`write()` constraint runs `assert_no_raw_secret_material()` rejecting plaintext keys in `config_json`; enforces <30-day passing `polo.serum.connector.test` before activating connectors; pushes cache invalidation to Redis on publish/rollback.<br>**EU AI Act Art. 50 & Crews:** `polo.ai.invocation` stores SHA-256 prompt/response hashes + PII-scrubbed 200-char snippets with daily 03:30 UTC `ir.cron` 90-day retention purge; `polo.crew*` tables now carry strict relational FKs (`company_id`, `crew_id`) + stuck-run reaper. |
| **7** | **`polo_comms`** | `polo_core`, `calendar`, `base_automation` | `calendar.event`, `mail.template`, `mail.activity` | `polo.integration.config`, `polo.integration.token`, `polo.graph.subscription`, `polo.email.message`, `polo.email.tracking`, `polo.booking.page`, `polo.booking`, `polo.call.session`, `polo.call.summary`, `polo.sms.message`, `polo.sms.consent`, `polo.slack.workspace`, `polo.slack.channel`, `polo.slack.user.mapping`, `polo.webhook.subscription`, `polo.webhook.delivery`, `polo.sync.event`, `polo.workflow`, `polo.workflow.action`, `polo.workflow.run`, `polo.zapier.app`, `polo.zapier.subscription`, `polo.activity.attendee` | **Typed Encrypted Credential Vault:** Separates org connector configs (`polo.integration.config`) from per-user encrypted OAuth tokens (`polo.integration.token`, AES-256-GCM via Rust `polo-engine`).<br>**Full Omnichannel Comms:** Native `calendar.event` 2-way sync (fixing missing Google/MS Calendar OAuth scopes & token refresh); globally unique `polo.booking.page.slug` (preventing cross-org slug collision!); `polo.email.tracking` activated & HMAC-signed (preventing open redirect!); TCPA `polo.sms.consent`; Deepgram + LLM `polo.call.session`/`polo.call.summary`; Slack workspace/channels/user mapping.<br>**Workflows & Webhooks:** Bridges Odoo `base_automation` with `polo.workflow` supporting real `send_email` (via `mail.mail`), `send_slack`, `call_webhook` (SSRF-pinned Go dispatcher), `run_dust_agent`, and full `polo.workflow.run` audit log. |
| **8** | **`polo_esign`** | `polo_core`, `polo_bid`, `portal` | `crm.lead` *(signature envelopes smart button)* | `polo.document.template`, `polo.document.template.version`, `polo.signature.request`, `polo.signature.signer`, `polo.signature.event` | **Native PDF Without Chromium:** `polo.document.template` + immutable `polo.document.template.version` render PDFs via Odoo QWeb / WeasyPrint (eliminating 400 MB headless Chromium inside API container!).<br>**Hardened E-Sign:** Normalized `polo.signature.signer` (replacing untyped `recipients` JSON), immutable `polo.signature.event` audit log, configurable DocuSign OAuth host (`DOCUSIGN_AUTH_HOST` supporting both `account.docusign.com` production and `account-d.docusign.com` demo!), real reminder emails via `mail.mail` `ir.cron`, and public `/sign/:token` rate-limited to `10 req/IP/hr` in Go `polo-gateway`. |
| **9** | **`polo_cs`** | `polo_core`, `polo_bid`, `project` | `res.partner` *(CS health/ARR smart buttons)*, `crm.lead` *(renewal link)* | `polo.cs.subscription`, `polo.cs.renewal`, `polo.cs.health.score`, `polo.cs.nps.survey`, `polo.cs.nps.response`, `polo.cs.churn.signal`, `polo.cs.expansion`, `polo.service.case` | **Headless CS → Full Odoo UI + API:** Replaces the zero-UI backend-only CS module with complete Odoo 18 Kanban/Tree/Form/Graph/Pivot views + REST parity.<br>**Automated CS Crons:** Nightly `polo.cs.health.score` calculation, churn signal detection (`polo.cs.churn.signal`), quarterly NPS dispatch (`polo.cs.nps.survey` with fail-fast `NPS_TOKEN_SECRET`, fixing hardcoded `'change-me-in-production'`), automated `polo.cs.renewal` creation (`90/60/30d` triggers) linked to `crm.lead`, weekly expansion scans (`polo.cs.expansion`).<br>**Service Desk:** `polo.service.case` replaces Enterprise `helpdesk` with SLA deadlines, priority/status lifecycle, CSAT, and Chatter. |

---

## 4. Polyglot Supporting Services & Focused React SPA (`odoo-platform/`)

### 4.1 Directory Layout

```text
odoo-platform/
├── addons/                         # 9 installable Odoo 18.0 Community addons
│   ├── polo_core/
│   ├── polo_bid/
│   ├── polo_rfp/
│   ├── polo_kam/
│   ├── polo_account_intel/
│   ├── polo_serum/
│   ├── polo_comms/
│   ├── polo_esign/
│   └── polo_cs/
├── services/
│   ├── polo-gateway/               # Go: REST BFF, 34-tool MCP, Webhooks, WS/SSE, Sync Workers
│   ├── polo-engine/                # Rust: BidFact Scorer, yrs CRDT, AES-GCM/HKDF Crypto, Chunking
│   └── polo-ai/                    # Python: FastAPI + Arq OCR, 5-LLM Router, pgvector, RFP, Crews, XGBoost
├── web/                            # Focused React 18 + Vite 6 + Tailwind 4 Pre-Sales Cockpit SPA
├── migration/                      # Repeatable Postgres (Legacy Polo) -> Odoo 18 ETL & Reconciliation CLI
├── deploy/                         # Hardened Dockerfiles, docker-compose.yml, nginx.conf, Azure Bicep/Terraform
└── tests/                          # Cross-service contract, security, benchmark & Playwright E2E suites
```

### 4.2 Go `polo-gateway` (`odoo-platform/services/polo-gateway/`)

| Subsystem | Responsibilities & Exact Phase One Defect Remediations |
| :--- | :--- |
| **API Compatibility BFF (`/api/v1/*` & `/api/*`)** | Preserves all active REST endpoints (`534` legacy routes + activated `/track/email/*` + Zapier REST-hook compat) and translates legacy UUIDs ↔ Odoo integer IDs via Redis-cached `legacy_uuid` mapping. **Fixes:** (1) Eliminates `rewriteUrl` collision by routing `/api/realtime`, `/api/yjs-sync`, `/api/docs`, `/api/openapi.{json,yaml}` on dedicated non-rewritten prefixes; (2) Fixes all **14 double-prefixed routes** (`/api/v1/integrations/integrations/*` → canonical `/api/v1/integrations/*` with temporary 308 alias if needed); (3) Registers native `application/x-www-form-urlencoded` and raw-body capture middleware globally for webhook routes; (4) Enforces `Idempotency-Key` (24h Redis, fail-closed `503`), per-user/org Redis rate limits, CSP/HSTS/CORS, weak `ETag` caching, and OpenAPI 3.1 spec generation (powering generated Go/Python/Ruby SDKs, retiring broken hand-written `/deals` SDKs). |
| **Unified Auth & RBAC Enforcement** | Evaluates: (1) `X-API-Key` (SHA-256 lookup against `polo_api_key`, active/unexpired); (2) Clerk JWT (`Authorization: Bearer`, JWKS verification + `SSO_ALLOWED_EMAIL_DOMAINS`) **or** native MS Entra ID OIDC JWT; (3) Fail-closed Demo Mode (`DEMO_MODE=true`, HMAC `DEMO_SESSION_SECRET`, SEC-1 resume-proof); (4) Loopback-only Dev Stub. Enforces Odoo `res.groups` × 53 permissions + `polo.access.group` country scoping (`UserGroup`) with Redis Pub/Sub epoch-stamped cache invalidation (`30s` LRU). |
| **34-Tool MCP Server (`/mcp`, `/mcp/sse`, `/.well-known/mcp`)** | Implements official MCP JSON-RPC 2.0 over Streamable HTTP (`Mcp-Session-Id` pinned to `keyId`, max 500 sessions, 2h TTL) and legacy SSE. Preserves all **34 tools** (`19` core/dotted, `7` `crm_*`, `8` `kam_*`) with exact non-hierarchical scopes (`read`, `write`, `kam`), dual Redis sliding-window rate limits (`60/min` + `600/hr`, fail-closed in prod), and **live SERUM enforcement — fixing hardcoded `dryRun: true` and mapping `sales_toolkits_list → read` from one shared tool manifest**. |
| **Outbound Webhook Dispatcher** | Consumes Redis Streams `webhook.delivery`; enforces SERUM `connectors` (`outbound_webhook`) + 30-day connection test; signs payloads with decrypted `whsec_*` HMAC-SHA256; **pins resolved public IP at TCP socket dial time via custom `net.Dialer.Control`** (closing the Node DNS-rebinding window!), enforces HTTPS-only & `CheckRedirect` rejection, 5 exponential-backoff retries, auto-disable at 10 consecutive failures, and writes `polo.webhook.delivery`. |
| **Inbound Webhook Receiver** | Fail-closed **raw-byte** signature verification for all 8 external webhook emitters: Dust (`x-dust-signature` + 7d Redis dedup + `secretHash` org lookup), Clerk (Svix HMAC ±5m), DocuSign Connect (`X-DocuSign-Signature-1`), Zoom (`x-zm-signature` over raw bytes — fixing `JSON.stringify` bug!), MS Teams & MS Graph Mail (`clientState` `subtle.ConstantTimeCompare` against `polo_graph_subscription`), Twilio SMS & Voice + **TwiML** (mandatory `X-Twilio-Signature` — fixing missing-header bypass!), Slack Events & `/polo` / `/bidstack` Slash Commands (raw-byte `X-Slack-Signature` — fixing `JSON.stringify` bug!). |
| **Realtime WS Presence, Locks & SSE RFP Streamer** | Replaces the broken dual Presence stack with **one canonical `/api/realtime` WebSocket** (tenant-isolated channels `presence:org:<company_uuid>`, `entity:<company_uuid>:<type>:<uuid>:edits`, `notification:user:<user_uuid>`, Redis TTL heartbeat, clean flat JSON payload fixing Zod stripping bug!) + distributed `entity_edit_locks` in Redis, proxies `/api/yjs-sync` binary/JSON frames to Rust `polo-engine`, and serves `/api/v1/bid-workspaces/:workspaceId/rfp/:orchestrationId/stream` over SSE via Redis Pub/Sub + 2s DB catch-up (`30s` heartbeat, `30m` max). |
| **Integration Sync, Migration & GDPR Workers** | High-concurrency Go goroutine pools for: Gmail & MS Graph Mail/Calendar 2-way delta sync (**fixing missing Google/MS Calendar OAuth routes/scopes, Gmail `historyId`, MS Graph `@odata.nextLink` pagination, `deltaState` overwrite, and adding Redis single-flight OAuth refresh locks**); Twilio SMS sender (1 msg/s A2P 10DLC + atomic Redis Lua daily/cost caps); Slack async delivery; bulk CSV / Salesforce CSV / HubSpot OAuth migration importer (**fixing undecorated `server.redis` crash + adding HubSpot token refresh & task mapping**); and streaming GDPR Art. 20 gzipped NDJSON exporter to S3. |

### 4.3 Rust `polo-engine` (`odoo-platform/services/polo-engine/`)

| Subsystem | Responsibilities & Exact Guarantees |
| :--- | :--- |
| **ADR-0004 Noisy-OR `BidFact` Evidence Scorer & Normalizer** | Deterministic, zero-allocation scoring engine invoked via gRPC by Python `polo-ai` and Go `polo-gateway`. Implements pinned ADR-0004 arithmetic: `score = min(0.99, 1.0 - Π(1.0 - w_i))`; any `contradiction` clamps `score = min(score, 0.45)` (band `POSSIBLE`, never averaged); bands `VERIFIED >= 0.85 && has_primary`, `PROBABLE >= 0.55`, `POSSIBLE >= 0.30`, `< 0.30 => Refuse (None)`. Exact 9 weights: `rfp.stated-in-document` (`0.95`, primary), `library.delivered-project` (`0.85`, primary), `crm.client-correspondence` (`0.85`, primary), `proposal.prior-submission` (`0.80`, primary), `compliance.certificate-on-file` (`0.80`, primary), `web.cited-claim` (`0.40`), `competitor.insight` (`0.35`), `similar-requirement-only` (`0.20`), `contradiction` (`0.00` clamp). Returns exact `evidence_kinds[]` array persisted onto `polo.bid.fact`. Claim normalizer: Unicode `NFKC` → ASCII/Unicode lowercase → strip `\p{P}\p{S}` → collapse whitespace → `SHA-256` hex (`value_hash`). Verbatim quote verifier validates every `BidFactCitation.quote` exists literally in `polo.source.chunk.text`. |
| **`yrs` (Yjs) CRDT Realtime Sync & Compaction Engine** | Native Rust `yrs` document engine powering collaborative Proposal & Opportunity rich-text editing. Handles `yjs:init`, `yjs:update`, `yjs:sync`, and `yjs:cursor` state vectors with Redis Pub/Sub cross-replica fan-out, append-only `polo_yjs_updates` persistence, and periodic compaction into `polo_yjs_documents` (every 100 updates or 6h + configurable pruning). **Security Fix (SEC-02):** Encrypts binary blobs using `AES-256-GCM` with per-company HKDF-SHA256 keys derived from validated 32-byte `APP_SECRET` (or `PII_ENCRYPTION_MASTER_KEY`); refuses to boot if missing or all-zero! |
| **PII & Token Cryptographic Engine** | Centralized high-throughput crypto service (`ring` / `aes-gcm` + `hkdf` + `hmac`) providing: (1) Per-company HKDF-SHA256 (`salt = company_legacy_uuid`, `info = "pii-field-v1"`) AES-256-GCM encryption producing wire-compatible `enc:v1:<b64url-iv>:<b64url-tag>:<b64url-ct>` envelopes; (2) Keyed HMAC-SHA256 `email_hash` computation over `trim(lower(email))`; (3) Versioned (`0x01`) AES-256-GCM org/OAuth/webhook secret encryption & `secret_hash` lookup (`"webhook-signing-secret-lookup-v1\0" || secret`). Zero weak fallbacks; constant-time comparison everywhere. |
| **Fast Document Text Chunking & Fuzzy Deduplication** | High-speed Unicode-aware page/section chunker (`polo.source.chunk` locator + `SHA-256` chunk hash) and normalized Levenshtein/trigram duplicate scoring accelerator for `F14` Company/Contact/Lead deduplication. |

### 4.4 Python `polo-ai` (`odoo-platform/services/polo-ai/`)

| Subsystem | Responsibilities & Exact Phase One Remediations |
| :--- | :--- |
| **Sandboxed Document & OCR Extraction** | Dedicated `arq` worker pool executing PDF/DOCX/PPTX/XLSX parsers (`pymupdf`/Docling/`python-docx`/`python-pptx`/`openpyxl`) inside OS-enforced subprocess sandboxes (`RLIMIT_AS=512MB`, `90s` wall-clock kill, stdout cap `max(4x input, 20MiB)`), automatic OCR fallback (`ocrmypdf` + `tesseract` when PDF text < 50 chars, or optional OmniParse), **fail-closed NDA Tier-D gate (`is_document_ai_safe` querying `polo.bid.document.nda_tier` pre-LLM and re-verified against TOCTOU before legal scan)**, and **active pre-LLM PII detector** (activating legacy dead `pii-detector.ts` logic checking phone, email, passport, credit card, French NIR, IBAN!). |
| **5-Provider LLM Router & Dust Executor** | SERUM-gated (`model_router`, `prompt_library`) provider-neutral completion client supporting all **5 direct LLM families** (`claude` Anthropic `/v1/messages`, `openai` `/chat/completions`, `kimi` Moonshot, `nvidia_nim`, `gemma`/Ollama) plus **Dust** workspace conversations. Wraps all untrusted text in `<untrusted_document>` / `<untrusted_user_input>` XML safety envelopes, enforces org daily `ai_cost_cap_daily_micros`, returns `UNAVAILABLE` (never `0%` bad!) on provider outage, and writes EU AI Act Art. 50 `polo.ai.invocation` records (SHA-256 hashes + PII-scrubbed 200-char snippets). |
| **Cohere Embeddings & `pgvector` Hybrid Retrieval** | Calls Cohere `embed-multilingual-v3.0` (1024-dim), deduplicates by `content_hash`, upserts into `polo_vector_embeddings` (HNSW `vector_cosine_ops`), and runs hybrid reference/story matching using exact formula `0.55*cosine + 0.20*keyword + 0.15*tag + 0.10*recency` (`RECENCY_HALF_LIFE_DAYS=365`, `DEFAULT_TOP_K=5`). |
| **10-Stage RFP Automation Pipeline** | Executes the full 9-phase/10-queue DAG via Redis `Arq`: `orchestrate` → `requirement_extract` → `embed_requirement` + `story_match` → `section_planning` → *[Human Gate 1: `approve-drafting`]* → `section_draft` → `legal_scan` (5 personas: Legal, Finance, Marketing, PreSales, BidMgr) → `proposal_compile` → `qa_review` → *[Human Gate 2: `rfp-approve`]* → `compliance_fill` (propose-only via Rust `polo-engine` `BidFact` scorer). **Fixes legacy bug:** reads `approval_confirmed=True` properly from Gate 2 and persists `evidence_kinds` onto every `polo.bid.fact`. Publishes phase transitions to Redis Pub/Sub for zero-lag SSE streaming. |
| **Multi-Agent Crew Runner** | Executes `polo.crew` (`sequential` / `hierarchical`) tasks via Direct LLM or Dust agents, enforcing SERUM `agents` concurrency cap, cooperative cancellation, and stuck-run reaping. |
| **Predictive ML Scoring (XGBoost / LogReg)** | Native Python `scikit-learn` + `xgboost` training pipeline (weekly scheduled + on-demand per company), saving versioned artifacts to S3 (`polo.predictive.model`), computing win-probability & lead-propensity scores with SHAP/coefficient feature drivers into `polo.predictive.score` and updating `crm.lead.probability`. Eliminates Node→Python subprocess spawning and pure-JS `simple-statistics` compromises. |
| **Call Intelligence & Enrichment Research** | Fetches Zoom/Teams/Twilio recordings to S3, runs Deepgram Nova-3 diarized transcription, executes SERUM-gated LLM call analysis (`polo.call.summary` + human-gated `polo.ai.insight(status='pending')`), and runs SSRF-safe competitor research (USAspending + Tavily + cite-or-omit URL verification). |

### 4.5 Focused React Pre-Sales Cockpit SPA (`odoo-platform/web/`)

| Dimension | Target Design & Parity Rules |
| :--- | :--- |
| **Signature Pre-Sales UX Preserved** | Retains Polo's Apple-HIG light/dark aesthetic (`--brand-primary: #006b4f`, 8px grid, WCAG 2.2 AA ≥4.5:1 / ≥3:1, 44×44px targets, `prefers-reduced-motion`), 7 i18n locales (`en`, `fr`, `es`, `pt`, `it`, `zh`, `ar` RTL), PWA shell (`manifest.json` + API-bypassing SW), 56px collapsible icon rail + starred/recent account shortcuts, Command Palette (`⌘K`), 21-block Account 360° Cockpit (with Internal vs External provenance badges), Bid/No-Bid 10-Criteria Matrix, RFP Live SSE Pipeline & Propose-Only `BidFact` Review Strip, Collaborative TipTap/Yjs Proposal Composer, KAM Cockpit, Pipeline Kanban, and Settings Hub. |
| **Odoo 18 Web Client Deep-Link Split** | Commodity back-office, ad-hoc BI Pivot/Graph analysis, Customer Success Kanban/List/Form views, Service Desk queues, Calendar full CRUD, QWeb report previews, Custom Object/Field schema builders, GDPR Art. 17/20 Admin consoles, and opt-in Sales/Accounting screens link cleanly to native **Odoo 18 Web Client** (`/odoo/...`) sharing SSO session context — eliminating ~40% of legacy hand-built admin screens while keeping every Pre-Sales Cockpit workflow lightning-fast. |
| **Legacy Frontend Debt Eliminated** | (1) Single unified `table-kit` + `nuqs` URL state + URL-bound `<Sheet>` drawers across all SPA lists (retiring 2 legacy table kits); (2) Strict Tailwind v4 utility tokens (eliminating 9,393 LOC hand-written CSS); (3) Fixes `isShellLess` bug on `/book/:slug` & `/sso-callback`; (4) Removes triple-nested `<PageTransition>`; (5) Decomposes 3,495-LOC `TechStackCard.tsx` into modular sub-components < 300 LOC; (6) Eliminates transitive Redux Toolkit (replacing Recharts where needed or isolating clean chart layer); (7) Removes orphaned `AgentProviderCredentialsCard.tsx` and fixes `/custom-objects/:id` param bug & `yjs-client.ts` cross-origin WS URL bug. |

---

## 5. Service Responsibility Matrix (RACI / Ownership)

| Domain / Capability | System of Record (Write Owner) | Edge / Protocol Handler | Heavy Compute / AI / Crypto | Primary User Interface |
| :--- | :--- | :--- | :--- | :--- |
| **Tenancy (`res.company`), Users, Unified RBAC (`res.groups`), `UserGroup` Country Scope** | **Odoo 18 (`polo_core`)** | Go `polo-gateway` (AuthN/AuthZ cache + Clerk webhook) | Rust `polo-engine` (HMAC/hash) | Odoo Admin + SPA Settings |
| **Accounts (`res.partner`), Contacts, Leads, Opportunities (`crm.lead`), Pipeline Stages, Territories** | **Odoo 18 (`crm`, `contacts`, `polo_core`, `polo_bid`)** | Go `polo-gateway` (`/api/v1/*`, 34 MCP tools) | Rust `polo-engine` (PII crypto, fuzzy dedup) | SPA Cockpit + Odoo CRM |
| **Bid/No-Bid Matrix, MemOS (L1/L2/L3), Competitors, Win/Loss, Forecasts** | **Odoo 18 (`polo_bid`)** | Go `polo-gateway` | Python `polo-ai` (AI Calibrate/Defend, Competitor research) | SPA Cockpit (`/bid-matrix`, `/win-loss`) + Odoo |
| **RFP Documents, Versions, Chunks, Requirements, Compliance Matrix, Proposals, References** | **Odoo 18 (`polo_rfp`)** + `polo_vector_embeddings` (PG) | Go `polo-gateway` (Presign S3, SSE stream, MCP `spotlight_ref`) | Python `polo-ai` (OCR, 10-stage pipeline, Cohere) + Rust `polo-engine` (chunking) | SPA Bid Workspace (`/rfp/:id/pipeline`, `/proposals`) |
| **Propose-Only `BidFact` Ledger, Citations & Calibration Decisions** | **Odoo 18 (`polo_rfp`)** | Go `polo-gateway` (`/api/v1/bid-facts/*`) | **Rust `polo-engine`** (exact Noisy-OR scorer & SHA-256 normalizer) + Python `polo-ai` (extraction) | SPA `BidFact` Review Strip |
| **KAM Cockpit (Consultants, Sessions, Drafts, Initiatives, ABC Handoffs, Prospections)** | **Odoo 18 (`polo_kam`)** | Go `polo-gateway` (REST + 8 MCP `kam_*` tools) | Rust `polo-engine` (consultant PII crypto) + Python `polo-ai` (session extraction → `pending` draft) | SPA `/kam` + Odoo KAM views |
| **Account 360° Intel, Enrichment, Overrides, Tech Stack, Signals, Contracts/Rate Cards, Comitology, Cross-Sell** | **Odoo 18 (`polo_account_intel`)** | Go `polo-gateway` (Apollo/Seamless/Sillage/OpenData/SharePoint/360L sync) | Python `polo-ai` (MSA rate-card OCR, insight drafting → `pending`) | SPA `/accounts/:id` (21 blocks) + Odoo |
| **SERUM AI Control Plane, Multi-Agent Crews, AI Assistant & EU AI Act Art. 50 Audit** | **Odoo 18 (`polo_serum`)** | Go `polo-gateway` (Fail-closed Redis SERUM cache, MCP gate) | Python `polo-ai` (5-LLM router, Dust, Crews, AI Assistant) | SPA `/serum`, `/agent-studio` + Odoo SERUM |
| **Omnichannel Mail, Calendar, Public Booking, Calls, SMS, Slack, Workflows, Webhooks** | **Odoo 18 (`mail`, `calendar`, `base_automation`, `polo_comms`)** | **Go `polo-gateway`** (Inbound raw-byte webhooks, SSRF-pinned egress, OAuth & delta sync) | Python `polo-ai` (Deepgram Nova-3 + LLM call analysis) + Rust `polo-engine` (token encryption) | SPA `/calendar`, `/calls`, `/book/:slug` + Odoo Mail/Cal |
| **Document Templates & E-Signatures (Internal + DocuSign)** | **Odoo 18 (`polo_esign`)** | Go `polo-gateway` (Rate-limited `/sign/:token`, DocuSign OAuth & Connect webhook) | **Odoo QWeb / WeasyPrint** (native PDF) | SPA `/sign/:token` + Odoo `polo_esign` |
| **Customer Success (Health, Churn, NPS, Renewals, Expansion) & Service Desk** | **Odoo 18 (`polo_cs`)** | Go `polo-gateway` (`/api/v1/cs/*`, `/public/nps/:token`, `/service-desk/*`) | Odoo `ir.cron` + Go NPS HMAC verification | **Odoo 18 Native UI (Kanban/Tree/Form/Graph)** + SPA links |
| **Realtime Presence, Entity Locks & Yjs Collaborative Editing** | Redis (ephemeral presence/locks) + `polo_yjs_*` (PG) | Go `polo-gateway` (WS `/api/realtime`, `/api/yjs-sync` router) | **Rust `polo-engine`** (`yrs` CRDT merge, AES-GCM encryption, compaction) | SPA TipTap Editor + Presence Avatars |
| **Immutable Audit Log, GDPR Art. 17/20, Bulk Migrations & Opt-In Q2C ERP** | **Odoo 18 (`polo_core`, `sale_management`, `account`)** | Go `polo-gateway` (Mutation audit safety-net, CSV/SF/HS ETL, S3 NDJSON export) | Rust `polo-engine` (PII crypto) | Odoo Admin (GDPR / Audit / Sales / Accounting) + SPA |

---

## 6. Network & Security Boundary Architecture

### 6.1 Security Perimeter & Trust Boundary Diagram

```mermaid
flowchart TB
    subgraph Untrusted["Zone 0: Public Internet (Untrusted)"]
        UserBrowser["Authenticated Users\n(SPA & Odoo Web)"]
        PublicVisitors["Unauthenticated Public\n(/sign/:token, /book/:slug,\n/public/nps/:token, /track/email/*)"]
        PartnerHooks["External Webhook Emitters\n(Dust, Clerk, Slack, Twilio,\nZoom, Teams, Graph, DocuSign)"]
        McpExternal["Authorized Dust / MCP Agents\n(Bearer API Key + Scopes)"]
    end

    subgraph DMZ["Zone 1: Edge DMZ (TLS 1.3 Termination + WAF)"]
        WAF["Azure Front Door Premium + WAF / Nginx\n- DRS 2.1 + Bot Protection\n- Strict CORS, CSP, HSTS, X-Frame-Options\n- IP Restrictions blocking direct origin bypass\n- WS Upgrade + 30m SSE + 50MiB RFP cap"]
    end

    subgraph AppNet["Zone 2: Private Application Subnet (No Public IP)"]
        GoEdge["Go polo-gateway\n- Fail-Closed AuthN/AuthZ + Redis Rate Limits\n- Raw-Byte HMAC / Svix / clientState Verify\n- SSRF-Pinned Outbound Dialer (No Private IPs)\n- SERUM Policy Cache (Fail-Closed)"]
        OdooApp["Odoo 18.0 Community\n- Mandatory company_id ir.rule on all models\n- Res.Groups 14 Roles x 53 Perms\n- Human-Only Gates (API Keys, Drafts, GDPR)\n- QWeb / WeasyPrint PDF (No Chromium)"]
        RustSvc["Rust polo-engine (Internal-Only gRPC)\n- Validated APP_SECRET + HKDF-SHA256\n- AES-256-GCM PII & Token Crypto\n- Noisy-OR BidFact + yrs CRDT"]
        PySvc["Python polo-ai (Internal-Only + Sandbox)\n- Subprocess Resource Limits (90s / 512MB)\n- Fail-Closed NDA Tier-D Gate\n- Pre-LLM PII Detector + XML Prompt Safety"]
    end

    subgraph DataNet["Zone 3: Private Data Subnet (Private Endpoints Only)"]
        PGSec[("PostgreSQL 16 + pgvector\n- PostgreSQL RLS Policies on company_id\n- Immutable polo_audit_log Trigger\n- REVOKE UPDATE/DELETE on Audit\n- TDE + 35d Geo-Backup")]
        RedisSec[("Redis 7\n- TLS 1.2+ & Auth Password\n- Org-Prefixed Cache Keys\n- Fail-Closed Rate Limits & Locks")]
        Vault["Key Vault / Secrets Manager\n- PII_ENCRYPTION_MASTER_KEY\n- INTEGRATION_TOKEN_KEY\n- APP_SECRET | NPS_TOKEN_SECRET"]
        S3Sec[("S3 Object Storage\n- orgs/<company_uuid>/ Prefix Guard\n- KMS Encryption + Presigned URLs")]
    end

    UserBrowser --> WAF
    PublicVisitors --> WAF
    PartnerHooks --> WAF
    McpExternal --> WAF

    WAF -->|"Origin Header Verified"| GoEdge
    WAF -->|"/odoo, /web"| OdooApp

    GoEdge -->|"Internal mTLS / Private VNet"| OdooApp
    GoEdge -->|"Internal gRPC"| RustSvc
    GoEdge -->|"Internal HTTP + Redis"| PySvc
    PySvc -->|"Internal gRPC"| RustSvc
    PySvc -->|"Internal RPC"| OdooApp

    OdooApp --> PGSec
    GoEdge --> PGSec
    GoEdge --> RedisSec
    RustSvc --> PGSec
    RustSvc --> RedisSec
    PySvc --> PGSec
    PySvc --> RedisSec
    GoEdge --> S3Sec
    PySvc --> S3Sec
    AppNet -. "Managed Identity / Secret Mount" .-> Vault
```

### 6.2 Mandatory Security & Wiring Defect Remediation Matrix

Every critical security vulnerability and production wiring bug verified in Phase One is **eliminated by architecture**:

| Defect ID | Phase One Verified Bug | Target Architecture Fix | Enforcement Gate |
| :--- | :--- | :--- | :--- |
| **SEC-01** | Non-admin roles (`SDR`, `Sales`, `AE`, `CS`, `Sales Manager`) held `integrations:write` and could mint admin-scope API keys via `POST /api/v1/integrations/api-keys`; `'kam'` scope unmintable. | Split personal OAuth connect permissions from org API-key administration. `polo.api.key` creation enforces **`Admin` role + `require_human_actor()` + strict subset validation (`requested_scopes ⊆ caller_permissions`)** and explicitly allows `'kam'` scope minting. | Automated privilege-escalation & `'kam'` scope tests in `polo-gateway` + `polo_core`. |
| **SEC-02** | Silent all-zero `APP_SECRET` (`'0'.repeat(64)`) in `yjs-persistence.service.ts`; `NPS_TOKEN_SECRET` default `'change-me-in-production'`. | **Fail-closed startup validation** across Rust `polo-engine`, Go `polo-gateway`, Python `polo-ai`, and Odoo `polo_core`: production refuses to boot if `APP_SECRET`, `PII_ENCRYPTION_MASTER_KEY`, `INTEGRATION_TOKEN_KEY`, or `NPS_TOKEN_SECRET` is absent, weak, or all-zero. Yjs uses per-company HKDF-SHA256 derived keys. | Boot-guard unit tests + CI startup assertions. |
| **SEC-03** | Zero PostgreSQL RLS policies; `AuditLog` immutability app-layer only; `GET /governance-meetings` & `GET /integrations/webhooks` lacked RBAC; `User.email` + 10 tables plaintext PII. | **Triple-layer isolation:** (1) Odoo `ir.rule` (`[('company_id', 'in', company_ids)]`) + `polo.access.group` country rules on every custom model; (2) PostgreSQL RLS policies (`app.current_company_id`) for all Go/Rust/Python direct SQL pools; (3) PostgreSQL `BEFORE UPDATE OR DELETE` immutability trigger + `REVOKE UPDATE, DELETE` on `polo_audit_log`. RBAC enforced declaratively on every route; Rust `polo-engine` extends field encryption + full GDPR Art. 17 `NULL` erasure. | Cross-company IDOR suite + SQL mutation rejection test on `polo_audit_log`. |
| **SEC-04** | Missing `@fastify/formbody` & `rawBody` (Zoom/Slack hashed `JSON.stringify`); Twilio TwiML skipped signature check when header omitted; DocuSign hardcoded sandbox `account-d.docusign.com`; `/sign/:token` lacked `10/hr` rate limit; `/track/email/click` lacked redirect allowlist. | Go `polo-gateway` buffers raw HTTP bytes before parsing on all 8 webhook routes, verifies `X-Twilio-Signature` unconditionally on TwiML, reads `DOCUSIGN_AUTH_HOST` from config, applies `10/IP/hr` Redis limiter to `/sign/:token`, and HMAC-signs + allowlist-validates `/track/email/click/:token`. | Webhook forged/missing/tampered-signature test suite. |
| **SEC-05** | MCP SERUM policy hardcoded `dryRun: true`; `sales_toolkits_list` omitted from `MCP_TOOL_SCOPES`; `rfp-compliance-fill` omitted `approvalConfirmed: true`; `BidFact` lacked `evidenceKinds` column. | Single shared 34-tool manifest in Go `polo-gateway` mapping `sales_toolkits_list → read` and passing actual caller `dry_run` flag to fail-closed SERUM evaluator; Python `polo-ai` forwards `approval_confirmed=True` from Gate 2; `polo.bid.fact` stores `evidence_kinds` populated by Rust `polo-engine` and copied to `polo.bid.fact.decision`. | MCP SERUM policy suite + ADR-0003/ADR-0004 E2E compliance tests. |
| **SEC-06** | Case-colliding RBAC roles `'Read-only'` (with `audit-log:read`!) vs `'Read-Only'`; `canViewAllRfps` checked Clerk claim instead of DB role; `pii-detector.ts` dead code; `BookingPage.slug` cross-org collision. | Unified single RBAC manifest in `polo_core` collapses duplicate viewer roles into one `Read-Only` role **excluding `audit-log:read`**; all authorization derives solely from DB `res.groups` (strict ADR-0001); Python `polo-ai` wires pre-LLM PII detector actively before every external LLM call; `polo.booking.page.slug` is globally unique (with org-prefixed public URL option). | RBAC matrix verification + pre-LLM PII redaction test. |
| **INFRA-01** | 14 double-prefixed routes (`/integrations/integrations/*`), `rewriteUrl` WS/OpenAPI collision, Nginx missing WS `Upgrade` headers & 30s SSE kill, `docker-compose.yml` `80:80` vs `8080`, ACA `ipSecurityRestrictions: []`, `server.redis` crash on migrations, headless Chromium inside API container. | Clean Go route table; hardened Nginx (`:8080`, WS `Upgrade`/`Connection`, `proxy_read_timeout 1800s` on SSE); ACA locked to `AzureFrontDoor.Backend` + `X-Azure-FDID`; Redis mandatory in Go migration workers; QWeb/WeasyPrint replaces Chromium completely. | Compose smoke test + WS/SSE Nginx integration test. |

---

## 7. Data Ownership, Inter-Service Contracts & Caching Rules

### 7.1 Authoritative Data Ownership Rules

1. **Odoo 18 ORM is the Single Transactional Write Owner** for all business domain entities across all 9 `polo_*` addons. Go `polo-gateway` and Python `polo-ai` mutate Odoo business models exclusively through Odoo's authenticated internal RPC/JSON-HTTP service interface (`POST /polo/internal/v1/...` or JSON-RPC `/jsonrpc`) executing inside Odoo's ORM transaction boundary so `ir.rule`, `@api.constrains`, computed fields (`value_micros ↔ expected_revenue`), `mail.thread` Chatter, `base_automation` triggers, and `polo.audit.log` hooks **never get bypassed**.
2. **Designated High-Throughput Polyglot Storage Tables (Strictly Isolated):** Only three specialized non-ORM table families in PostgreSQL 16 are written directly by Rust/Python using parameterized `pgx`/`asyncpg` queries inside PostgreSQL RLS sessions (`SET LOCAL app.current_company_id = $1`):
   - `polo_vector_embeddings` — owned by Python `polo-ai` (1024-dim HNSW `vector(1024)` embeddings referencing `polo_reference.id` / `polo_rfp_requirement.id` with `ON DELETE CASCADE`).
   - `polo_yjs_documents` & `polo_yjs_updates` — owned by Rust `polo-engine` (encrypted binary CRDT state + incremental updates).
   - `polo_audit_log` — append-only `INSERT` allowed from Odoo ORM and Go `polo-gateway` safety-net middleware (protected by PostgreSQL `BEFORE UPDATE OR DELETE` trigger preventing any modification or deletion).
3. **Read-Optimized Projections:** For sub-50ms high-concurrency read paths (e.g., `/api/v1/crm/dashboard`, `/api/v1/opportunities` list, `/api/v1/search`, MCP read queries), Go `polo-gateway` may read PostgreSQL **read-only views** via a dedicated least-privilege `polo_ro` DB role that enforces **PostgreSQL RLS (`FORCE ROW LEVEL SECURITY`)** bound to `(company_id, allowed_countries)`.

### 7.2 Caching, Locking & Invalidation Rules (Redis 7)

| Cache / State Key Pattern | Owner | TTL | Invalidation / Safety Rule |
| :--- | :--- | :--- | :--- |
| `polo:auth:jwt:<sha256>` | Go `polo-gateway` | `60s` | JWT signature & `SSO_ALLOWED_EMAIL_DOMAINS` verified on **every** request; only DB user/company resolution cached. |
| `polo:rbac:<company_id>:<user_id>` | Go `polo-gateway` | `30s` (LRU 20k) | Epoch-bumped on Redis Pub/Sub `polo:rbac:invalidate` whenever Odoo writes `res.groups` or `polo.access.group`. |
| `polo:serum:<company_id>:<env>:<type>:<key>` | Go `polo-gateway` + Python `polo-ai` | `60s` | **Fail-closed on miss/DB error**; immediately invalidated via Redis Pub/Sub `polo:serum:invalidate` on `polo.serum.config.version` publish/rollback. |
| `polo:uuid_map:<company_id>:<model>:<uuid>` | Go `polo-gateway` | `15m` | Immutable once created (`legacy_uuid` never changes); evicted on hard purge/GDPR teardown. |
| `polo:resp:<company_id>:<scope_tag>:<hash>` | Go `polo-gateway` | `30s–120s` | Org-scoped index set automatically flushed on any 2xx mutation in that `company_id`. |
| `polo:idemp:<company_id>:<user_id>:<key>` | Go `polo-gateway` | `24h` (`30s` NX lock) | SHA-256 body fingerprint (`409` on mismatch); **fail-closed `503`** in prod when Redis down. |
| `polo:rl:api:<company_id>:<user_id>` & `polo:rl:mcp:<key_hash>:{m,h}` | Go `polo-gateway` | `60s` / `3600s` | Sliding window; MCP enforces `60/min` + `600/hr` **fail-closed** in prod. |
| `polo:oauth:lock:<company_id>:<user_id>:<provider>` | Go `polo-gateway` | `15s` NX | Single-flight distributed lock preventing concurrent refresh-token rotation races. |
| `polo:comm:quota:<company_id>:<channel>:<utc_day>` | Go `polo-gateway` | `48h` | Atomic Redis Lua reservation (Email `500/user`, `50k/org`; SMS `100/user`, `10k/org`, `$500/day` micros cap) with rollback on send error; fail-closed `503` in prod. |
| `polo:presence:org:<company_id>` & `polo:lock:<company_id>:<entity>` | Go `polo-gateway` | `45s` / `120s` | Single unified WS presence & entity edit lock store (eliminates dual DB/Redis split-brain). |

---

## 8. Complete 66-Feature Disposition Matrix (`F01`–`F66`)

Every single feature from `docs/reverse-engineering/FEATURE_INVENTORY.md` (`F01`–`F66`) is deterministically placed into categories:
- **A** = Native Odoo 18 Community core (`base`, `web`, `mail`, `bus`, `contacts`, `crm`, `calendar`, `project`, `sale_management`, `account`, `base_automation`, `auth_oauth`, `portal`, `utm`)
- **B** = Custom Odoo 18 Addon (`polo_core`, `polo_bid`, `polo_rfp`, `polo_kam`, `polo_account_intel`, `polo_serum`, `polo_comms`, `polo_esign`, `polo_cs`)
- **C** = Go `polo-gateway`
- **D** = Rust `polo-engine`
- **E** = Python `polo-ai`
- **F** = Focused React Pre-Sales Cockpit SPA
- **RETIRE** = Explicitly retired dead/vaporware/broken sub-surface (zero functional loss)

| ID | Feature | Original Status | Target Category | Exact Target Owner(s) | Key Target Improvement / Notes |
| :-: | :--- | :--- | :---: | :--- | :--- |
| **F01** | Org Dashboard & Account 360° Cockpit | Shipped | **F + B + C** | `web` + `polo_account_intel` + `polo_core` + `polo-gateway` | All 21 blocks with Internal vs External provenance badges; eliminates N+1 fan-out & 3,495-LOC `TechStackCard`. |
| **F02** | Navigation Rail, Topbar, MobileNav & Account Shortcuts | Shipped | **F + A** | `web` + Odoo `web` | 56px `#006b4f` rail + starred/recent shortcuts + deep-links to native Odoo views. |
| **F03** | Global Search, Command Palette (`⌘K`) & Quick Add | Shipped | **F + C + A** | `web` + `polo-gateway` + PostgreSQL `pg_trgm` | Cross-entity search (`<150ms` P95) over RLS-scoped read views. |
| **F04** | Saved Views & Shareable `nuqs` URL List-State | Partial | **F + A + B** | `web` (`nuqs`) + `ir.filters` / `polo.saved.view` (`polo_core`) | Completes `nuqs` merge-law adoption across all SPA list views. |
| **F05** | Dense Table-Kit, Inline Editing, Bulk Actions & Undo Stack | Partial | **F + A** | `web` (unified `table-kit`) + Odoo List view | Consolidates 3 legacy table kits into 1 accessible `table-kit`. |
| **F06** | URL-Bound Record Sheets / Drawers (`?record=`) | Partial | **F** | `web` (`Sheet` + `useSheetParam`) | Expands `?record=` slide-over sheets from 1 page to Opportunities, Proposals, References, BidFacts, KAM. |
| **F07** | Mobile PWA, Offline Cache, i18n (7 Locales + RTL) & Dark Mode | Shipped | **F + A** | `web` (PWA + `i18next` 7 locales) + Odoo i18n | Strict WCAG 2.2 AA dark/light Tailwind v4 tokens; fixes chunk-rot & SW API bypass. |
| **F08** | Onboarding Templates, Sample Data, Quick Start & Product Tour | Shipped | **B + F** | `polo_core` (`polo.onboarding`) + `web` | 4 vertical templates (`agency`, `b2b_saas`, `enterprise`, `inside_sales`), idempotent seed & purge. |
| **F09** | Help Center Drawer & Global Keyboard Shortcuts | Shipped | **F + B** | `web` + `polo_core` | Keyboard-only `?` modal and help feedback storage. |
| **F10** | Companies, Account Hierarchy & Account Enrichment | Shipped | **A + B + C + E** | `contacts` (`res.partner`) + `polo_account_intel` + `polo-gateway` + `polo-ai` | **Consolidates 4 overlapping legacy company surfaces** onto `res.partner (is_company=True)` + provenance & overrides. |
| **F11** | Accounts Directory (All / Key / Top Leaderboard) | Shipped | **A + B + F** | `res.partner` + `polo_kam` + `polo_account_intel` + `web` | Unified tier (`standard`/`key`/`top`) & leaderboard without split-brain account keys. |
| **F12** | Contacts & Opportunity Decision Unit | Shipped | **A + B + D** | `res.partner (is_company=False)` + `polo_bid` (`polo.decision.unit`) + `polo-engine` (PII) | Full buying-center influence/sentiment + Rust AES-256-GCM PII encryption. |
| **F13** | Leads, Conversion & Lead Stage Rot | Partial | **A + B** | `crm` (`crm.lead type='lead'`) + `polo_bid` (`polo.lead.rot.config`) | Atomic conversion preventing double-mint (`409`); native Odoo `ir.cron` lead-rot alerts. |
| **F14** | Duplicate Detection & Entity Merge | Shipped | **A + B + D** | `base.partner.merge.automatic.wizard` + `polo_core` + `polo-engine` (fuzzy scoring) | Audited merge preserving all child opportunities, activities, contracts, and KAM records. |
| **F15** | Opportunities CRUD & 360° Opportunity Intelligence | Shipped | **A + B + F** | `crm` (`crm.lead type='opportunity'`) + `polo_bid` + `web` | `OPP-xxxx` `ir.sequence`, exact `value_micros ↔ expected_revenue`, grounded brief (`crm-grounded-v1`). |
| **F16** | Pipeline Kanban Board & Configurable Stages | Partial | **A + B + F** | `crm` (`crm.stage`, `crm.lead`) + `polo_bid` (`polo.pipeline`) + `web` | 7 canonical stages configurable per company; removes 50-deal Kanban hard cap via windowed fetch. |
| **F17** | Tasks, Activities, Notes, Comments & `@Mentions` | Shipped | **A + B** | `mail` (`mail.activity`, `mail.message`) + `project.task` + `polo_core` (`polo.comment`, `polo.mention`) | Consolidates Note/Activity/Comment fragmentation onto Odoo Chatter + linked tasks. |
| **F18** | Territories, World Map & Lead Routing Rules | Shipped | **A + B + F** | `crm.team` + `polo_core` (`polo.territory`, `polo.lead.routing`) + `web` | Priority + atomic round-robin routing + country access-scope integration. |
| **F19** | Tags & AI Tag Suggestions | Stub/Heuristic | **A + B + E** | `crm.tag` + `res.partner.category` + `polo_core` + `polo-ai` | Unified Odoo tags + semantic/LLM tag suggestions backed by `polo-ai`. |
| **F20** | Custom Fields | Partial | **A + B** | `ir.model.fields` + `polo_core` (`polo.custom.field`, `polo.custom.field.value`) | Per-company typed custom fields validated server-side & surfaced in Odoo + SPA. |
| **F21** | Custom Objects | Partial | **A + B** | `ir.model` + `polo_core` (`polo.custom.object*`) | Fixes `/custom-objects/:id` param bug & `RequireAdmin` mismatch; full RBAC enforcement. |
| **F22** | Bid/No-Bid 10-Criteria Matrix & MemOS Trace Engine | Shipped | **B + E + F** | `polo_bid` (`polo.bid.score`, `polo.memos.*`) + `polo-ai` + `web` | Exact 10-criteria weights=100 math + L1/L2/L3 MemOS calibration + Manager override escalation. |
| **F23** | Smart Document Intake & Sandboxed OCR Extraction | Shipped | **E + D + B + F** | `polo-ai` (sandboxed OCR) + `polo-engine` (chunking) + `polo_rfp` (`polo.document.extraction`) + `web` | 90s/512MB OS sandbox + `ocrmypdf`/`tesseract`/OmniParse + review gate before commit. |
| **F24** | RFP Automation Engine (10-Queue Pipeline, pgvector & SSE) | Shipped | **E + B + C + F** | `polo-ai` (`Arq` 10-stage DAG) + `polo_rfp` (`polo.rfp.orchestration`) + `polo-gateway` (SSE) + `web` | Real-time Redis Pub/Sub SSE stream (fixing 30s Nginx kill) + 5-min stuck-run reaper. |
| **F25** | Bid Workspace, Compliance Matrix & Propose-Only `BidFact` Ledger | Shipped | **B + D + E + F** | `polo_rfp` (`polo.bid.fact*`, `polo.compliance.row`) + `polo-engine` (Noisy-OR) + `polo-ai` + `web` | **Fixes both legacy bugs:** stores `evidence_kinds` on `polo.bid.fact` & forwards `approval_confirmed=True`. |
| **F26** | Proposals Composer & Sections Management | Shipped | **B + D + E + F** | `polo_rfp` (`polo.proposal`, `polo.proposal.section`) + `polo-engine` (`yrs`) + `polo-ai` + `web` | Grounded AI drafting, collaborative `yrs` editing, approval workflow, DOCX/QWeb PDF export. |
| **F27** | Project References Library & Spotlight Ref | Stub/Heuristic | **B + E + C + F** | `polo_rfp` (`polo.reference` + `polo_vector_embeddings`) + `polo-ai` (Cohere) + `polo-gateway` (MCP) + `web` | **Consolidates `Reference` + `ProjectReference`** with SpotlightRef validation workflow & hybrid vector search. |
| **F28** | Competitor Radar & Automated Competitor Research | Shipped | **B + E + F** | `polo_bid` (`polo.competitor`, `polo.competitor.insight`) + `polo-ai` + `web` | SSRF-safe USAspending/Tavily research + cite-or-omit URL guard + atomic superseding. |
| **F29** | Win/Loss Review & Org-Wide Loss Pattern Flagging | Shipped | **A + B + F** | `crm.lost.reason` + `polo_bid` (`polo.win.loss`) + `web` | Indexed dominant loss-reason aggregation & org-wide alert flagging. |
| **F30** | Sales Toolkits Store, 360Learning LMS & SharePoint Import | Shipped | **B + C + F** | `polo_account_intel` (`polo.sales.toolkit`) + `polo-gateway` (SharePoint/360L + MCP) + `web` | Fixes `sales_toolkits_list` SERUM scope (`read`); mock-verified 360L pending live creds. |
| **F31** | Sector / Vertical Presence View & FTE Volumetrics | Shipped | **B + F** | `polo_account_intel` (`polo.sector.metric`) + `web` | Vertical coverage & FTE volumetrics with account/opportunity drilldown. |
| **F32** | Cross-Sell Whitespace Matrix & Actions | Shipped | **B + F** | `polo_account_intel` (`polo.cross.sell`) + `web` | Strict `res.partner` FK replacing normalized `accountKey` slug. |
| **F33** | Contract Agreements, MSA Rate-Card Extraction & Governance Comitology | Shipped | **B + E + F** | `polo_account_intel` (`polo.contract.agreement`, `polo.governance.*`) + `polo-ai` (OCR) + `web` | **Fixes missing RBAC & country scope on `GET /governance-meetings`**; strict `res.partner` FK. |
| **F34** | KAM Cockpit: Accounts, Initiatives, Consultants, Tasks & Reports | Shipped | **B + D + F** | `polo_kam` + `polo-engine` (consultant PII) + `web` | 4-stage fixed `InitiativeStage` + strict transitions + optimistic lock + KAM KPI reports. |
| **F35** | KAM Sessions, Transcript Drafts, ABC OM Handoffs & Prospections | Shipped | **B + C + E + F** | `polo_kam` + `polo-gateway` (MCP `kam` tools) + `polo-ai` + `web` | Strictly human-gated `polo.kam.session.draft` + atomic `crm.lead` conversion + ABC JSON export. |
| **F36** | Open-Web Signals, Sillage Buying Intent & InfoSearch Leads | Stub/Heuristic | **B + C + F** | `polo_account_intel` (`polo.buying.signal`) + `polo-gateway` + `web` | Wires Sillage into Opportunity 360° & Account Cockpit UI (fixing backend-only gap). |
| **F37** | Custom Analytics Dashboards, Report Builder & Scheduled Reports | Shipped | **A + B + F** | Odoo Pivot/Graph + `polo_core` (`polo.analytics.*`) + `web` | Parameterized report DSL, 10 charts, saved dashboards, `ir.cron` scheduled execution. |
| **F38** | Legacy Canned CRM Reports (`/reports/*`) | Shipped | **A + C** | `crm.lead.report` + `polo-gateway` | Backward-compatible `/api/v1/reports/*` backed by Odoo SQL views & `read_group`. |
| **F39** | Team Workload & Owner Capacity Drilldown | Shipped | **B + C + F** | `polo_bid` / `polo_core` SQL view + `polo-gateway` + `web` | Open bid volume, weighted pipeline, active/overdue tasks per owner. |
| **F40** | Sales Forecasts & Pipeline Projections | Shipped | **A + B + F** | `crm.lead` + `polo_bid` (`polo.forecast`) + `web` | Exact `amount_micros` commitment categories + historical attainment charts. |
| **F41** | AI Assistant & Multi-LLM Provider Credentials | Stub/Heuristic | **E + B + C + F** | `polo-ai` (5-LLM router + Dust) + `polo_serum` + `polo_comms` (encrypted vault) + `polo-gateway` (SSE) | All 6 actions streaming over SSE, 5 direct LLM families + Dust, EU AI Act logging. |
| **F42** | Multi-Agent Crews & Agent Studio | Feature-Flagged | **E + B + F** | `polo-ai` (Crew runner) + `polo_serum` (`polo.crew*`) + `web` | Adds strict PostgreSQL FKs missing in legacy `schema.prisma`; SERUM concurrency cap. |
| **F43** | Predictive ML Lead & Deal Scoring | Shipped | **E + B** | `polo-ai` (`scikit-learn`/`xgboost`) + `polo_bid` (`polo.predictive.*`) | Native Python ML training & inference (kills Node→Python subprocess & `simple-statistics`). |
| **F44** | SERUM AI Governance Control Plane & Mission Control | Feature-Flagged | **B + C + F** | `polo_serum` + `polo-gateway` (fail-closed policy cache) + `web` | All 8 UI surfaces / 9 domains, secret-leak guard, 30d test evidence, fixes MCP `dryRun: true`. |
| **F45** | Calendar Two-Way Sync, Bid Deadlines & Public Booking | Partial | **A + B + C + F** | `calendar.event` + `polo_comms` (`polo.booking*`) + `polo-gateway` + `web` | **Fixes missing Calendar OAuth scopes, token refresh, slug collision & `/book/:slug` shell leak!** |
| **F46** | Voice/Video Calls, Recording, Transcription & AI Analysis | Shipped | **B + C + E + F** | `polo_comms` (`polo.call.*`) + `polo-gateway` (webhooks) + `polo-ai` (Deepgram + LLM) + `web` | Fixes Zoom raw-body HMAC, Twilio TwiML signature bypass; AI deal updates land `pending`. |
| **F47** | Email OAuth (Gmail / MS Graph), Email Send & Email Templates | Shipped | **A + B + C** | `mail` (`mail.mail`, `mail.template`) + `polo_comms` + `polo-gateway` | **Fixes double prefix, missing `public: true` callbacks, Gmail `historyId`, Graph pagination & `deltaState` clobber.** |
| **F48** | Email Open Pixel & Click Tracking (`track.ts`) | Dead/Unregistered | **C + B** | `polo-gateway` (`/api/v1/track/email/*`) + `polo_comms` (`polo.email.tracking`) | **Activated & hardened:** HMAC-signed click tokens + redirect validation (kills open redirect). |
| **F49** | Twilio SMS Messaging, Opt-In Consent & Spend Caps | Shipped | **B + C** | `polo_comms` (`polo.sms.*`) + `polo-gateway` (1 msg/s + Lua caps) | Fixes missing `formbody` parser; strict TCPA STOP/START consent & daily spend caps. |
| **F50** | Slack Integration (OAuth, Slash Commands & Events API) | Shipped | **C + B** | `polo-gateway` (raw-byte HMAC + delivery worker) + `polo_comms` (`polo.slack.*`) | Fixes double-prefix OAuth & Slack Events `JSON.stringify` HMAC bug; wires async Slack worker. |
| **F51** | Notifications Center, Email Alerts & Push Subscriptions | Partial | **A + B + C + F** | `mail.notification` + `bus.bus` + `mail.mail` (SMTP) + `polo_core` + `polo-gateway` (WS) + `web` | Real SMTP/Odoo email delivery replacing vaporware Resend; **retires dead `NativePushToken`/VAPID**. |
| **F52** | Document Templates & PDF Generation | Shipped | **A + B** | Odoo QWeb / WeasyPrint + `polo_esign` (`polo.document.template*`) | **Eliminates 400 MB headless Chromium inside API container.** |
| **F53** | E-Signatures (Internal Public Signing & DocuSign) | Shipped | **B + C + F** | `polo_esign` + `polo-gateway` (`/sign/:token`, DocuSign Connect) + `web` | Fixes DocuSign sandbox hardcode (`DOCUSIGN_AUTH_HOST`), wires real `10/IP/hr` limit & reminder emails. |
| **F54** | File Storage & Presigned Upload Pipeline | Shipped | **A + C** | `ir.attachment` + `polo-gateway` (S3 / Local FS presign) | Strict `orgs/<company_uuid>/` prefix isolation, MIME allowlist (no SVG), 50 MiB cap. |
| **F55** | Workflow Automation Engine | Shipped | **A + B + C** | `base_automation` + `polo_comms` (`polo.workflow*`) + `polo-gateway` | **Replaces stubbed `send_email`/`send_slack` actions with real delivery** + SSRF-pinned webhook dispatch. |
| **F56** | Real-Time Presence, Entity Locks & Yjs Collaborative Editing | Partial | **D + C + F** | `polo-engine` (`yrs` CRDT + validated `APP_SECRET`) + `polo-gateway` (unified WS) + `web` | **Eliminates broken dual presence stack, fixes Nginx WS headers & silent all-zero `APP_SECRET`!** |
| **F57** | AppFlowy Collaborative Workspace Iframe Embed | Feature-Flagged | **F + B** | `web` (`/workspace`) + `polo_core` (`polo.org.settings.appflowy_url`) | Preserved cleanly as opt-in feature-flagged embed. |
| **F58** | Customer Success Suite (Health, Churn, NPS, Renewals, Expansion) | Backend-Only | **B + C + A** | **`polo_cs` (full Odoo UI + crons!)** + `polo-gateway` (`/api/v1/cs/*`, `/public/nps/:token`) | **Upgraded from headless to full native Odoo Kanban/Tree/Form/Graph UI**; fail-fast `NPS_TOKEN_SECRET`. |
| **F59** | Service Desk Case Management | Shipped | **B + A + F** | `polo_cs` (`polo.service.case`) + `project` + `mail` + `web` link | Full SLA/priority/CSAT ticketing without Enterprise `helpdesk`. |
| **F60** | Auth (Clerk/SSO/API Keys), RBAC, Access Groups & Audit Log | Shipped | **A + B + C** | `auth_oauth` + `res.groups` + `ir.rule` + `polo_core` + `polo-gateway` | Fixes API key privilege escalation, `'Read-only'`/`'Read-Only'` collision, adds DB audit trigger + RLS. |
| **F61** | Settings Hub (16 Tabs), Org Settings, Feature Flags & Multi-Currency FX | Shipped | **A + B + F** | `res.config.settings` + `res.currency.rate` + `polo_core` (`polo.org.settings`) + `web` | All 16 settings tabs preserved; removes dead `.env` flags; daily FX `ir.cron`. |
| **F62** | Data Migration & Import (CSV, Salesforce CSV, HubSpot OAuth) | Shipped | **C + B** | `polo-gateway` (Go bulk importer) + `polo_core` (`polo.migration.*`) | Fixes undecorated `server.redis` crash + adds HubSpot OAuth refresh & task mapping + undo window. |
| **F63** | GDPR Art. 20 Tenant Export & Art. 17 Subject Erasure | Mixed | **B + C + F** | `polo_core` (`polo.gdpr.*` + Admin UI) + `polo-gateway` (S3 NDJSON streamer) | Enforces `require_human_actor()`, adds Admin UI for Art. 17, covers ALL PII tables with `NULL` erasure. |
| **F64** | Outbound Webhooks, Custom Plugins, Operational Monitoring & Public Demo Mode | Shipped | **C + B + A** | `polo-gateway` (SSRF-pinned webhooks, `/metrics`, `/livez`, `/readyz`, Demo door) + `polo_core` | Adds connect-time IP pinning, Prometheus/OTEL/Sentry telemetry, fail-closed Demo mode. |
| **F65** | ERP / Odoo MCP Presales Kit & Sales Orders / Quotations / Invoicing | Feature-Flagged / Removed | **A + B + C** | **Native `sale_management` + `account`** (opt-in per company) + `polo-gateway` (`/api/v1/integrations/erp/*` compat) | **Retires single-tenant `mcp-server-odoo` hack!** Native multi-company Odoo ERP replaces cross-tenant risk. |
| **F66** | MCP Server (34 Tools), Chrome Extension, Zapier, Polyglot SDKs, Marketing & Docs | Mixed | **C + F + RETIRE** | **Keep/Upgrade:** Go 34-Tool MCP Server, Chrome Extension (fixed `/api/v1`), Zapier REST-hooks via `polo_comms` + `base_automation`, OpenAPI 3.1 generated SDKs, static Marketing site.<br>**RETIRE:** Hand-written drifted `/deals` SDKs, dead `@bidstack/integrations`, 7 dead Prisma models, dead `apps/docs/` shell, `packages/twenty-bidstack/` *(untouched on disk per `AGENTS.md`)*. | 100% continuity for Dust/MCP & Chrome extension while eliminating dead/drifted artifacts. |

**Feature Coverage Verification:** `66 / 66` features (`F01`–`F66`) explicitly placed across categories `A`, `B`, `C`, `D`, `E`, `F`, and `RETIRE` with zero omissions.

---

## 9. Deployment Topology & Operational Standards

1. **Containerized Local & Self-Hosted Stack (`odoo-platform/deploy/docker-compose.yml`):**
   - `postgres` (`pgvector/pgvector:pg16`, private network, healthcheck `pg_isready`, initialized with `pgvector`, `pgcrypto`, `pg_trgm`, `citext`, RLS roles, and `polo_audit_log` trigger).
   - `redis` (`redis:7-alpine`, `--requirepass`, `--appendonly yes`, `--maxmemory-policy noeviction`).
   - `minio` (dev S3-compatible object store; swapped for AWS S3 / S3-compatible endpoint in prod).
   - `odoo` (`odoo:18.0` Community image with `weasyprint` + `odoo-platform/addons` mounted, workers > 0 in prod, proxy mode enabled, `--db_maxconn` tuned behind PgBouncer).
   - `polo-engine` (minimal scratch/distroless Rust binary, internal network only, fails fast if `APP_SECRET` or `PII_ENCRYPTION_MASTER_KEY` unset).
   - `polo-ai` (Python 3.12 slim FastAPI + separate `polo-ai-worker` `Arq` container with `ocrmypdf`/`tesseract`/`xgboost`, independently horizontally scalable from API traffic).
   - `polo-gateway` (minimal distroless Go binary serving `/api/v1/*`, `/mcp*`, `/webhooks/*`, WS, SSE, `/livez`, `/readyz`, `/metrics`).
   - `web` (`nginxinc/nginx-unprivileged:alpine` on port **`8080`** serving React SPA static assets + reverse-proxying `/api/*`, `/mcp*`, `/webhooks/*`, `/sign/*`, `/book/*` to `polo-gateway` with explicit WS `Upgrade`/`Connection` headers & 1800s SSE timeout, and `/odoo/*`, `/web/*`, `/longpolling/*` to `odoo`).
2. **Production Cloud Readiness (Azure Container Apps / Kubernetes):**
   - Azure Front Door Premium + WAF (`Prevention`, DRS 2.1) with strict `ipSecurityRestrictions` (`AzureFrontDoor.Backend` + `X-Azure-FDID` header validation) blocking direct Container App bypass.
   - Private VNet PostgreSQL 16 Flexible Server (Zone-Redundant HA, PgBouncer, 35-day geo-redundant backup, Managed Identity auth) + Azure Cache for Redis Premium (Private Endpoint) + Azure Key Vault (RBAC, purge protection) + internal-only ingress for `polo-engine`, `polo-ai`, and `mcp`.
   - Zero custom 20,000-LOC deploy-evidence ceremony scripts: standard CI gates (Gitleaks, Semgrep, Trivy, Checkov, Odoo test suite, Go/Rust/Python unit + contract tests, k6 performance baseline, Playwright E2E).
