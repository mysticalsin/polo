# Integration Register, Inbound MCP Catalog & BullMQ Worker Registry

> **Repository:** BidStack 360° / Polo PreSales (`mysticalsin/polo`)  
> **Audit Basis:** Direct static reverse-engineering of source code in `apps/`, `packages/`, `integrations/`, `docker-compose*.yml`, and `.env.example`, cross-checked against deterministic inventories (`worker_mcp_inventory.json`, `env_deps_inventory.json`).  
> **Ground Truth Policy:** Actual code supersedes `README.md`, `SPEC.md`, and `docs/*.md`. Every doc-vs-code contradiction is explicitly flagged. No secret values are recorded — only environment variable names, credential storage mechanisms, and auth schemes.

---

## Executive Summary & Verified Counts

| Dimension | Verified Count | Breakdown / Notes |
| --- | :---: | --- |
| **External & Ecosystem Integration Surfaces** | **34** | Grouped into 25 architectural sections below (`16` LIVE + `11` PARTIAL/FRAGILE + `7` STUB/UNREGISTERED/DEAD = `34`; includes 22 primary surfaces plus discovered providers: DocuSign, Deepgram, Cohere, 360Learning LMS, SharePoint Graph, Seamless.AI, Tech Stack MCP, Sillage, GDELT/Tavily/Open Data, Logo/Icon Proxies) |
| **Status: LIVE / Fully Implemented** | **16** | Dust, Direct LLMs (5 families), Cohere Embeddings, Clerk Auth/Webhooks, Outbound Partner Webhooks, Inbound MCP Server, Apollo (MCP+REST+GDELT), Seamless.AI, Tech Stack MCP, Sillage, Open Enrichment (Wikidata/SEC/USAspending/News/Logos), Competitor Research (USAspending+Tavily), OmniParse+OCR, S3/Local Storage, Exchange Rates (`open.er-api.com`), Observability (Sentry/Prometheus/OTEL) |
| **Status: PARTIAL / FRAGILE** | **11** | Odoo/ERP MCP (opt-in global single-tenant), MS Graph Mail/Calendar/Teams, SharePoint Graph (undoc env), Gmail + Google Calendar/Meet, Slack, Twilio SMS & Voice, Zoom, DocuSign (sandbox audience hardcoded + stub reminder worker), HubSpot Migration, 360Learning & InfoSearch (`TODO` live specs), SDKs & Chrome Extension (path/route drift) |
| **Status: STUB / MOCK / UNREGISTERED / DEAD** | **7** | Zapier (`routes/integrations/zapier.ts` unregistered), Email Open/Click Tracking (`routes/track.ts` unregistered), `@bidstack/integrations` package (dead), Resend/SMTP & Web Push VAPID (env-only), Datadog APM & Azure Blob Storage (unimplemented), SAM.gov & Companies House (catalog-only), Twenty Overlay (`packages/twenty-bidstack`, frozen/excluded) |
| **Inbound MCP Tools (`apps/mcp-server`)** | **34** | `19` core/legacy dotted tools + `7` canonical `crm_*` tools + `8` `kam_*` tools across 3 scopes (`read`, `write`, `kam`) |
| **Active BullMQ Workers (`apps/worker`)** | **49** | Registered across **36** `start*()` calls in `apps/worker/src/main.ts` (+ `startQueueDepthCollector`) |
| **Orphaned / Unconsumed BullMQ Queue Configs** | **6** | Defined in `packages/shared/src/queue-config.integrations.ts` with zero worker consumers (`email-pull-incremental`, `email-track-open`, `zapier-webhook`, `slack.send-message`, `slack.dm-user`, `predictive.score`) |

### Critical Bugs, Wiring Defects & Doc-vs-Code Contradictions Discovered

1. **Double `/integrations` Route Prefix Bug (`apps/api/src/server.routes.ts:270-277`)**: `gmailOAuthRoutes`, `microsoftMailOAuthRoutes`, `slackOAuthRoutes`, and `microsoftWebhookRoutes` are registered with `{ prefix: '/api/v1/integrations' }` while their internal route definitions ALREADY start with `/integrations/...`, mounting them at `/api/v1/integrations/integrations/...` instead of the `/api/v1/integrations/...` redirect/webhook URLs hardcoded inside those files.
2. **Unregistered Routes (`zapier.ts`, `track.ts`)**: `apps/api/src/routes/integrations/zapier.ts` and `apps/api/src/routes/track.ts` (`createTrackRoutes`) are NEVER registered in `server.routes.ts` or `server.ts`. Outgoing Gmail/Outlook HTML emails inject `<img src=".../track/email/open/:token">` pixels that 404.
3. **Missing `application/x-www-form-urlencoded` & `rawBody` Parsers**: `apps/api/src/server.ts` does NOT register `@fastify/formbody` or `fastify-raw-body`. Twilio SMS/Voice webhooks (`twilio.ts`, `calls-webhooks.ts`) expect form-encoded bodies without a formbody parser (unlike `slack-commands.ts` and `public-nps.ts` which register plugin-scoped parsers), while Zoom (`calls-webhooks.ts:74`) and Slack Events (`slack.ts:404`) fall back to `JSON.stringify(req.body)` for HMAC verification.
4. **No OAuth Flow for Google Calendar/Meet (`google_workspace`) or MS Calendar/Teams**: `GOOGLE_OAUTH_CLIENT_ID`/`SECRET`/`REDIRECT_URI` exist in `.env.example` ONLY (zero code references). `POST /api/v1/settings/microsoft/connect` always throws `503`. Calendar sync workers also never refresh expired access tokens.
5. **DocuSign Hardcoded to Sandbox (`account-d.docusign.com`)**: Both `apps/api/src/services/documents/signature.service.ts:78,92` and `apps/worker/src/queues/signatures.ts:108,121` hardcode the DocuSign demo OAuth host.
6. **Odoo Sidecar Missing from Docker Compose**: `docs/ODOO.md` documents a `--profile odoo` `mcp-server-odoo` service in `docker-compose.yml` and routes at `/api/integrations/odoo/*`. Neither `docker-compose.yml` nor `docker-compose.prod.yml` contains `mcp-server-odoo`; routes were moved to `erp-integration.ts` (`/api/v1/integrations/erp/*`) and gated OFF by default via `ERP_ENABLED=false`.
7. **Vaporware Env Vars / Docs**: `RESEND_API_KEY`, `VAPID_*`, `DD_API_KEY` (`docs/observability/datadog.md`), `ECB_RATES_URL`, `SAM_GOV_API_KEY`, `COMPANIES_HOUSE_API_KEY`, and Azure Blob Storage have zero working runtime implementations in `apps/`.
8. **SDK & Chrome Extension Path Drift**: Go, Python, and Ruby SDKs plus `apps/chrome-extension` default to `https://api.bidstack.io/v1` (API uses `/api/v1` with `/api/` rewrite) and SDKs expose `/deals` endpoints whereas the API serves `/api/v1/opportunities`.

---

## System Integration Topology

```mermaid
flowchart LR
  subgraph Inbound["Inbound Clients & Webhooks"]
    ClerkWH["Clerk Svix Webhooks"]
    DustWH["Dust Webhooks"]
    GraphWH["MS Graph & Teams Webhooks"]
    CallWH["Zoom / Twilio SMS & Voice Webhooks"]
    DocuWH["DocuSign Connect Webhooks"]
    SlackIn["Slack Events & /bidstack Commands"]
    McpClients["External MCP Clients (Dust, Claude, IDE)"]
    SDKs["Go / Python / Ruby SDKs & Chrome Ext"]
  end

  subgraph Core["BidStack / Polo Monorepo"]
    API["apps/api (Fastify 5 REST + WS)"]
    MCP["apps/mcp-server (34 MCP Tools)"]
    Worker["apps/worker (49 BullMQ Workers)"]
    DB[("PostgreSQL 16 + pgvector")]
    Redis[("Redis 7 + BullMQ")]
    SERUM["SERUM Governance & MemOS"]
  end

  subgraph Outbound["Outbound External Platforms"]
    DustAPI["Dust Workspace API"]
    LLMs["Direct LLMs (Claude, OpenAI, Kimi, NIM, Gemma)"]
    AIUtil["Cohere Embed / Deepgram Nova-3 / OmniParse"]
    Odoo["Odoo MCP Sidecar (JSON-RPC)"]
    MS["MS Graph (Mail, Calendar, Teams, SharePoint)"]
    Google["Google APIs (Gmail, Calendar/Meet)"]
    Comms["Slack / Twilio SMS+Voice / Zoom / DocuSign"]
    Intel["Apollo / Seamless / TechStack MCP / Sillage / InfoSearch / Open Data"]
    CRM["HubSpot v3 / 360Learning / open.er-api.com"]
    Infra["S3 / Local FS / Partner Webhooks / Sentry / OTEL"]
  end

  ClerkWH --> API
  DustWH --> API
  GraphWH --> API
  CallWH --> API
  DocuWH --> API
  SlackIn --> API
  SDKs --> API
  McpClients --> MCP

  API <--> DB
  API <--> Redis
  MCP <--> DB
  MCP <--> Redis
  Worker <--> DB
  Worker <--> Redis
  API <--> SERUM
  MCP <--> SERUM
  Worker <--> SERUM

  API --> DustAPI
  API --> Odoo
  API --> MS
  API --> Google
  API --> Comms
  API --> Intel
  API --> CRM
  API --> Infra

  Worker --> DustAPI
  Worker --> LLMs
  Worker --> AIUtil
  Worker --> MS
  Worker --> Google
  Worker --> Comms
  Worker --> Intel
  Worker --> CRM
  Worker --> Infra
```

---

## Master Integration Register Matrix

| # | Platform / Surface | Type / Protocol | Direction | Auth Mechanism | SERUM Gated | Status | Primary Evidence |
| :-: | --- | --- | --- | --- | :-: | --- | --- |
| 1 | **Dust** | REST + Webhook (HMAC) | Bidirectional | Bearer API key (org DB or env) + HMAC-SHA256 | Prompt Library | **LIVE** | `packages/dust-client/src/index.ts`, `apps/api/src/routes/dust-integration.ts`, `apps/worker/src/queues/dust-poll.ts` |
| 2a | **Direct LLMs (Claude, OpenAI, Kimi, NIM, Gemma)** | REST (`/v1/messages`, `/chat/completions`) | Outbound | `x-api-key` / `Bearer` (org DB or env; keyless local Gemma) | Model Router + Prompt Library | **LIVE** | `packages/shared/src/llm/index.ts`, `apps/worker/src/lib/rfp-llm.ts`, `apps/api/src/routes/agent-provider-credentials.routes.ts` |
| 2b | **Cohere Embeddings** | REST (`/v2/embed`) | Outbound | Bearer (`COHERE_API_KEY`) | No | **LIVE** | `apps/api/src/lib/embeddings.ts`, `apps/worker/src/queues/rfp-embed-*.ts` |
| 3 | **Odoo / ERP MCP Sidecar** | MCP Streamable HTTP (JSON-RPC 2.0 + SSE) | Outbound (Read-Only HTTP) | Optional Bearer (`ERP_MCP_BEARER_TOKEN`); sidecar holds Odoo creds | Connector (`odoo`) | **PARTIAL** (Opt-in global) | `packages/odoo-mcp-client/src/index.ts`, `apps/api/src/routes/erp-integration.ts` |
| 4a | **MS Entra ID SSO / SAML** | OAuth 2.0 / SAML 2.0 (delegated via Clerk) | Inbound | Clerk JWT + `SSO_ALLOWED_EMAIL_DOMAINS` | No | **LIVE** (via Clerk) | `apps/api/src/plugins/auth.ts`, `docs/MICROSOFT_SSO.md` |
| 4b | **MS Graph Mail (Outlook)** | OAuth 2.0 + REST + Change Notifications | Bidirectional | Per-user encrypted OAuth token + `clientState` | Connector (`microsoft_graph`, API only) | **PARTIAL / FRAGILE** | `apps/api/src/routes/integrations/microsoft-mail.ts`, `microsoft-webhook.ts`, `apps/worker/src/queues/email-sync.ts` |
| 4c | **MS Graph Calendar** | REST (`/me/events`, `/me/calendarView/delta`) | Bidirectional | Reuses `microsoft_graph` token (NO Calendar OAuth route!) | Connector (`microsoft_graph`) | **PARTIAL / BROKEN OAUTH** | `apps/api/src/routes/microsoft.ts`, `apps/worker/src/queues/calendar-sync-microsoft.ts` |
| 4d | **MS Teams Online Meetings** | REST (`/v1.0/me/onlineMeetings`, `/beta/communications/callRecords`) + Webhook | Bidirectional | Reuses `microsoft_graph` token (NO Teams scope in OAuth!) | No | **PARTIAL / STUB REC** | `apps/api/src/services/calls/teams.service.ts`, `apps/api/src/routes/integrations/calls-webhooks.ts` |
| 4e | **SharePoint Document Library** | OAuth 2.0 Client Credentials + Graph REST | Inbound (Pull) | App-only `SHAREPOINT_*` (`Sites.Read.All`) | No | **LIVE** (Undoc env) | `apps/api/src/lib/sharepoint-graph.ts`, `apps/api/src/routes/sales-toolkits.ts` |
| 5a | **Gmail** | OAuth 2.0 + REST | Bidirectional (Manual pull only) | Per-user encrypted OAuth token | Connector (`gmail`) | **PARTIAL / FRAGILE** | `apps/api/src/routes/integrations/gmail.ts`, `apps/api/src/services/email-integration.gmail.ts` |
| 5b | **Google Calendar** | REST + Watch Channel | Bidirectional | `google_workspace` token (NO OAuth route + NO webhook receiver!) | Connector (`google_workspace`) | **PARTIAL / BROKEN OAUTH** | `apps/worker/src/queues/calendar-sync-google.ts`, `apps/api/src/routes/calendar.ts` |
| 5c | **Google Meet** | Google Calendar API (`conferenceDataVersion=1`) | Outbound | `google_workspace` token (NO OAuth route + NO recording download) | No | **PARTIAL / STUB REC** | `apps/api/src/services/calls/google-meet.service.ts` |
| 6 | **Slack** | OAuth v2 + Web API + Events API + Slash Commands | Bidirectional | Bot token (`IntegrationToken`) + `SLACK_SIGNING_SECRET` | Connector (`slack`, outbound) | **PARTIAL / FRAGILE** | `apps/api/src/routes/integrations/slack.ts`, `slack-commands.ts`, `services/slack.service.ts` |
| 7a | **Twilio SMS** | REST + Inbound/Status Webhooks | Bidirectional | Per-org encrypted Basic Auth (`IntegrationToken`) + HMAC-SHA1 | Connector (`twilio_sms`, API only) | **PARTIAL / FRAGILE** | `apps/api/src/routes/integrations/twilio.ts`, `services/twilio-sms.service.ts`, `worker/queues/sms.ts` |
| 7b | **Twilio Programmable Voice** | REST + TwiML + Status/Recording Webhooks | Bidirectional | Global env Basic Auth (`TWILIO_*`) + HMAC-SHA1 | No | **PARTIAL / STUB TWIML** | `apps/api/src/services/calls/twilio-voice.service.ts`, `routes/integrations/calls-webhooks.ts` |
| 8 | **Zoom** | S2S OAuth + REST + Webhook | Bidirectional | Global env `ZOOM_*` + `ZOOM_SECRET_TOKEN` (HMAC-SHA256) | No | **PARTIAL / FRAGILE** | `apps/api/src/services/calls/zoom.service.ts`, `routes/integrations/calls-webhooks.ts`, `worker/queues/calls.ts` |
| 9 | **Deepgram (Nova-3)** | REST (`/v1/listen`) | Outbound | `Authorization: Token <DEEPGRAM_API_KEY>` | No | **LIVE** | `apps/api/src/services/calls/transcription.service.ts`, `apps/worker/src/services/calls/transcription.service.ts` |
| 10 | **DocuSign (+ Internal e-Sign)** | RS256 JWT OAuth + REST v2.1 + Connect Webhook | Bidirectional | Global env `DOCUSIGN_*` + `DOCUSIGN_WEBHOOK_HMAC_KEY` | No | **PARTIAL (SANDBOX ONLY)** | `apps/api/src/services/documents/signature.service.ts`, `routes/signatures.ts`, `worker/queues/signatures.ts` |
| 11a | **Apollo.io (+ GDELT)** | MCP Streamable HTTP + REST v1 + GDELT Doc v2 | Outbound | `APOLLO_MCP_BEARER_TOKEN` / `APOLLO_API_KEY` + signed job HMAC | No | **LIVE** | `apps/worker/src/queues/company-enrich-apollo.ts` |
| 11b | **Seamless.AI** | MCP Streamable HTTP + REST v1 | Outbound | Per-org DB key or `SEAMLESS_API_KEY` / `SEAMLESS_MCP_BEARER_TOKEN` | No | **LIVE** | `apps/api/src/providers/company-seamless-enrichment.ts`, `routes/data-provider-credentials.routes.ts` |
| 11c | **Tech Stack MCP (BuiltWith / Wappalyzer)** | MCP Streamable HTTP (multi-source) | Outbound | `TECH_STACK_MCP_*_BEARER_TOKEN` | No | **LIVE** | `apps/api/src/providers/company-tech-stack-mcp.ts`, `services/crm/technical-stack.service.ts` |
| 11d | **Sillage Buying Signals** | MCP Streamable HTTP + REST | Outbound | `SILLAGE_MCP_BEARER_TOKEN` / `SILLAGE_API_KEY` | No | **LIVE** | `apps/api/src/providers/sillage-signals.ts`, `routes/sillage-signals.ts` |
| 11e | **InfoSearch** | MCP Streamable HTTP | Bidirectional (best-effort log) | `INFOSEARCH_API_KEY` (Bearer) | No | **PARTIAL (PREVIEW/TODO)** | `apps/api/src/lib/infosearch-client.ts`, `routes/infosearch.ts` |
| 11f | **Competitor Research (USAspending + Tavily)** | REST + SSRF-safe Web Fetch | Outbound | Keyless USAspending; `COMPETITOR_SEARCH_API_KEY` (Tavily) | Via `rfp-llm` | **LIVE** | `apps/worker/src/queues/competitor-research.ts` |
| 11g | **Open Data & Brand Proxies** | REST / RSS / Image Proxy | Outbound | Keyless (Wikidata, Wikipedia, SEC, News, Favicons, Icons); optional `LOGO_DEV_TOKEN`, `BRANDFETCH_LOGO_TOKEN` | No | **LIVE** (SAM/UK-CH **STUB**) | `apps/api/src/providers/{open-data-connectors,company-open-enrichment,company-news-signal}.ts`, `routes/company-logo.ts` |
| 12 | **360Learning LMS** | REST (`/api/v2/courses`) | Outbound (Pull) | Bearer `LMS_360L_API_KEY` | No | **PARTIAL (PREVIEW/TODO)** | `apps/api/src/lib/lms-360learning.ts`, `routes/sales-toolkits.ts` |
| 13 | **Zapier** | REST-Hook + Polling + Partner CLI App | Bidirectional | SHA-256 Bearer `ZapierApp.apiKeyHash` | No | **UNREGISTERED / DEAD** | `apps/api/src/routes/integrations/zapier.ts`, `integrations/zapier-app/**` |
| 14 | **HubSpot / Salesforce Migrations** | HubSpot OAuth v1 + REST v3; SFDC CSV; Dead Plugin Pkg | Inbound | Encrypted `IntegrationConfig` (HubSpot OAuth) | Connector (`hubspot`) | **LIVE (HS) / CSV (SFDC) / DEAD PKG** | `apps/api/src/routes/migrations-hubspot.routes.ts`, `apps/worker/src/queues/migration.ts`, `packages/integrations/**` |
| 15 | **OmniParse & Local OCR** | REST Multipart + Subprocess (`ocrmypdf`, `tesseract`) | Outbound / Local | None (private URL `OMNIPARSE_BASE_URL`) | No | **LIVE** | `apps/worker/src/lib/extract-text.ts`, `docs/OMNIPARSE.md` |
| 16 | **Clerk Auth & Webhooks** | JWT (`@clerk/backend`) + Svix Webhook | Inbound | `CLERK_SECRET_KEY`, `CLERK_WEBHOOK_SECRET` | No | **LIVE** | `apps/api/src/plugins/auth.ts`, `apps/api/src/routes/webhooks-clerk.ts` |
| 17 | **Email Delivery (Resend/SMTP) & Web Push** | In-App WS/DB only (No Resend/SMTP/VAPID) | Internal | N/A (`RESEND_API_KEY`, `VAPID_*` unused) | No | **STUB / UNIMPLEMENTED** | `apps/api/src/services/notification.service.ts` |
| 18 | **Object Storage (Local FS / S3)** | Local FS / AWS SDK v3 (`@aws-sdk/client-s3`) | Outbound / Local | Default AWS chain / `CALL_RECORDINGS_S3_*` | No | **LIVE (No Azure Blob)** | `apps/api/src/storage/index.ts`, `apps/worker/src/lib/{storage-read,tenant-export-storage}.ts` |
| 19 | **Exchange Rates (`open.er-api.com`)** | REST (`GET /v6/latest/EUR`) | Outbound | Keyless (`ECB_RATES_URL` unused) | No | **LIVE** | `apps/api/src/routes/exchange-rates.ts` |
| 20 | **Observability (Sentry / Prometheus / OTEL / Datadog)** | SDK / Scrape `/metrics` / OTLP HTTP | Outbound / Pull | `SENTRY_DSN`, `METRICS_BEARER_TOKEN`, `OTEL_EXPORTER_OTLP_ENDPOINT` | No | **LIVE (Datadog DEAD)** | `apps/api/src/{instrument,otel,plugins/sentry,routes/health}.ts`, `apps/worker/src/{plugins/sentry,lib/metrics}.ts` |
| 21 | **Outbound Partner Webhooks** | HTTP POST + HMAC-SHA256 | Outbound | Encrypted `whsec_*` signing secret | Connector (`outbound_webhook`) | **LIVE** | `apps/api/src/routes/webhook-subscriptions.ts`, `apps/worker/src/queues/webhook-delivery.ts` |
| 22 | **Inbound MCP Server (Polo)** | Streamable HTTP (`/mcp`) + Legacy SSE (`/mcp/sse`) | Inbound | SHA-256 Bearer `ApiKey` (`mcp` + `read`/`write`/`kam`) | Tool Runtime Policy | **LIVE (34 Tools)** | `apps/mcp-server/src/**` |
| 23 | **SDKs (Go/Python/Ruby) & Chrome Extension** | REST Clients + MV3 Content Scripts | Inbound to API | Bearer API Key (`Authorization: Bearer`) | N/A | **PARTIAL (Path Drift)** | `packages/sdk-{go,python,ruby}/**`, `apps/chrome-extension/**` |
| 24 | **SERUM Control Plane & MemOS** | Internal Governance Engine & Memory Store | Internal | RBAC (`admin` / `settings:write`) + DB Policy Engine | Self | **LIVE** | `apps/api/src/routes/serum.ts`, `packages/memos/src/index.ts` |
| 25 | **Twenty CRM Overlay** | Preserved Handoff NestJS/React Overlay | N/A | N/A (Excluded from `pnpm-workspace.yaml`) | N/A | **FROZEN / PRESERVED** | `packages/twenty-bidstack/**` |

---

## Detailed Integration Register

### 1. Dust (AI Workspace, Knowledge Sync & Inbound Webhooks)

- **Business Purpose:** Bidirectional knowledge sync between CRM records (Opportunities, Leads, Companies, Notes) and a Dust workspace data source, plus invoking Dust AI agents for bid-score defense, proposal section drafting, multi-agent Crew runs, RFP pipeline stages (Tier 2 fallback), and AI Assistant features (email draft, deal sentiment, meeting prep, account intel).
- **Integration Type:** REST API (`packages/dust-client/src/index.ts`), Inbound HMAC Webhook (`apps/api/src/routes/webhooks.ts`), Scheduled BullMQ Poller (`apps/worker/src/queues/dust-poll.ts`), Async Webhook Drain Worker (`apps/worker/src/queues/webhook-processor.ts`).
- **Authentication & Credentials:**
  - **Precedence (`packages/shared/src/server/dust-credentials.ts`):** Per-org `IntegrationConfig` row (`type = 'dust'`, `name = 'dust'`, `credentials.encrypted` encrypted with `INTEGRATION_TOKEN_KEY` via AES-256-GCM) → falls back to deployment env vars `DUST_API_KEY`, `DUST_WORKSPACE_ID`, `DUST_BASE_URL`, `DUST_DATA_SOURCE_ID`.
  - **Agent ID overrides:** Org `config.agentIds` map → falls back to env vars `DUST_AGENT_EXEC_BRIEF`, `DUST_AGENT_EMAIL_DRAFT`, `DUST_AGENT_SENTIMENT`, `DUST_AGENT_MEETING_PREP`, `DUST_AGENT_ACCOUNT_INTEL`, `DUST_AGENT_ENRICH`, `DUST_CREW_AGENT_ID`, `DUST_COMPETITOR_AGENT_ID`, `DUST_DOCUMENT_EXTRACT_AGENT_ID`, `DUST_RFP_EXTRACTOR_AGENT_ID`, `DUST_RFP_DRAFT_AGENT_ID`, `DUST_RFP_COMPLIANCE_AGENT_ID`, `DUST_RFP_QA_AGENT_ID`. (Note: `.env.example` also lists `DUST_RFP_REVIEW_{LEGAL,FINANCE,MARKETING,PRESALES,BID}_AGENT_ID` which are unused in code.)
  - **Outbound Auth Header:** `Authorization: Bearer <apiKey>`.
  - **SSRF Protection:** Admin-supplied `baseUrl` validated via `isPublicHostname()` at save time (`dust-credentials.routes.ts:112`) and enforced per-request with `createSafeFetch()` + `redirect: 'manual'` (3xx redirects refused to prevent bearer token leakage).
- **API Version, Base URL & Exact Endpoints Used:**
  - Default Base URL: `https://dust.tt/api` (overridable per org).
  - `GET /v1/w/{workspaceId}/data_sources/{dataSourceId}/documents` (`DustClient.listDocuments`)
  - `GET /v1/w/{workspaceId}/data_sources/{dataSourceId}/documents/{documentId}` (`DustClient.getDocument`)
  - `POST /v1/w/{workspaceId}/data_sources/{dataSourceId}/documents` (`DustClient.upsertDocument`)
  - `GET /v1/w/{workspaceId}/assistant/agent_configurations?view={view}` (`DustClient.listAgents`, also used to validate credentials on `PUT /api/v1/integrations/dust/credentials`)
  - `POST /v1/w/{workspaceId}/assistant/agent_configurations/{agentId}/runs` (`DustClient.runAgent`)
  - `GET /v1/w/{workspaceId}/assistant/conversations/{conversationId}` (`DustClient.getConversation`)
- **Required Permissions / Scopes:** Dust workspace API key with Data Sources read/write + Assistant agent read/run permissions. CRM side requires `integrations:read` / `integrations:write` or `admin` role (`dust-credentials.routes.ts`).
- **Inbound Data Retrieved:** Dust documents (`document_id`, `data_source_id`, `hash`, `text`, `metadata`) routed by metadata keys (`opportunity_code` → `Opportunity`, `lead_email` → `Lead`, `company_name` → `CompanyEnrichment`, fallback → `Note`); Agent run outputs (`run_id`, `status`, `output`, `conversation_id`).
- **Outbound Data Sent:** Markdown-serialized Opportunities (`bidstack-deal-{code}`, via `POST /api/v1/integrations/dust/push-deal/:id` and fire-and-forget `apps/api/src/lib/dust-push.ts:pushOpportunityToDust`), Leads (`bidstack-lead-{id}`, `pushLeadToDust`), and XML-enveloped user prompts (`buildAgentUserMessage` prompt-injection defense) sent to Dust agents.
- **Bidirectional Sync & Conflict Handling:**
  - **5-Minute Conflict Window (`apps/worker/src/queues/dust-sync-helpers.ts:11,37`):** If `Opportunity.dustLastPushedAt` or `Lead.dustLastPushedAt` is within 5 minutes of `Date.now()`, inbound Dust→CRM writes are skipped to avoid echo loops.
  - **Deduplication:** Opportunities key on `(orgId, code)`; Companies on `(orgId, normalizedName)`; Notes on `(orgId, dustDocId)`; Leads on `(orgId, email)` or `(orgId, dustDocId)`.
- **Webhook Events & Verification (`POST /webhooks/dust`, `apps/api/src/routes/webhooks.ts`):**
  - Events handled by `webhook-processor.ts`: `document.created`, `document.updated`, `agent.run.completed` (creates `AiInsight` + `AuditLog` atomically).
  - Anti-forgery: Requires `DUST_WEBHOOK_SECRET`, `x-dust-event-id`, `x-dust-timestamp` (±5 min replay window), and `x-dust-signature: sha256=<hex>` verified via `verifyDustSignature()` (`crypto.timingSafeEqual` over raw body).
  - Dedup: Redis `SET dedup:dust:<eventId> 1 EX 604800 NX` (7-day TTL; in-memory Map fallback max 10k entries if Redis unreachable).
  - Org Binding: Resolves org from `WebhookSubscription` matching `hashWebhookSigningSecret(DUST_WEBHOOK_SECRET)` (dev fallback to `org_seed_mantu`), AND enforces payload org metadata matches resolved org (`webhooks.ts:248-261`).
- **Historical Data Retrieval:** `listDocuments()` pulls ALL documents currently in the configured Dust data source on every 5-minute poll (`dust-poll.ts:136`) and manual resync (`POST /api/v1/integrations/dust/resync`). No incremental cursor — full listing every tick.
- **Error Handling, Retries, Timeouts & Circuit Breakers:**
  - `DustClient`: 10s default timeout, exponential backoff retry (max 3 retries on HTTP 429/5xx, honors `Retry-After`).
  - `dust-push.ts`: Fire-and-forget with 3 retries (`1s, 2s, 4s`), fail-open so API mutations never fail.
  - `dust-poll.ts`: Per-org circuit breaker (`CIRCUIT_THRESHOLD = 3` consecutive failures → 10-min cooldown; bounded 10,000-org Map). Worker concurrency `5`, limiter `10/sec`.
  - AI Assistant (`ai-assistant.helpers.ts`): Daily per-user cost cap (default `$5.00` / `5_000_000` micros from `OrgSettings.aiCostCapDailyMicros`) and 100 sessions/day tracked in Redis (`bidstack:ai:daily:*`). Redacts contacts with `aiOptOut = true`.
- **Local DB Tables / Columns:** `integration_configs` (`type='dust'`), `sync_events`, `opportunities` (`dustDocId`, `dustLastPushedAt`, `intel`), `leads` (`dustDocId`, `dustLastPushedAt`), `notes` (`dustDocId`), `company_enrichments` (`providerMetadata`), `ai_insights`, `ai_assistant_sessions`, `ai_invocations`, `audit_log`.
- **Implementation Status & Limitations:** **LIVE.** Limitations: (1) `dust-poll.ts` lists and re-fetches every document in the Dust data source every 5 minutes without a `since` watermark (O(N) API calls per org per tick); (2) `webhooks.ts` binds `DUST_WEBHOOK_SECRET` (a single deployment env var) against `WebhookSubscription.secretHash` rather than per-org webhook secrets.

---

### 2. Direct LLM Providers & Cohere Embeddings

#### 2a. Direct LLM Providers (Vendor-Neutral Engine)

- **Business Purpose:** Drives RFP pipeline extraction/drafting/compliance/legal/QA (`apps/worker/src/lib/rfp-llm.ts`), Crew multi-agent execution (`apps/worker/src/crew/dust-executor.ts`), contract extraction (`apps/worker/src/lib/contract-extract-llm.ts`), competitor insight extraction (`apps/worker/src/queues/competitor-research.ts`), and post-call transcript MEDDIC analysis (`apps/api/src/services/calls/analysis.service.ts` + worker twin).
- **Integration Type:** Direct HTTP `fetch` REST client (`packages/shared/src/llm/index.ts`, zero vendor SDK deps for RFP/Crew) + `@anthropic-ai/sdk` specifically for Call Analysis & Evals (`apps/api/src/evals/llm-judge.ts`).
- **Supported Providers (Verified Ground Truth vs Prompt Assumption):**
  - **ACTUALLY SUPPORTED (`DIRECT_AGENT_PROVIDERS` in `packages/shared/src/llm/index.ts:38-44`):**
    1. **Anthropic Claude (`claude` → kind `anthropic`):** Default `https://api.anthropic.com/v1/messages`, `anthropic-version: 2023-06-01`, header `x-api-key`, default model `claude-sonnet-4-5` (Call Analysis uses `@anthropic-ai/sdk` with default `claude-opus-4-7`).
    2. **OpenAI (`openai` → kind `openai`):** Default `https://api.openai.com/v1/chat/completions`, header `Authorization: Bearer`, default model `gpt-4o-mini`.
    3. **Moonshot / Kimi (`kimi` → kind `moonshot`):** Default `https://api.moonshot.ai/v1/chat/completions`, default model `moonshot-v1-32k`.
    4. **NVIDIA NIM (`nvidia_nim` → kind `nim`):** Default `https://integrate.api.nvidia.com/v1/chat/completions`, default model `deepseek-ai/deepseek-v4-pro`, passes `chat_template_kwargs: { thinking: env.NVIDIA_NIM_THINKING === 'true' }`. Host allowlisted to `integrate.api.nvidia.com` unless `NVIDIA_NIM_ALLOW_CUSTOM_BASE_URL=true`.
    5. **Gemma / Local OpenAI-Compatible (`gemma` → kind `gemma`):** Default `http://localhost:11434/v1/chat/completions` (Ollama/vLLM/LM Studio, keyless `'local'` bearer placeholder; or hosted HTTPS gateway with `GEMMA_API_KEY`), default model `gemma3`.
  - **NOT NATIVELY SUPPORTED AS NAMED PROVIDERS:** Mistral, Azure OpenAI, and Google Gemini are **NOT** in `DIRECT_AGENT_PROVIDERS` (though OpenAI-compatible gateways can be configured via `baseUrl` on `openai` or `gemma`).
- **Authentication & Precedence (`apps/worker/src/lib/org-llm.ts`, `llm-provider.ts`, `rfp-llm.ts`):**
  - Tier 1a: Per-org active provider in `integration_configs` (`type='dust'`, `name='agent-provider:__active__'` + `agent-provider:<provider>`, AES-256-GCM encrypted `apiKey` managed via `GET/PUT/DELETE /api/v1/integrations/agent-providers/credentials/:provider`, `PUT /agent-providers/active`, `POST .../test` in `agent-provider-credentials.routes.ts`).
  - Tier 1b: Deployment env fallback via `RFP_LLM_PROVIDER` (`openai|anthropic|moonshot|kimi|nim|nvidia|nvidia-nim|gemma`) + `{OPENAI,ANTHROPIC,MOONSHOT,NVIDIA_NIM,GEMMA}_{API_KEY,MODEL,BASE_URL}`.
  - Tier 2: Dust workspace agent (`rfp-llm.ts:312`).
  - Tier 3: Deterministic fail-open fallback (placeholder draft / heuristic score / empty extraction).
- **Governance & Audit:** `runRfpCompletion()` checks BOTH `checkSerumPromptLibraryRuntimePolicy` AND `checkSerumModelRouterRuntimePolicy` before calling Tier 1 LLMs, and logs every success/error to `ai_invocations` via `logAiInvocation()` (EU AI Act Art. 50 / GDPR Art. 22; purged daily by `ai-audit-retention`). Note: `calls/analysis.service.ts` calls `@anthropic-ai/sdk` directly and **bypasses** per-org provider selection, SERUM policies, and `ai_invocations` logging.
- **Timeouts, Retries & Limits:** Default timeout `RFP_LLM_TIMEOUT_MS` (`120_000ms`), cooperative `AbortSignal` support; test endpoint uses `12_000ms` timeout (rate limit 6/min). No HTTP retry loop inside `completeChat()` — retries are delegated to BullMQ queue backoff.
- **Local DB Tables:** `integration_configs`, `ai_invocations`, `audit_log`.
- **Implementation Status:** **LIVE** (RFP/Crew/Contract); **PARTIAL** for Call Analysis (hardcoded to global `ANTHROPIC_API_KEY`, ignores org provider & SERUM).

#### 2b. Cohere Embeddings

- **Business Purpose:** Generates 1024-dimensional multilingual embeddings (`embed-multilingual-v3.0`) for `ReferenceEmbedding` (success stories / Spotlight Ref) and `RequirementEmbedding` (RFP requirements) stored in PostgreSQL `pgvector` HNSW indexes.
- **Endpoint & Auth:** `POST https://api.cohere.com/v2/embed`, `Authorization: Bearer <COHERE_API_KEY>`, `texts: [text.slice(0, 512)]`, `input_type: 'search_document'`, `truncate: 'RIGHT'` (`apps/api/src/lib/embeddings.ts:53-65`).
- **Fallback & Storage:** If `COHERE_API_KEY` is unset, returns a 1024-dim zero vector (`model: 'zero-dev'`) for dev/test. SHA-256 `contentHash` avoids re-embedding unchanged text. Stored in `reference_embeddings` / `requirement_embeddings` (via `rfp.embed-reference` and `rfp.embed-requirement` workers).
- **Implementation Status:** **LIVE** (no explicit fetch timeout on `fetch('https://api.cohere.com/v2/embed')`).

---

### 3. Odoo / ERP MCP Sidecar (`@bidstack/odoo-mcp-client`)

- **Business Purpose:** Read-only lookup of ERP/Odoo partners, CRM leads, sales orders, projects, and helpdesk tickets (including company autocomplete and presales kit status) via an external Python MCP sidecar (`ivnvxd/mcp-server-odoo`) wrapping Odoo XML-RPC.
- **Integration Type:** Outbound MCP Client over Streamable HTTP (hand-rolled JSON-RPC 2.0 + SSE frame reader in `packages/odoo-mcp-client/src/index.ts`, protocol version `2025-06-18`).
- **Authentication & Env Vars:**
  - Feature gate: `ERP_ENABLED=true` (OFF by default in `apps/api/src/server.routes.ts:202` because v0.1 shares ONE global ERP connection across all tenants!).
  - Client config: `ERP_MCP_URL` (fallback `ODOO_MCP_URL`), optional `ERP_MCP_BEARER_TOKEN` (fallback `ODOO_MCP_BEARER_TOKEN`), `ERP_MCP_TIMEOUT_MS` / `ODOO_MCP_TIMEOUT_MS` (default `15_000ms`), `ERP_DB` / `ODOO_DB`.
  - Sidecar-only env vars (not read by Node code): `ODOO_URL`, `ODOO_DB`, `ODOO_API_KEY`, `ODOO_USER`, `ODOO_PASSWORD`, `ODOO_LOCALE`, `ODOO_YOLO`, `ODOO_MCP_ENABLE_METHOD_CALLS`.
- **Endpoints Exposed by Polo API (`apps/api/src/routes/erp-integration.ts`):**
  - Mounted under `/api/v1/integrations` (with 307 redirects from `/api/v1/integrations/odoo/*` → `/erp/*`):
  - `GET /erp/status` (probes `tools/list` + records SERUM connection test)
  - `GET /erp/presales-kit` (evaluates available presales kit modules)
  - `GET /erp/company-autocomplete` (merges Odoo `res.partner` results with local `Company` table)
  - `GET /erp/models` (`list_models`)
  - `POST /erp/search` (`search_records`, rate-limited 30/min, restricted to 23 allowlisted models in `ALLOWED_ERP_MODELS`)
  - `GET /erp/:model/:id` (`get_record`, restricted to `ALLOWED_ERP_MODELS`)
- **MCP Methods/Tools Called:** Handshake `initialize` + `notifications/initialized` (caches `Mcp-Session-Id`), `tools/list`, `tools/call` (`search_records`, `get_record`, `list_models`). Write helpers (`createRecord`, `updateRecord`, `deleteRecord`, `aggregateRecords`, `postMessage`, `callModelMethod`) exist in `OdooMcpClient` but are **not exposed** on HTTP routes.
- **Permissions & Policy:** Every route requires `integrations:read` RBAC permission AND passes `checkSerumConnectorRuntimePolicy({ connectorId: 'odoo', writeRequested: false })`.
- **Inbound / Outbound Data:** Inbound read-only records from 23 Odoo models (`res.partner`, `crm.lead`, `sale.order`, `product.template`, `project.project`, `helpdesk.ticket`, etc.). Zero outbound mutations via HTTP routes; no local persistence (stateless proxy).
- **Error Handling & Retries:** Exponential backoff retry (max 3 attempts) on HTTP 429/5xx (`250 * 2^attempt` ms or `Retry-After`), 15s timeout, URL scrubbed from error messages.
- **Implementation Status & Doc-vs-Code Conflicts:** **PARTIAL (Opt-in, Single-Tenant Global).**
  - **Conflict with `docs/ODOO.md`:** `docs/ODOO.md` claims `docker-compose.yml` defines a `--profile odoo` `mcp-server-odoo` sidecar and cites `routes/odoo-integration.ts`. Neither `docker-compose.yml` nor `docker-compose.prod.yml` contains `mcp-server-odoo`; the route file is `erp-integration.ts` and is disabled unless `ERP_ENABLED=true`.

---

### 4. Microsoft Ecosystem (Entra ID SSO, Graph Mail, Calendar, Teams, SharePoint)

#### 4a. Microsoft Entra ID SAML / OAuth SSO
- **Business Purpose & Type:** Enterprise SSO sign-in delegated to **Clerk** (`docs/MICROSOFT_SSO.md`), supporting Microsoft OAuth 2.0 and Entra ID SAML 2.0 federation. No custom SAML SP exists in Fastify.
- **Auth & Env Vars:** Frontend toggle `VITE_SSO_MICROSOFT_ENABLED`, `VITE_SSO_MICROSOFT_LABEL`; API domain allowlist `SSO_ALLOWED_EMAIL_DOMAINS` enforced on every verified Clerk token (`apps/api/src/plugins/auth.ts:51`). `GET /api/v1/settings/microsoft` reads `User.microsoftEmail`, `User.microsoftAccountJson`, and `Org.microsoftSsoMethod`.
- **Status:** **LIVE** (delegated to Clerk). Note: `POST /api/v1/settings/microsoft/connect` (`apps/api/src/routes/microsoft.ts:61-87`) is a dead placeholder that unconditionally throws `503`.

#### 4b. Microsoft Graph Mail (Outlook)
- **Business Purpose:** Per-user Outlook email sending (with open-tracking pixel), real-time webhook-driven inbox delta sync, initial historical backfill, and automatic subscription renewal.
- **Integration Type:** OAuth 2.0 Authorization Code + MS Graph REST v1.0 + Change Notification Webhooks + 3 BullMQ workers (`apps/worker/src/queues/email-sync.ts`).
- **Auth, Scopes & Env Vars:**
  - `MICROSOFT_GRAPH_CLIENT_ID`, `MICROSOFT_GRAPH_CLIENT_SECRET`, `MICROSOFT_TENANT_ID` (default `'common'`), `MICROSOFT_GRAPH_MAIL_REDIRECT_URI`, `MICROSOFT_WEBHOOK_BASE_URL`, `MICROSOFT_GRAPH_HTTP_TIMEOUT_MS` (default `15_000ms`), `OAUTH_HTTP_TIMEOUT_MS`.
  - Scopes: `https://graph.microsoft.com/Mail.Send`, `https://graph.microsoft.com/Mail.Read`, `offline_access`.
  - Tokens encrypted with `encryptToken()` (`INTEGRATION_TOKEN_KEY`) in `integration_tokens` (`provider = 'microsoft_graph'`). Proactive refresh 60s before expiry guarded by distributed Redis single-flight lock (`runWithOAuthRefreshLock` in `apps/api/src/services/microsoft-graph-auth.service.ts:73`).
- **Exact Graph Endpoints Used:**
  - Auth: `https://login.microsoftonline.com/{tenant}/oauth2/v2.0/{authorize,token}`
  - Profile: `GET https://graph.microsoft.com/v1.0/me?$select=mail,userPrincipalName`
  - Send: `POST https://graph.microsoft.com/v1.0/me/sendMail` (`saveToSentItems: true`, reply threading via `singleValueExtendedProperties` `String 0x1042`)
  - Delta Pull: `GET https://graph.microsoft.com/v1.0/me/mailFolders/inbox/messages/delta?$top=100&$select=...` (and saved `@odata.deltaLink`)
  - Subscriptions: `POST /v1.0/subscriptions`, `PATCH /v1.0/subscriptions/{id}`, `DELETE /v1.0/subscriptions/{id}` (`resource: '/me/messages'`, `changeType: 'created,updated,deleted'`, 3-day max TTL).
- **Inbound / Outbound Data & Historical Retrieval:**
  - Outbound: `to`, `cc`, `bcc`, `subject`, `html` (pixel injected), `text`, `replyToMessageId`.
  - Inbound: `id`, `conversationId`, `from`, `toRecipients`, `ccRecipients`, `subject`, `receivedDateTime`, `sentDateTime`, `body` (HTML/text), skips drafts, matches sender email to `Contact`.
  - Historical: On OAuth callback, enqueues `email.outlook.pull-historical` (`outlookHistoricalQueue`), which resets `deltaState: {}` and pulls the first page (`$top=100`) of inbox messages. **CRITICAL LIMITATION:** Neither `microsoft-graph.service.ts:365` nor `email-sync.pull.ts:128` follows `@odata.nextLink` — inboxes with >100 messages never paginate past page 1 and never receive `@odata.deltaLink`!
- **Webhooks & Verification (`apps/api/src/routes/integrations/microsoft-webhook.ts`):**
  - Verifies `notification.clientState` against `GraphSubscription.clientState` (64-byte random base64url) using `crypto.timingSafeEqual`, then enqueues `email.outlook.pull-incremental`.
  - **BUG 1 (Double Prefix):** Mounted at `/api/v1/integrations/integrations/microsoft/webhook` (and OAuth at `/api/v1/integrations/integrations/microsoft/mail/oauth/{start,callback}`), contradicting `notificationUrl = .../api/v1/integrations/microsoft/webhook` and `redirectUri`.
  - **BUG 2 (Validation Handshake Verb):** Microsoft Graph sends `POST ?validationToken=...` during subscription creation, whereas `microsoft-webhook.ts` only handles `validationToken` on `GET` and enforces JSON body `NotificationBody` on `POST`!
  - **BUG 3 (Shared `deltaState` Wipe):** `email-sync.ts:116` sets `deltaState: {}` on historical backfill, overwriting any `calendarDeltaLink` stored on the same `microsoft_graph` token row.
  - **Governance Gap:** API-side `microsoft-graph.service.ts` checks SERUM `microsoft_graph` policy; worker-side `email-sync.pull.ts` does **not**.
- **Local DB Tables:** `integration_tokens`, `graph_subscriptions`, `email_messages`, `email_tracking_pixels`.
- **Implementation Status:** **PARTIAL / FRAGILE** (due to double-prefix mounting, `POST ?validationToken` mismatch, and missing `@odata.nextLink` pagination).

#### 4c. Microsoft Graph Calendar
- **Business Purpose:** Bidirectional calendar event sync (push local CRUD with optimistic concurrency `If-Match` etags, pull delta changes every 2 min, stranded-push recovery sweep every 30 min).
- **Endpoints Used (`apps/worker/src/queues/calendar-sync-microsoft.ts`):**
  - `POST/PATCH/DELETE https://graph.microsoft.com/v1.0/me/events[/{externalId}]` (`Prefer: IdType="ImmutableId"`, `If-Match: {etag}` → HTTP `412` marks local `CalendarEvent.syncState = 'CONFLICT'`).
  - `GET https://graph.microsoft.com/v1.0/me/calendarView/delta?startDateTime={-30d}&endDateTime={+60d}` (`Prefer: odata.maxpagesize=50`) and saved `deltaState.calendarDeltaLink`.
- **Historical Data:** Initial pull covers `[now - 30d, now + 60d]` (single page of 50 events — does not follow `@odata.nextLink`).
- **SERUM & Idempotency:** Enforces SERUM `microsoft_graph` policy. Uses Redis push-claim keys (`calendar-sync-claim.ts`, 24h TTL) to prevent duplicate remote events on crash-retry, plus 30-min `calendar.push-sweep` recovery.
- **Local DB Tables:** `calendar_events`, `integration_tokens`.
- **Implementation Status & Critical Gaps:** **PARTIAL / BROKEN OAUTH.** (1) No OAuth route requests `Calendars.ReadWrite` (`routes/microsoft.ts` returns `503`; `microsoft-mail.ts` only requests Mail scopes); (2) `calendar-sync.ts:141,392` decrypts `accessTokenEncrypted` directly with **zero token refresh**; (3) single-page delta only.

#### 4d. Microsoft Teams Online Meetings & Call Webhooks
- **Business Purpose:** Creates Teams meetings (`POST /v1.0/me/onlineMeetings`, `recordAutomatically: true`), fetches beta transcript segments (`GET /beta/communications/callRecords/{callId}/sessions`), and receives Graph meeting deletion notifications (`POST /api/v1/integrations/teams/webhook` — properly mounted, verifies `clientState` + handles `POST ?validationToken`).
- **Local DB Tables:** `call_sessions`, `call_summaries`, `graph_subscriptions`, `integration_tokens`.
- **Implementation Status & Gaps:** **PARTIAL / STUB RECORDING.** (1) Reuses `microsoft_graph` token without token refresh and without requesting `OnlineMeetings.ReadWrite` or `CallRecords.Read.All`; (2) `apps/worker/src/queues/calls.ts:151-164` explicitly stubs out Teams recording downloads ("not yet implemented; skipping"); (3) `getTeamsCallTranscript` is never called by the worker pipeline.

#### 4e. SharePoint Document Library (Sales Toolkits)
- **Business Purpose:** Pulls top 200 root files from a configured SharePoint document library into Sales Toolkits (`apps/api/src/lib/sharepoint-graph.ts`, consumed by `apps/api/src/routes/sales-toolkits.ts`).
- **Auth & Env Vars (Undocumented in `.env.example`):** App-only OAuth 2.0 `client_credentials` (`scope=https://graph.microsoft.com/.default`, requires `Sites.Read.All` app consent) using `SHAREPOINT_ENABLED=true`, `SHAREPOINT_TENANT_ID`, `SHAREPOINT_CLIENT_ID`, `SHAREPOINT_CLIENT_SECRET`, `SHAREPOINT_SITE_ID`, `SHAREPOINT_DRIVE_ID`.
- **Endpoint:** `GET https://graph.microsoft.com/v1.0/sites/{siteId}/drives/{driveId}/root/children?$top=200` (8s timeout).
- **Status:** **LIVE** (read-only, single-tenant global config, no pagination past 200 files, env vars missing from `.env.example`).

---

### 5. Google Ecosystem (Gmail, Google Calendar, Google Meet)

#### 5a. Gmail
- **Business Purpose:** Per-user OAuth email send (with tracking pixel) and inbox message pull (`apps/api/src/routes/integrations/gmail.ts`, `apps/api/src/services/email-integration.gmail.ts`, `email-integration.service.ts`).
- **Auth, Scopes & Env Vars:**
  - `GMAIL_CLIENT_ID`, `GMAIL_CLIENT_SECRET`, `GMAIL_REDIRECT_URI`, `GMAIL_HTTP_TIMEOUT_MS` (15s), `OAUTH_HTTP_TIMEOUT_MS` (15s).
  - Scopes: `https://www.googleapis.com/auth/gmail.send`, `https://www.googleapis.com/auth/gmail.readonly` (`access_type=offline`, `prompt=consent`).
  - Tokens stored encrypted in `integration_tokens` (`provider = 'gmail'`); refreshed with `runWithOAuthRefreshLock` in `email-integration.helpers.ts`.
  - Outbound rate/cost caps enforced via `outbound-communication-guard.ts` + SERUM `gmail` policy.
- **Exact Endpoints Used:**
  - `https://accounts.google.com/o/oauth2/v2/auth`, `https://oauth2.googleapis.com/token`
  - `GET https://www.googleapis.com/oauth2/v1/userinfo?alt=json`
  - `GET https://gmail.googleapis.com/gmail/v1/users/me/profile` (records SERUM test success)
  - `POST https://gmail.googleapis.com/gmail/v1/users/me/messages/send` (RFC 2822 base64url raw body)
  - `GET https://gmail.googleapis.com/gmail/v1/users/me/messages?maxResults=50&q=in:inbox`
  - `GET https://gmail.googleapis.com/gmail/v1/users/me/history?startHistoryId={id}&historyTypes=messageAdded`
  - `GET https://gmail.googleapis.com/gmail/v1/users/me/messages/{id}?format=full`
- **Local DB Tables:** `integration_tokens`, `email_messages`, `email_tracking_pixels`.
- **Implementation Status & Critical Bugs:** **PARTIAL / FRAGILE.**
  1. **Double-Prefix Mount Bug:** Mounted at `/api/v1/integrations/integrations/gmail/oauth/{start,callback}` instead of `/api/v1/integrations/gmail/oauth/...`.
  2. **No Background Pull Worker:** `EMAIL_PULL_INCREMENTAL` is defined in `queue-config.integrations.ts` but has **zero worker consumer** in `apps/worker` (`email-sync.ts` only polls `microsoft_graph`).
  3. **Broken `gmailHistoryId` Cursor (`email-integration.gmail.ts:219`):** On initial sync, stores `messages[0]?.id` (a message ID, NOT `profile.historyId`) as `deltaState.gmailHistoryId`, causing subsequent incremental `history` calls to fail with 400/404.
  4. **Missing Body Persistence (`email-integration.gmail.ts:195-210`):** Pull fetches `format=full` but never extracts or stores `bodyHtml` or `bodyText` (only headers `From`, `To`, `Subject`, `internalDate`), capped at 30 messages per pull.

#### 5b. Google Calendar
- **Business Purpose:** Bidirectional Google Calendar sync (push CRUD with `If-Match` etag conflict detection, 2-min incremental pull using `syncToken`, daily Google watch channel renewal at 03:00 UTC).
- **Endpoints Used (`apps/worker/src/queues/calendar-sync-google.ts`):**
  - `POST/PATCH/DELETE https://www.googleapis.com/calendar/v3/calendars/primary/events[/{externalId}]`
  - `GET https://www.googleapis.com/calendar/v3/calendars/primary/events?syncToken=...` (or initial 30-day `timeMin` pull)
  - `POST https://www.googleapis.com/calendar/v3/calendars/primary/events/watch` (7-day TTL, sends `GOOGLE_CALENDAR_WEBHOOK_URL`)
- **Local DB Tables:** `calendar_events`, `integration_tokens` (`provider = 'google_workspace'`).
- **Implementation Status & Critical Gaps:** **PARTIAL / BROKEN OAUTH.**
  1. **No OAuth Route:** No route anywhere creates a `google_workspace` `IntegrationToken`; `GOOGLE_OAUTH_CLIENT_ID`/`SECRET`/`REDIRECT_URI` exist only in `.env.example`.
  2. **No Webhook Receiver:** `GOOGLE_CALENDAR_WEBHOOK_URL` is registered with Google, but no Fastify route accepts Google Calendar push notifications.
  3. **No Token Refresh in Worker** (`calendar-sync.ts:141,392`).
  4. **`deltaState` Overwrite Bug (`calendar-sync-google.ts:334`):** `renewGoogleWatchChannel` overwrites `deltaState`, wiping out `calendarSyncToken`.
  5. **No Pagination:** Ignores `nextPageToken` on initial/delta pulls.

#### 5c. Google Meet
- **Business Purpose:** Creates/deletes Google Calendar events with auto-generated Meet links (`conferenceDataVersion=1`, `conferenceSolutionKey.type = 'hangoutsMeet'`, `apps/api/src/services/calls/google-meet.service.ts`).
- **Status & Gaps:** **PARTIAL / BROKEN OAUTH + STUB RECORDING.** Depends on `provider = 'google_workspace'` token (no OAuth flow, no token refresh), and `calls.ts:151-164` stubs out recording download.

---

### 6. Slack

- **Business Purpose:** Workspace OAuth v2 install, channel directory & user-email mapping, outbound Block Kit channel posts / threaded replies / 1:1 DMs (`slack.service.ts`), Events API channel updates, and `/bidstack` slash commands (`lead create`, `search`, `tasks today`).
- **Integration Type:** OAuth v2 + Slack Web API (REST) + Events API Webhook + Slash Command Webhook.
- **Auth, Scopes & Env Vars:**
  - `SLACK_CLIENT_ID`, `SLACK_CLIENT_SECRET`, `SLACK_REDIRECT_URI`, `SLACK_SIGNING_SECRET`, `SLACK_HTTP_TIMEOUT_MS` (default `10_000ms`).
  - Code-requested scopes (`slack.helpers.ts` / `slack.ts`): `chat:write`, `channels:read`, `groups:read`, `im:write`, `users:read`, `users:read.email`.
  - Inbound verification: `X-Slack-Signature` (`v0=HMAC-SHA256(signingSecret, "v0:<ts>:<rawBody>")`) with `timingSafeEqual` and 5-min timestamp replay guard.
- **Endpoints Used:**
  - `https://slack.com/oauth/v2/authorize`, `POST https://slack.com/api/oauth.v2.access`
  - `GET/POST https://slack.com/api/{auth.test,auth.revoke,conversations.list,users.list,conversations.open,chat.postMessage}`
- **Inbound Routes:**
  - `slackOAuthRoutes` (`apps/api/src/routes/integrations/slack.ts`): OAuth start/callback, `/channels`, `/workspace`, `/disconnect`, `/events` (`url_verification`, `channel_created`, `member_joined_channel`).
  - `slackCommandsPlugin` (`apps/api/src/routes/integrations/slack-commands.ts`): `POST /api/v1/integrations/slack/commands` (properly mounted! Uses plugin-scoped `application/x-www-form-urlencoded` raw-body parser).
- **Local DB Tables:** `integration_tokens` (`provider='slack'`), `slack_workspaces`, `slack_channels`, `slack_user_mappings`, `leads`, `contacts`, `tasks`.
- **Implementation Status & Critical Bugs / Manifest Drift:** **PARTIAL / FRAGILE.**
  1. **Double-Prefix Mount Bug:** `slackOAuthRoutes` is mounted at `/api/v1/integrations/integrations/slack/...` (whereas `slackCommandsPlugin` is correctly mounted at `/api/v1/integrations/slack/commands`).
  2. **Broken Events API Signature Verification (`slack.ts:404`):** Signs `JSON.stringify(req.body)` instead of raw request bytes (unlike `slack-commands.ts`, which properly captures `rawBody`).
  3. **No Async Delivery Workers:** `SLACK_SEND_MESSAGE` (`slack.send-message`) and `SLACK_DM_USER` (`slack.dm-user`) in `queue-config.integrations.ts` have **no worker consumers** in `apps/worker`.
  4. **Manifest Drift (`integrations/slack-app/manifest.yml`):** Declares `/integrations/slack/interactive` (no route exists), `app_mention` event (unhandled), redirect `/integrations/slack/callback` (vs `/oauth/callback`), and different scopes (`chat:write.public`, `commands`, `incoming-webhook` vs `channels:read`, `groups:read`). Slash command links hardcode `https://app.bidstack.io/...`.

---

### 7. Twilio (SMS & Programmable Voice)

#### 7a. Twilio SMS
- **Business Purpose:** Outbound SMS to contacts/leads with TCPA opt-out enforcement (`SmsConsent`), inbound SMS logging + CTIA `STOP` keyword opt-out (`stop|stopall|unsubscribe|end|quit|cancel`), delivery status callbacks with segment cost tracking (`costMicros`), and rate-limited bulk drip SMS via BullMQ (`sms.send`, `sms.bulk-send`).
- **Auth & Env Vars:** Per-org `IntegrationToken` (`provider='twilio'`, `accessTokenEncrypted = JSON({ accountSid, authToken })`, `externalAccountId = E.164 fromNumber`). HTTP Basic Auth to `https://api.twilio.com/2010-04-01/Accounts/{sid}/Messages.json`. Env: `TWILIO_HTTP_TIMEOUT_MS` (15s), `OUTBOUND_SMS_DAILY_{ORG,USER}_LIMIT`, `OUTBOUND_SMS_DAILY_ORG_COST_CAP_MICROS`, `OUTBOUND_SMS_ESTIMATED_SEGMENT_COST_MICROS`.
- **API Routes (`apps/api/src/routes/integrations/twilio.ts`):**
  - Public Webhooks: `POST /api/v1/integrations/twilio/webhook/status`, `POST /api/v1/integrations/twilio/webhook/inbound` (validated via `X-Twilio-Signature` HMAC-SHA1 over `URL + sorted params`).
  - Authenticated: `POST /api/v1/integrations/twilio/test`, `POST /api/v1/sms/send` (`integrations:write`), `GET /api/v1/sms/messages`, `GET /api/v1/sms/consent/:phoneNumber`.
- **Workers & Idempotency (`apps/worker/src/queues/sms.ts`):** `sms.send` (concurrency `1`, limiter `1 msg/sec` A2P 10DLC, Redis 24h claim key `sms:claim:{jobId}` reconciling lost DB rows on crash) and `sms.bulk-send` (concurrency `5`, fans out staggered 1s/msg).
- **Local DB Tables:** `integration_tokens`, `sms_messages`, `sms_consents`, `activities`.
- **Implementation Status & Gaps:** **PARTIAL / FRAGILE.** (1) **Missing Form-Urlencoded Parser:** Twilio sends `application/x-www-form-urlencoded`, but neither `server.ts` nor `twilio.ts` registers a formbody parser (returns HTTP 415 on real Twilio POSTs unless JSON); (2) **No Connect Route:** No HTTP route saves a `provider='twilio'` `IntegrationToken`; (3) Worker `sms.ts` bypasses SERUM policy and outbound daily cost caps enforced in API `twilio-sms.service.ts`.

#### 7b. Twilio Programmable Voice
- **Business Purpose:** Outbound CRM dial-out (`POST https://api.twilio.com/2010-04-01/Accounts/{sid}/Calls.json`, `Record=true`, `RecordingChannels=dual`), TwiML call routing, status/recording webhooks, and MP3 recording download (`downloadTwilioRecording`, 45s timeout, 50 MB streaming cap) into S3 → Deepgram → Claude pipeline.
- **Auth & Env Vars:** **Global deployment env vars** `TWILIO_ACCOUNT_SID`, `TWILIO_AUTH_TOKEN`, `TWILIO_VOICE_PHONE_NUMBER`, `TWILIO_RECORDING_DOWNLOAD_TIMEOUT_MS` (45s) — note divergence from per-org `IntegrationToken` used by SMS!
- **Webhooks (`apps/api/src/routes/integrations/calls-webhooks.ts`):**
  - `POST /api/v1/integrations/twilio-voice/webhook` (updates `CallSession`, enqueues `call.fetch-recording`)
  - `POST /api/v1/integrations/twilio-voice/twiml/:callSessionId`
- **Implementation Status & Critical Gaps:** **PARTIAL / STUB TWIML.** (1) `twiml/:callSessionId` is a **stub** returning `<Response><Say>Connecting your call. Please wait.</Say><Pause length="1"/></Response>` (never `<Dial>`s the contact; `generateDialTwiml` in `twilio-voice.service.ts` is unused); (2) If `x-twilio-signature` header is omitted on `twiml/:callSessionId`, validation is **skipped** (`calls-webhooks.ts:366`); (3) Missing `application/x-www-form-urlencoded` parser; (4) Doc comment claims HMAC-SHA256 while code correctly computes HMAC-SHA1.

---

### 8. Zoom Video Calls

- **Business Purpose:** Instant/scheduled Zoom meeting creation with cloud auto-recording, webhook ingestion for meeting end & recording completion, and recording handoff to transcription.
- **Integration Type:** Server-to-Server OAuth (`account_credentials`) + Zoom REST v2 + Webhook (`POST /api/v1/integrations/zoom/webhook`).
- **Auth & Env Vars:** Global env `ZOOM_ACCOUNT_ID`, `ZOOM_CLIENT_ID`, `ZOOM_CLIENT_SECRET`, `ZOOM_SECRET_TOKEN`. S2S token cached in-process for 55 min (`apps/api/src/services/calls/zoom.service.ts:61`).
- **Endpoints Used:**
  - `POST https://zoom.us/oauth/token?grant_type=account_credentials&account_id=...` (HTTP Basic Auth)
  - `POST https://api.zoom.us/v2/users/me/meetings` (`auto_recording: 'cloud'`)
  - `GET https://api.zoom.us/v2/meetings/{doubleEncodedUuid}/recordings`
- **Webhook Events & Verification (`calls-webhooks.ts:49-147`):**
  - `endpoint.url_validation`: HMAC-SHA256 of `plainToken` (hardened against signing-oracle abuse by rejecting `:` in `plainToken`).
  - `meeting.ended`: Marks `CallSession` `COMPLETED`.
  - `recording.completed`: Enqueues `call.fetch-recording` (`provider: 'ZOOM'`).
  - Verification: `x-zm-signature: v0=<hex>` + `x-zm-request-timestamp` (±5 min replay check).
- **Local DB Tables:** `call_sessions`, `call_summaries`.
- **Implementation Status & Fragilities:** **PARTIAL / FRAGILE.** (1) `calls-webhooks.ts:74` expects `req.rawBody` from a `rawBody` plugin not registered in `server.ts`, falling back to `JSON.stringify(req.body)` which breaks HMAC if Zoom JSON spacing/key order differs; (2) `calls.ts:139-144` passes Zoom's authenticated `download_url` directly to Deepgram without downloading to S3 or appending a Zoom token; (3) No fetch timeouts in `zoom.service.ts`; (4) Single-tenant global Zoom account only.

---

### 9. Deepgram (Call Audio Transcription)

- **Business Purpose:** Post-call speech-to-text with word-level timestamps, speaker diarization (mono) or multichannel separation (Twilio dual-channel), and PCI/numeric PII redaction (`redact=pci,numbers`).
- **Integration Type:** REST API (`apps/api/src/services/calls/transcription.service.ts` + duplicate in `apps/worker/src/services/calls/transcription.service.ts`).
- **Auth & Endpoint:** `Authorization: Token <DEEPGRAM_API_KEY>`, `POST https://api.deepgram.com/v1/listen?model=nova-3&language=en-US&smart_format=true&punctuate=true&diarize=...&utterances=true&redact=pci,numbers` (supports JSON `{ url }` or raw binary audio buffer).
- **Local DB Tables:** `call_sessions` (`transcriptText`, `transcriptStructured`).
- **Implementation Status & Limitations:** **LIVE.** Limitations: hardcoded `language=en-US` (despite comment praising French accuracy), no explicit fetch timeout, and duplicated file across `apps/api` and `apps/worker`.

---

### 10. DocuSign & Internal E-Signature Engine

- **Business Purpose:** Sends PDF documents for e-signature via DocuSign envelopes (or built-in `INTERNAL` canvas-signing fallback at `/sign/:token`), tracks append-only audit trail (`SignatureEvent`), ingests DocuSign Connect webhooks, and runs 6-hour stale-envelope polling.
- **Integration Type:** RS256 JWT Bearer OAuth + DocuSign eSignature REST API v2.1 + Connect HMAC Webhook + BullMQ Workers (`signature.poll`, `signature.reminder`).
- **Auth & Env Vars:** Global env `DOCUSIGN_ACCOUNT_ID`, `DOCUSIGN_INTEGRATION_KEY`, `DOCUSIGN_USER_ID`, `DOCUSIGN_PRIVATE_KEY` (base64 PEM), `DOCUSIGN_BASE_URL` (default `https://demo.docusign.net/restapi`), `DOCUSIGN_WEBHOOK_HMAC_KEY`. Scope: `signature impersonation`. Access token cached in-process in API (re-fetched per job in worker).
- **Exact Endpoints Used:**
  - `POST https://account-d.docusign.com/oauth/token` (`urn:ietf:params:oauth:grant-type:jwt-bearer`)
  - `POST {baseUrl}/v2.1/accounts/{accountId}/envelopes` (base64 PDF + `/sig/` anchor `signHereTabs`)
  - `GET {baseUrl}/v2.1/accounts/{accountId}/envelopes/{envelopeId}` (in `signature.poll` worker)
  - `PUT {baseUrl}/v2.1/accounts/{accountId}/envelopes/{envelopeId}` (voiding)
- **Webhook (`POST /api/v1/signatures/webhook/docusign`, `routes/signatures.ts:285`):**
  - Captures exact raw bytes via plugin-scoped `addContentTypeParser('application/json', { parseAs: 'buffer' })`.
  - Fails closed (`503`) if `DOCUSIGN_WEBHOOK_HMAC_KEY` unset; verifies `X-DocuSign-Signature-1` base64 HMAC-SHA256 with `timingSafeEqual`.
  - Atomic DB idempotency gate prevents re-processing same status or reopening terminal states (`SIGNED`, `VOIDED`, `DECLINED`, `EXPIRED`).
- **Local DB Tables:** `signature_requests`, `signature_events`, `documents`.
- **Implementation Status & Critical Gaps:** **PARTIAL (SANDBOX HARDCODED).**
  1. **Hardcoded Demo Auth Host:** `aud: 'account-d.docusign.com'` and `https://account-d.docusign.com/oauth/token` are hardcoded in BOTH `signature.service.ts:78,92` and `apps/worker/src/queues/signatures.ts:108,121`, blocking production DocuSign (`account.docusign.com`).
  2. **Stub Reminder Worker (`worker/queues/signatures.ts:279-297`):** Does not send emails — logs `"would send reminder email"` and writes a synthetic `DELIVERED` event.
  3. **Global Single-Tenant Credentials:** One DocuSign account shared across all orgs.

---

### 11. Company Enrichment, Tech Stack & Buying Intelligence Providers

#### 11a. Apollo.io (+ GDELT News Cross-Check)
- **Business Purpose:** Privacy-first company firmographics, headcount trends, intent topics, hiring signals, tech stack, news/funding signals, and opt-in executive titles (no contact emails/phones stored by default).
- **Integration Type:** MCP Streamable HTTP (preferred) + REST v1 fallback (`apps/worker/src/queues/company-enrich-apollo.ts`, 1,518 LOC) + GDELT Doc 2.0 public news cross-check.
- **Auth & Env Vars:**
  - MCP lane: `APOLLO_MCP_URL`, `APOLLO_MCP_BEARER_TOKEN`, `APOLLO_MCP_TIMEOUT_MS` (10s), `APOLLO_MCP_ENABLE_CREDIT_TOOLS`, `APOLLO_MCP_ENABLE_EXECUTIVE_SEARCH`, `APOLLO_MCP_{SEARCH_COMPANIES,GET_COMPANY,GET_JOB_POSTINGS,SEARCH_PEOPLE}_TOOL`.
  - REST lane: `APOLLO_API_KEY` (`X-Api-Key` header), `APOLLO_API_ENABLE_PEOPLE_SEARCH`, `APOLLO_API_PEOPLE_SEARCH_PER_PAGE`.
  - Cross-check: `APOLLO_NEWS_CROSSCHECK_ENABLED`.
  - Job integrity: HMAC-signed BullMQ job payloads (`BIDSTACK_JOB_SIGNING_SECRET` / `JOB_SIGNING_SECRET`).
- **Endpoints Used:**
  - MCP JSON-RPC 2.0: `search_companies`, opt-in `get_company`, `get_job_postings`, `search_people`.
  - REST: `https://api.apollo.io/api/v1/organizations/enrich`, opt-in `https://api.apollo.io/api/v1/mixed_people/api_search`.
  - GDELT: `https://api.gdeltproject.org/api/v2/doc/doc`.
- **Caching, Retries & Storage:** 7-day company freshness cache (`APOLLO_COMPANY_CACHE_TTL_MS`), 5 BullMQ attempts with 30s exponential backoff, concurrency `5`. Persists to `company_enrichments`, `companies`, `audit_log`.
- **Status:** **LIVE.**

#### 11b. Seamless.AI
- **Business Purpose:** Paid company enrichment (employees, revenue, technologies, funding, news, LinkedIn, SIC) taking priority over keyless Wikidata (`apps/api/src/providers/company-seamless-enrichment.ts`, wired into `services/crm/company-enrichment.service.ts`).
- **Auth & Env Vars:** MCP-first (`SEAMLESS_MCP_URL`, `SEAMLESS_MCP_BEARER_TOKEN`, `SEAMLESS_MCP_SEARCH_COMPANIES_TOOL`, `SEAMLESS_MCP_TIMEOUT_MS`), REST fallback (`POST https://api.seamless.ai/api/client/v1/search/companies`, header `Token: <apiKey>`, 15s timeout). Supports per-org encrypted key in `integration_configs` via `GET/PUT/DELETE/POST(:test) /api/v1/integrations/data-providers/credentials/seamless` (`data-provider-credentials.routes.ts`) or global `SEAMLESS_API_KEY` / `SEAMLESS_API_BASE_URL`.
- **Status:** **LIVE** (fail-open to Wikidata on error/missing key).

#### 11c. Tech Stack MCP (BuiltWith / Wappalyzer / Custom)
- **Business Purpose:** Detects company technologies/vendors from one or multiple external MCP sources (`apps/api/src/providers/company-tech-stack-mcp.ts`, merged into `technical-stack.service.ts`).
- **Auth & Env Vars:** Legacy single source (`TECH_STACK_MCP_URL`, `TECH_STACK_MCP_BEARER_TOKEN`, `TECH_STACK_MCP_TOOL` default `detect_company_technologies`, `TECH_STACK_MCP_LABEL`, `TECH_STACK_MCP_TIMEOUT_MS` default 12s) + dynamic multi-source fan-out via `TECH_STACK_MCP_SOURCE_IDS` (e.g., `builtwith,wappalyzer`) reading `TECH_STACK_MCP_<ID>_{URL,BEARER_TOKEN,TOOL,LABEL,TIMEOUT_MS}`.
- **Status:** **LIVE.**

#### 11d. Sillage Buying-Intent Signals
- **Business Purpose:** Fetches prioritized B2B GTM buying-intent signals (hiring, executive/champion moves, competitor engagement, funding, press) mapped directly into shared `Trigger` schema (`apps/api/src/providers/sillage-signals.ts`, `sillage-mcp-client.ts`, `routes/sillage-signals.ts`, `lib/sillage-intel-augment.ts`).
- **Auth & Endpoints:** Platform-level env only. MCP-first (`SILLAGE_MCP_URL`, optional `SILLAGE_MCP_BEARER_TOKEN`, tool `SILLAGE_MCP_SIGNALS_TOOL` default `account_signals`, 12s timeout) → REST fallback (`SILLAGE_API_BASE_URL` default `https://api.getsillage.com`, path `SILLAGE_REST_SIGNALS_PATH` default `/v1/accounts/signals`, `SILLAGE_API_KEY`). Uses SSRF-safe `createSafeFetch()`.
- **Status:** **LIVE** (note comment: default REST path is configurable pending published vendor API docs).

#### 11e. InfoSearch Lead Intel (MCP)
- **Business Purpose:** Surfaces outbound call lists & lead intel by company name (`apps/api/src/lib/infosearch-client.ts`, `routes/infosearch.ts`) and fire-and-forget logs account-view activity back to InfoSearch.
- **Auth & Endpoints:** Env-gated (`INFOSEARCH_ENABLED=true`, `INFOSEARCH_MCP_URL`, `INFOSEARCH_API_KEY` Bearer, 8s timeout). JSON-RPC `tools/call`: `search_leads`, `log_activity`.
- **Status:** **PARTIAL (Preview Fallback / Unverified Vendor Spec).** Returns 3 hardcoded sample leads (`preview: true`) when unconfigured; explicit `TODO(InfoSearch)` to confirm tool names against live InfoSearch MCP manifest.

#### 11f. Competitor Research (USAspending.gov + Tavily Web Search)
- **Business Purpose:** Grounded, cite-or-omit competitive intelligence (`apps/worker/src/queues/competitor-research.ts`, `packages/shared/src/competitor-intel/`).
- **Endpoints & Auth:**
  1. Keyless federal award pricing via `POST https://api.usaspending.gov/api/v2/search/spending_by_award/`.
  2. Optional web search via `POST https://api.tavily.com/search` (`COMPETITOR_SEARCH_PROVIDER=tavily`, `COMPETITOR_SEARCH_API_KEY`, max 6 docs). Comment notes `exa` and `serpapi` are not yet wired.
  3. SSRF-guarded page fetching (`createResearchFetch()`, `COMPETITOR_RESEARCH_UA`) → prompt-injection-safe `runRfpCompletion()` → strict URL-allowlist verification (unfetched URLs dropped) → writes `competitor_insights` (superseding prior active rows).
- **Status:** **LIVE.**

#### 11g. Open Public Data Connectors & Brand Asset Proxies
- **Wikidata, Wikimedia Commons & Wikipedia (`company-open-enrichment.ts`):** Keyless (`wbsearchentities`, `wbgetentities` properties `P856/P154/P18/P571/P1128/P452`, `en.wikipedia.org/api/rest_v1/page/summary`). Disabled via `BIDSTACK_OPEN_ENRICHMENT_DISABLED`. **Status: LIVE.**
- **SEC EDGAR (`open-data-connectors.ts`):** Keyless (`https://www.sec.gov/files/company_tickers.json`, `SEC_USER_AGENT` header, 4.5s timeout) resolving ticker → CIK + submission JSON URL. **Status: LIVE.**
- **USAspending.gov (`open-data-connectors.ts`):** Keyless award search signal for cockpit (`api.usaspending.gov/api/v2/search/spending_by_award/`). **Status: LIVE.**
- **Google News RSS (`company-news-signal.ts`):** Keyless (`https://news.google.com/rss/search?q=...`, 8s timeout, max 8 items). **Status: LIVE.**
- **Same-Origin Logo & Tech Icon Proxy (`GET /api/v1/logo`, `routes/company-logo.ts`):** Public SSRF-safe proxy with 7-day in-memory cache (max 500 entries, 3.5s timeout). Priority chain for `?domain=`: Logo.dev (`LOGO_DEV_TOKEN`) → Brandfetch (`BRANDFETCH_LOGO_TOKEN`) → Google Favicons (`www.google.com/s2/favicons`) → DuckDuckGo Icons (`icons.duckduckgo.com`). For `?tech=`: Simple Icons (`cdn.simpleicons.org`) → Devicon (`cdn.jsdelivr.net/gh/devicons/devicon`). **Status: LIVE.** (Note: `open-data-connectors.ts:232` checks `BRANDFETCH_API_KEY` whereas `company-logo.ts:66` reads `BRANDFETCH_LOGO_TOKEN` — env var mismatch!)
- **Catalog-Only Stubs (`open-data-connectors.ts:194-226,424-446`):** **SAM.gov** (`SAM_GOV_API_KEY`), **Companies House** (`COMPANIES_HOUSE_API_KEY`), and **TradingView Widgets** have catalog status entries ONLY — **zero live API fetchers** exist in the codebase. **Status: STUB / CATALOG-ONLY.**

---

### 12. 360Learning LMS (Mantu Academy Sales Toolkits)

- **Business Purpose:** Live read-only fetch of sales-enablement courses filtered by sector tags into Sales Toolkits (`apps/api/src/lib/lms-360learning.ts`, consumed by `apps/api/src/routes/sales-toolkits.ts`). Content is never persisted locally.
- **Auth & Endpoint:** `LMS_360L_ENABLED=true`, `LMS_360L_BASE_URL`, `LMS_360L_API_KEY` (`Authorization: Bearer`, 8s timeout) → `GET {base}/api/v2/courses` (sliced to 100).
- **Status & Limitations:** **PARTIAL (Preview Fallback / Unverified Spec).** Returns 4 sample courses when unconfigured; explicit `TODO(360L)` notes endpoint & auth header have not been verified against real 360Learning REST docs.

---

### 13. Zapier (Partner App & REST-Hook Routes)

- **Business Purpose:** Partner-side Zapier app (`integrations/zapier-app/`) providing 3 triggers (`new_lead`, `new_contact`, `deal_stage_change`) and 3 create actions (`create_lead`, `create_contact`, `create_task`) backed by REST-hook subscriptions (`apps/api/src/routes/integrations/zapier.ts`).
- **Auth & Endpoints (`zapier.ts`):** Bearer API key SHA-256 matched against `ZapierApp.apiKeyHash`. Routes defined: `POST /zapier/auth/test`, `POST /zapier/subscribe` (SSRF-checked via `isPublicHostname`), `DELETE /zapier/subscribe/:id`, `GET /zapier/triggers/NEW_LEAD`, `GET /zapier/triggers/NEW_CONTACT`.
- **Local DB Tables:** `zapier_apps`, `zapier_subscriptions`.
- **Implementation Status & Critical Gaps:** **UNREGISTERED / DEAD.**
  1. `zapierRoutes` is **NOT imported or registered** in `apps/api/src/server.routes.ts` or `apps/api/src/server.ts`.
  2. No admin route exists to create/revoke `ZapierApp` API keys.
  3. No BullMQ worker consumes `ZAPIER_WEBHOOK` (`zapier-webhook` in `queue-config.integrations.ts`) and nothing fans out events to `ZapierSubscription`.
  4. `integrations/zapier-app/triggers/deal-stage-change.js` targets `DEAL_STAGE_CHANGE` polling which is not implemented in `zapier.ts`.

---

### 14. CRM Migrations (HubSpot OAuth, Salesforce CSV, Generic CSV) & `@bidstack/integrations`

#### 14a. HubSpot OAuth Migration Connector
- **Business Purpose:** One-way historical CRM import of HubSpot Companies, Contacts, Deals, and Tasks with cursor pagination, deduplication (`skip|update|duplicate`), and full undo via `AuditLog`.
- **Auth, Scopes & Env Vars (`apps/api/src/lib/hubspot-client.ts`, `routes/migrations-hubspot.routes.ts`):**
  - `HUBSPOT_CLIENT_ID`, `HUBSPOT_CLIENT_SECRET`, `HUBSPOT_REDIRECT_URI`.
  - Scopes: `crm.objects.companies.read`, `crm.objects.contacts.read`, `crm.objects.deals.read`, `crm.objects.tasks.read`, `oauth`.
  - OAuth `state` is AES-256-GCM authenticated-encrypted (`orgId`, `userId`, `ts` < 10 min). Tokens encrypted in `integration_configs` (`type='hubspot'`, `name='hubspot-migration'`); raw tokens are never placed in BullMQ payloads.
- **Endpoints Used:**
  - `https://app.hubspot.com/oauth/authorize`, `POST https://api.hubapi.com/oauth/v1/token`
  - `GET https://api.hubapi.com/crm/v3/objects/{companies|contacts|deals|tasks}?limit=100&properties=...&after=...` (15s timeout, 429 reads `Retry-After` defaulting to 10s).
- **API Routes:** `GET /api/v1/migrations/hubspot/auth`, `GET /api/v1/migrations/hubspot/callback` (public), `POST /api/v1/migrations/start-hubspot` (`settings:write`, rate limit 5/min, SERUM `hubspot` check).
- **Worker (`apps/worker/src/queues/migration.ts`):** Processes 100-row chunks (concurrency `4`, 5 attempts, 10s exponential backoff), chains next chunk via `paging.next.after`, enforces SERUM `hubspot` policy, writes undo `AuditLog` entries.
- **Status & Known Gaps:** **LIVE (with gaps).** (1) **No OAuth token refresh in `migration.ts`** — imports exceeding the ~30-min HubSpot access token lifetime fail with `"reconnect HubSpot"`; (2) `migrations-hubspot.routes.ts:271` allows selecting `tasks`, but `migration.ts:38-57` only supports `company|contact|lead|opportunity` (`normalizeEntity('tasks')` returns `null`!).

#### 14b. Salesforce & Generic CSV Migrations
- **Business Purpose:** Client-parsed Salesforce/CSV row import stored in Redis (`1h` TTL) and processed in 100-row chunks by `migration` worker (`routes/migrations.ts`, `worker/queues/migration.ts`).
- **Status:** **LIVE** (CSV-only; there is NO live Salesforce API OAuth migration route).

#### 14c. Legacy Plugin Package (`packages/integrations`)
- **Contents:** `SalesforcePlugin` (OAuth v60.0 + `salesforce_query`/`salesforce_create_record` tools; `sync()` is a TODO stub), `MicrosoftPlugin` (OAuth + calendar/mail tools; `sync()` is a TODO stub), `OdooPlugin` (wraps `OdooMcpClient` using mismatched tool names `odoo_status_probe`/`odoo_search_read`/`odoo_partner_autocomplete`).
- **Status:** **DEAD / UNIMPORTED.** `@bidstack/integrations` is never imported by `apps/api`, `apps/worker`, or `apps/mcp-server`. `SALESFORCE_*` and `MICROSOFT_CLIENT_ID`/`SECRET`/`REDIRECT_URI` env vars are only read inside this unused package.

---

### 15. Document Extraction, OmniParse & Local OCR

- **Business Purpose:** Extracts text/structure from uploaded RFP, account, and contract documents inside an isolated sandbox (`extract-text-sandbox.ts` + `extract-text.ts`) feeding `document-extract` and `rfp.requirement-extract` workers.
- **Integration Type:** Optional external REST multipart service (OmniParse) + Built-in CPU parsers (`pdf-parse` v2, `mammoth`, `word-extractor`, `node-pptx-parser`, `@e965/xlsx`) + Local CLI OCR subprocesses (`ocrmypdf`, `tesseract`).
- **Endpoints & Env Vars (`apps/worker/src/lib/extract-text.ts`, `docs/OMNIPARSE.md`):**
  - `OMNIPARSE_BASE_URL` (unset = disabled), `OMNIPARSE_TIMEOUT_MS` (default `60_000ms`). No auth header sent (assumes private sidecar/network).
  - Endpoints: `POST {base}/parse_document` (PDF/DOC/DOCX/PPT/PPTX), `POST {base}/parse_media/image` (raster/HEIC/HEIF), `POST {base}/parse_media/audio`, `POST {base}/parse_media/video`.
  - Local OCR: `BIDSTACK_OCR_ENABLED=true`, `BIDSTACK_OCRMYPDF_BIN` (`ocrmypdf`), `BIDSTACK_TESSERACT_BIN` (`tesseract`), `BIDSTACK_OCR_LANGUAGES` (`eng`), `BIDSTACK_OCR_TIMEOUT_MS` (`120_000ms`), `OCR_MAX_BUFFER` (`20 MB`). Triggers on PDFs with `<50` extracted chars or raster images.
- **Error Handling:** Fail-open from OmniParse → built-in CPU parsers (except audio/video, which require OmniParse). Runs inside worker-thread/process sandbox (`extract-text-sandbox.ts`) to isolate untrusted file parsing.
- **Local DB Tables:** `document_extractions`, `document_versions`, `bid_documents`, `account_solutions`, `account_products`, `requirements`.
- **Status:** **LIVE.**

---

### 16. Auth & Identity: Clerk

- **Business Purpose:** Production authentication via Clerk JWT verification (`@clerk/backend` `verifyToken`), RBAC org/user resolution, SSO email-domain restriction, API key auth (`bidstack_*` SHA-256), and automatic tenant bootstrap via Svix webhooks.
- **Auth & Env Vars (`apps/api/src/plugins/auth.ts`, `routes/webhooks-clerk.ts`):**
  - `CLERK_SECRET_KEY`, `VITE_CLERK_PUBLISHABLE_KEY` (frontend), `CLERK_WEBHOOK_SECRET` (`whsec_*`), `SSO_ALLOWED_EMAIL_DOMAINS`.
  - Dev-only stub auth gated strictly on `NODE_ENV !== 'production'` (`BIDSTACK_ALLOW_STUB_AUTH`, `BIDSTACK_ALLOW_STUB_ROLE_HEADER`, `BIDSTACK_ALLOW_STUB_ORG_HEADER`).
  - Verified-session DB cache: 60s TTL, max 50,000 entries, keyed on SHA-256 of `(clerkUserId, sessionId, clerkOrgId, orgRole)`.
- **Inbound Webhook (`POST /webhooks/clerk`, `routes/webhooks-clerk.ts`):**
  - Public, rate-limited 60/min, captures raw JSON string.
  - Verifies Svix headers (`svix-id`, `svix-timestamp` ±5 min, `svix-signature` `v1,<base64>` HMAC-SHA256 over `{id}.{timestamp}.{rawBody}` with `timingSafeEqual`). Fails closed (`503`) if `CLERK_WEBHOOK_SECRET` unset.
  - Events: `organization.created` (upserts `Org` + seeds system roles/permissions atomically), `organization.updated` (syncs name or bootstraps), `organization.deleted` (log-only — tenant data intentionally retained). Ignores `user.*` events (`200 ok`).
- **Local DB Tables:** `orgs`, `users`, `roles`, `role_permissions`, `user_roles`, `api_keys`, `audit_log`.
- **Status:** **LIVE.**

---

### 17. Email Delivery (Resend / SMTP) & Web Push (VAPID)

- **Business Purpose (Intended vs Actual):** `.env.example` defines `RESEND_API_KEY`, `NOTIFICATION_FROM_EMAIL`, `VAPID_PUBLIC_KEY`, `VAPID_PRIVATE_KEY`, `VAPID_SUBJECT`, and `VITE_VAPID_PUBLIC_KEY`.
- **Verified Code Reality:**
  - `apps/api/src/services/notification.service.ts` ONLY writes in-app `notifications` DB rows and publishes to the internal WebSocket channel `notification:user:{userId}` via `realtime.service.ts` (Redis pub/sub).
  - `apps/api/src/routes/booking-email.ts` contains pure HTML/text template builders only (no Resend/SMTP transport).
  - `apps/worker/src/queues/signatures.ts:279` explicitly states: `"Email sending is not yet wired. This is where you'd call an email service (Resend, SendGrid, etc.)."`
  - Zero references to `RESEND_API_KEY`, `VAPID_*`, `nodemailer`, or `web-push` exist anywhere in `apps/` or `packages/`. Outbound email only works via user-connected Gmail/Outlook OAuth (`email-integration.service.ts`).
- **Status:** **STUB / UNIMPLEMENTED** (in-app realtime notifications are LIVE; transactional Resend/SMTP and Web Push VAPID are vaporware).

---

### 18. Object Storage (Local FS, AWS S3 / R2 / MinIO, Call Recordings S3, Azure Blob Gap)

- **Business Purpose:** Stores uploaded bid/account files (`apps/api/src/storage/index.ts`, `apps/worker/src/lib/storage-read.ts`), GDPR Art. 20 tenant export archives (`apps/worker/src/lib/tenant-export-storage.ts`), call audio recordings (`apps/api/src/services/calls/recording-storage.service.ts` + worker twin), and predictive scoring models (`services/scoring/trainer.ts`).
- **Drivers & Env Vars:**
  - `STORAGE_DRIVER=local` (default) | `s3`.
  - **Local FS:** `LOCAL_STORAGE_ROOT` (defaults to monorepo `apps/api/.uploads`), path-traversal guarded (`safeJoin`), org-prefixed keys (`{orgId}/...`), 50 MB read cap.
  - **Primary S3 / S3-Compatible (R2/MinIO):** `@aws-sdk/client-s3` + `@aws-sdk/s3-request-presigner` (lazy dynamic import in API/export, direct import in `storage-read.ts`). Env: `S3_BUCKET`, `S3_REGION` (default `us-east-1`), `S3_ENDPOINT`, `S3_FORCE_PATH_STYLE`, standard AWS credential chain (`AWS_ACCESS_KEY_ID`/`AWS_SECRET_ACCESS_KEY` or IAM role). Presigned PUT/GET URLs expire in 900s; RFC 5987 safe `Content-Disposition`.
  - **Call Recordings S3:** Dedicated bucket & explicit credentials: `CALL_RECORDINGS_S3_BUCKET`, `CALL_RECORDINGS_S3_PREFIX` (`recordings`), `CALL_RECORDINGS_S3_REGION` (`eu-west-1`), `CALL_RECORDINGS_S3_ACCESS_KEY`, `CALL_RECORDINGS_S3_SECRET`, `CALL_RECORDINGS_SIGNED_URL_TTL_SEC` (`300`), `ServerSideEncryption: 'AES256'`.
  - **ML Model S3 Backup:** `BACKUP_S3_BUCKET`, `AWS_REGION` (`services/scoring/trainer.ts`).
  - **Azure Blob Storage:** **NOT IMPLEMENTED.** Zero `@azure/storage-blob` imports or `BlobServiceClient` references exist anywhere in the repo.
- **Status:** **LIVE (Local FS & S3)**; **UNIMPLEMENTED (Azure Blob)**.

---

### 19. Exchange Rates API

- **Business Purpose:** Provides multi-currency conversion rates (EUR base) for CRM deal/opportunity values (`GET /api/v1/exchange-rates`, `apps/api/src/routes/exchange-rates.ts`).
- **Endpoint & Auth:** Public/keyless `GET https://open.er-api.com/v6/latest/EUR` (validates coverage of 13 required currencies: `BRL, COP, CLP, USD, CAD, EUR, GBP, AUD, CHF, JPY, SEK, NOK, DKK`).
- **Caching & Limits:** 1-hour in-memory cache (`CACHE_TTL_MS`), HTTP `Cache-Control: private, max-age=900, stale-while-revalidate=3600`, public route rate-limited to `300 req/min`. No explicit `AbortSignal` timeout on upstream `fetch`.
- **Doc/Env Contradiction:** `.env.example` declares `ECB_RATES_URL`, which is **never read** in code (`open.er-api.com` is hardcoded).
- **Status:** **LIVE.**

---

### 20. Observability (Sentry, Prometheus, OpenTelemetry, Datadog)

- **Sentry (API, Worker, Web):** **LIVE.**
  - API: `apps/api/src/instrument.ts` (`@sentry/node` + `@sentry/profiling-node`, `profilesSampleRate: 0.1`, `tracesSampleRate: 1.0` dev / `0.1` prod) + `apps/api/src/plugins/sentry.ts` (pseudonymous `{ id: userId }` + `orgId` tag, `sendDefaultPii: false`, `beforeSend: scrubSentryEvent`).
  - Worker: `apps/worker/src/plugins/sentry.ts` (`tracesSampleRate: 0.05`, scrubs 18 PII/secret keys, hooks every BullMQ worker `failed` event).
  - Controlled smoke verification: `ops-sentry-smoke.ts` + `sentry.smoke` queue (`SENTRY_SMOKE_ENABLED`, `SENTRY_SMOKE_TOKEN`, `BIDSTACK_SENTRY_SMOKE_TOKEN`).
  - Env vars: `SENTRY_DSN`, `SENTRY_ENVIRONMENT`, `SENTRY_RELEASE`, `SENTRY_TRACES_SAMPLE_RATE`, `VITE_SENTRY_*`.
- **Prometheus Metrics:** **LIVE.**
  - API `GET /metrics` (`apps/api/src/routes/health.ts`): Custom zero-dep text exposition (`http_requests_total`, `http_request_duration_seconds`, `db_query_duration_seconds`, `job_processed_total`, `job_failed_total`, `pdf_render_fallback_total`, process RSS/uptime). Protected by `METRICS_BEARER_TOKEN` in prod.
  - Worker `GET http://:{WORKER_HEALTH_PORT=4002}/metrics` (`apps/worker/src/lib/metrics.ts`): Full `prom-client` registry (`bidstack_worker_jobs_{processed,failed}_total`, `bidstack_worker_jobs_active`, `bidstack_worker_job_duration_seconds` histogram, `bidstack_worker_queue_depth` polled every 30s, default Node metrics). Protected by `METRICS_BEARER_TOKEN`.
- **OpenTelemetry (OTLP):** **LIVE.**
  - `apps/api/src/otel.ts` initialized in `apps/api/src/main.ts:19` before server/DB imports when `OTEL_EXPORTER_OTLP_ENDPOINT` is set (`OTLPTraceExporter` HTTP + `@opentelemetry/auto-instrumentations-node` with `fs` disabled; `OTEL_SERVICE_NAME`, `OTEL_SERVICE_VERSION`). Not wired in `apps/worker` or `apps/mcp-server`.
- **Datadog APM:** **DEAD / DOCS-ONLY.**
  - `docs/observability/datadog.md` and `datadog-dashboards.json` describe `apps/api/src/plugins/datadog.ts`, `apps/worker/src/plugins/datadog.ts`, and `dd-trace`, and `.env.example` lists `DD_API_KEY`, `DD_ENV`, `DD_SERVICE`, `DD_VERSION`, `DD_PROFILING_ENABLED`. **None of those plugins or `dd-trace` calls exist in code.**

---

### 21. Outbound Partner Webhooks (`WebhookSubscription` + `webhook.delivery`)

- **Business Purpose:** Delivers real-time HMAC-signed domain event notifications (and workflow `call_webhook` actions) to customer-registered HTTPS endpoints (`apps/api/src/routes/webhook-subscriptions.ts`, `apps/worker/src/queues/webhook-delivery.ts`).
- **Auth & Security:**
  - Management routes (`GET/POST/PATCH/DELETE /api/v1/webhook-subscriptions`, test ping, delivery logs): Require `webhooks:read`/`webhooks:write` AND **human session only** (API keys rejected for writes via `requireHumanWebhookWrite`).
  - Signing secret (`whsec_<base64url>`): Stored encrypted at rest (`encryptSecret`) + keyed `secretHash`; plaintext returned once on creation.
  - Outbound Headers: `X-Polo-Signature: t=<unix-sec>,v1=<hmac-sha256-hex>` (plus legacy `X-BidStack-Signature` during deprecation window) signing `${t}.${rawJsonBody}`. `eventId` and `t` are frozen at enqueue so all 5 retries sign identically for receiver dedup/replay protection.
  - SSRF Defense: `assertSafeWebhookUrl()` at save and delivery time + DNS-rebinding-safe `createResearchFetch()` checking every redirect hop.
  - Governance: Enforces SERUM `outbound_webhook` policy before every delivery.
- **Retries, Timeouts & Circuit Breaker:** 10s delivery timeout, 5 attempts with 30s exponential backoff, concurrency `20`. Auto-disables subscription after `AUTO_DISABLE_AFTER = 10` consecutive failures (`active = false`).
- **Local DB Tables:** `webhook_subscriptions`, `webhook_deliveries`, `audit_log`.
- **Status:** **LIVE.**

---

### 22. Inbound MCP Server (`apps/mcp-server`) — Complete 34-Tool Catalog

- **Business Purpose:** Exposes Polo PreSales CRM and KAM staging operations as a Model Context Protocol (MCP) server for external AI agents (Dust, Claude Desktop, IDE agents).
- **Transports & Discovery (`apps/mcp-server/src/server.ts`):**
  - `GET /health` (DB + Redis readiness probe; 503 if DB down or Redis down in fail-closed mode)
  - `GET /.well-known/mcp` (metadata: name `Polo PreSales`, vendor `Mantu`, version `0.1.0`)
  - **Primary:** `GET/POST/DELETE /mcp` — Streamable HTTP (`StreamableHTTPServerTransport`, `@modelcontextprotocol/sdk`, stateful `Mcp-Session-Id` bound to owning `keyId`, max `500` combined sessions, 2-hour idle TTL swept every 15 min)
  - **Deprecated Legacy:** `GET /mcp/sse` + `POST /mcp/messages?sessionId=...` (`SSEServerTransport`)
  - Default Port: `PORT_MCP` (`4001` default; mapped to `3001` in `docker-compose.yml`).
- **Authentication & Scopes (`apps/mcp-server/src/auth.ts`):**
  - `Authorization: Bearer <bidstack_* API key>` → SHA-256 lookup in `api_keys` (must not be revoked, soft-deleted, or expired; MUST include `'mcp'` scope).
  - Tool-level scopes (exact-match, non-hierarchical): `'read'`, `'write'`, or `'kam'` (dedicated staging scope so KAM agents holding `['mcp','read','kam']` cannot call canonical CRM mutations).
  - Telemetry: Updates `ApiKey.lastUsedAt` asynchronously; writes 1% cryptographically sampled `apikey.used` `AuditLog` entries (`crypto.randomInt`).
- **Dual Redis-Backed Rate Limiting (`server.ts:123-144`, `plugins/hourly-rate-limit.ts`):**
  - **Per-minute:** `60 req/min` per API key hash (`@fastify/rate-limit`, Redis prefix `bidstack:mcp:perminute:`).
  - **Per-hour:** `600 req/hour` sliding 60×1-min Redis bucket window (`bidstack:mcp:hourly:<keyHash>:<minuteEpoch>`).
  - **Fail-Closed in Production:** Fails closed (`503`) on Redis error when `NODE_ENV=production` (overridable via `MCP_RATE_LIMIT_FAIL_CLOSED`).
- **SERUM Governance (`apps/mcp-server/src/serum-policy.ts`):** Every tool invocation calls `checkSerumToolRuntimePolicy({ orgId, environment, configKey: 'tools', toolName, dryRun: true })` and rejects the tool call if `decision.allowed === false`.
- **Complete Catalog of ALL 34 Exposed MCP Tools (`apps/mcp-server/src/tools/index.ts`):**

| # | Tool Name | Group | Required Scope | Description & Primary DB Tables | Implementation File |
| :-: | --- | --- | :---: | --- | --- |
| 1 | `opportunities.list` | Core/Legacy | `read` | List opportunities by stage/owner/industry/search (`opportunities`) | `tools/opportunities-list.ts` |
| 2 | `opportunities.get` | Core/Legacy | `read` | Fetch single opportunity with full intel payload (`opportunities`) | `tools/opportunities-get.ts` |
| 3 | `opportunity.update` | Core/Legacy | `write` | Patch stage, probability, or value + `audit_log` (`opportunities`) | `tools/opportunity-update.ts` |
| 4 | `contacts.list` | Core/Legacy | `read` | List contacts optionally filtered by customer (`contacts`) | `tools/contacts-list.ts` |
| 5 | `contacts.get` | Core/Legacy | `read` | Fetch single contact by ID (`contacts`) | `tools/contacts-get.ts` |
| 6 | `contacts.create` | Core/Legacy | `write` | Create contact for customer account (`contacts`, `audit_log`) | `tools/contacts-create.ts` |
| 7 | `tasks.list` | Core/Legacy | `read` | List tasks by opportunity/status/assignee (`tasks`) | `tools/tasks-list.ts` |
| 8 | `tasks.create` | Core/Legacy | `write` | Create follow-up task on opportunity (`tasks`, `audit_log`) | `tools/tasks-create.ts` |
| 9 | `tasks.update` | Core/Legacy | `write` | Update task status, title, due date, or assignee (`tasks`, `audit_log`) | `tools/tasks-update.ts` |
| 10 | `proposal.draft` | Core/Legacy | `read` | Draft grounded proposal section from opp/notes/tasks/contacts/references (`opportunities`, `notes`, `tasks`, `contacts`, `references`) | `tools/proposal-draft.ts` |
| 11 | `spotlight_ref` | Core/Legacy | `read` | Semantic/pgvector + keyword search over reference library (`references`, `reference_embeddings`) | `tools/spotlight-ref.ts` |
| 12 | `leads.list` | Core/Legacy | `read` | List leads by status/priority/source/search (`leads`) | `tools/leads-list.ts` |
| 13 | `leads.get` | Core/Legacy | `read` | Fetch lead with BANT qualification, score, intel (`leads`) | `tools/leads-get.ts` |
| 14 | `leads.create` | Core/Legacy | `write` | Create new lead with BANT fields (`leads`, `audit_log`) | `tools/leads-create.ts` |
| 15 | `leads.update` | Core/Legacy | `write` | Update lead status, score, or BANT (`leads`, `audit_log`) | `tools/leads-update.ts` |
| 16 | `leads.convert` | Core/Legacy | `write` | Convert qualified lead to Opportunity + Contact (`leads`, `opportunities`, `contacts`, `audit_log`) | `tools/leads-convert.ts` |
| 17 | `notes.list` | Core/Legacy | `read` | List notes for a customer account (`notes`) | `tools/notes-list.ts` |
| 18 | `notes.create` | Core/Legacy | `write` | Create note on a customer account (`notes`, `audit_log`) | `tools/notes-create.ts` |
| 19 | `sales_toolkits_list` | Core/Legacy | `read` | List stored sales toolkits by sector/category (`sales_toolkits`) | `tools/sales-toolkits-list.ts` |
| 20 | `crm_search_companies` | Canonical CRM | `read` | Search CRM companies (currently queries distinct `opportunities.customer` only — comment notes `CompanyEnrichment` union pending!) | `tools/crm-tools.ts` |
| 21 | `crm_create_deal` | Canonical CRM | `write` | Create opportunity with minted numeric code (`opportunities`, `audit_log`) | `tools/crm-tools.ts` |
| 22 | `crm_update_deal` | Canonical CRM | `write` | Update opportunity fields (`opportunities`, `audit_log`) | `tools/crm-tools.ts` |
| 23 | `crm_enrich_company` | Canonical CRM | `write` | Upsert basic `company_enrichments` profile (deterministic URL/logo heuristic, does NOT call Apollo/Seamless) | `tools/crm-tools.ts` |
| 24 | `crm_list_activities` | Canonical CRM | `read` | List activity timeline entries from `tasks` and job events (`tasks`) | `tools/crm-tools.ts` |
| 25 | `crm_create_activity` | Canonical CRM | `write` | Create follow-up task activity on a deal (`tasks`, `audit_log`) | `tools/crm-tools.ts` |
| 26 | `crm_generate_insights` | Canonical CRM | `read` | Generate deterministic CRM insight records for Dust agents (`opportunities`, `ai_insights`) | `tools/crm-tools.ts` |
| 27 | `kam_list_accounts` | KAM Staging | `read` | List KAM accounts (companies) with KAM status (`companies`) | `tools/kam-tools.ts` |
| 28 | `kam_list_initiatives` | KAM Staging | `read` | List initiatives for a KAM account (`kam_initiatives`) | `tools/kam-tools.ts` |
| 29 | `kam_ingest_transcript` | KAM Staging | `kam` | Ingest workshop transcript into staging `kam_sessions` (no canonical commit) | `tools/kam-tools.ts` |
| 30 | `kam_propose_session_draft` | KAM Staging | `kam` | Propose AI-organized note + to-do list into `PENDING` `kam_drafts` for human approval | `tools/kam-tools.ts` |
| 31 | `kam_update_task_status` | KAM Staging | `kam` | Update status of KAM task attached to initiative/account (`tasks`) | `tools/kam-tools.ts` |
| 32 | `kam_get_kpis` | KAM Staging | `read` | Per-account KAM KPIs (initiatives by stage, open/done tasks, prospections, stale count) | `tools/kam-tools.ts` |
| 33 | `kam_read_prospections` | KAM Staging | `read` | Read prospection actions mirrored from ABC (`kam_prospections`) | `tools/kam-tools.ts` |
| 34 | `kam_log_prospection` | KAM Staging | `kam` | Log manual prospection action into mirror pending ABC sync (`kam_prospections`) | `tools/kam-tools.ts` |

- **Status:** **LIVE.** Note minor gaps: `crm_search_companies` only reads `opportunities` (ignoring `Company`/`CompanyEnrichment`), and `crm_enrich_company` only synthesizes domain/logo locally rather than enqueueing Apollo enrichment.

---

### 23. Client SDKs (Go, Python, Ruby) & Chrome Extension

- **Client SDKs (`packages/sdk-go`, `packages/sdk-python`, `packages/sdk-ruby`):**
  - **Resources (10 identical across all 3 SDKs):** `leads`, `opportunities`, `contacts`, `deals`, `accounts`, `activities`, `custom_fields`, `custom_objects`, `webhooks`, `notifications`.
  - **Transport & Reliability:** Bearer token auth, auto-generated `Idempotency-Key` UUID on `POST`/`PATCH`/`PUT`, 30s timeout, 3 retries with exponential backoff + jitter on `429/500/502/503/504` honoring `Retry-After`.
  - **Python:** `httpx`; **Ruby:** `faraday` + `faraday-retry`; **Go:** stdlib `net/http`.
  - **Status & Verified Path Drift:** **PARTIAL.** All 3 default to `https://api.bidstack.io/v1` (while `apps/api` serves `/api/v1` with `/api/` → `/api/v1/` rewrite, NOT bare `/v1`), and all 3 expose `DealsResource` hitting `/deals` which **does not exist** on `apps/api` (opportunities live at `/api/v1/opportunities`).
- **Chrome Extension (`apps/chrome-extension`, Manifest V3, v0.1.0):**
  - Content scripts injected on Gmail (`mail.google.com`), Outlook Web (`outlook.{live,office,office365}.com`), LinkedIn (`/in/*`, `/company/*`), and HubSpot (`app.hubspot.com`).
  - Service worker (`src/background/api.js`) calls `GET /search`, `POST /leads`, `GET /tasks?dueDate=...` using stored API key.
  - **Status & Gaps:** **PARTIAL.** Defaults to `https://api.bidstack.io/v1` (missing `/api`), and `manifest.json` omits `https://api.bidstack.io/*` from `host_permissions`.

---

### 24. SERUM Control Plane & MemOS Policy Calibration

- **SERUM Governance Control Plane (`apps/api/src/routes/serum.ts`, `@bidstack/db/serum-runtime-policy`, `apps/{api,worker}/src/lib/serum-connector-policy.ts`):**
  - **Purpose:** Versioned, environment-scoped (`dev|staging|production`) configuration & runtime policy plane governing 8 high-risk control surfaces: `agents`, `loops`, `model_router`, `tools`, `connectors`, `prompt_library`, `evals_quality_gates`, `dust_mcp_gateway`, plus retrieval policies.
  - **Capabilities:** Draft/validate/test/approval-request/approve/publish/rollback workflows, secret-leak guard (`SECRET_KEY_RE` rejects raw credentials in config payloads), connection-test evidence recording (`recordSerumConnectorConnectionTest` called by Odoo, Gmail, MS Graph, Slack, HubSpot, Twilio SMS, Outbound Webhooks), and live runtime enforcement across `rfp-llm.ts`, `dust-agent.service.ts`, `apps/mcp-server`, `erp-integration.ts`, `calendar-sync-*.ts`, `webhook-delivery.ts`, `migration.ts`, `slack.service.ts`, `twilio-sms.service.ts`, and `email-integration.service.ts`.
  - **Env Vars:** `SERUM_ENABLED`, `SERUM_CONFIG_ENVIRONMENT` (`dev|staging|production`), `SERUM_DEMO_MODE_ENABLED` (in `.env.example` only).
  - **Status:** **LIVE.**
- **MemOS (`packages/memos/src/index.ts`):**
  - **Purpose:** 3-tier organizational memory & policy calibration service backed by PostgreSQL:
    - **L1 (`memos_traces`):** Immutable action traces (coerces non-UUID actors like `'system'` to `userId: null` while preserving `metadata.actor`).
    - **L2 (`memos_policies`):** Crystallized policy insights keyed on `(orgId, key)` with confidence & evidence.
    - **L3 (`memos_world_models`):** Expiring domain world-model facts (`trend`, `relevance`, `expiresAt`).
  - **Status:** **LIVE** (internal DB-backed package, no external HTTP dependency).

---

### 25. Twenty CRM Overlay Package (`packages/twenty-bidstack`)

- **Role & Status:** **FROZEN / PRESERVED VERBATIM** from the original handoff zip (`packages/twenty-bidstack/PRESERVATION-NOTE.md`). Excluded from `pnpm-workspace.yaml` (`!packages/twenty-bidstack`) because its `package.json` depends on upstream Twenty workspace packages (`twenty-shared`, `twenty-server`, `twenty-ui`, `twenty-front`).
- **Files Present:** Only 3 stub/skeleton source files exist (`src/front/BidStackApp.tsx`, `src/server/bidstack.module.ts`, `src/server/standard-objects/opportunity-intel.workspace-entity.ts`). All production logic lives in `apps/` and is not synchronized into `packages/twenty-bidstack`.

---

## Complete BullMQ Background Workers & Scheduled Jobs Registry

### Runtime Infrastructure (`apps/worker/src/main.ts`)

- **Redis:** `REDIS_URL` (default `redis://localhost:6380`), `maxRetriesPerRequest: null`, `keepAlive: 30_000`.
- **Startup Guard:** `assertWorkerProductionEnv(process.env)` fails fast (`exit(1)`) on invalid production env.
- **Health & Metrics HTTP Server (`WORKER_HEALTH_PORT=4002`):**
  - `GET /livez` — shallow liveness (`200 { status: "ok" }`).
  - `GET /health` — deep readiness probing Redis `status === 'ready'` AND Postgres `SELECT 1` (`200`/`503`).
  - `GET /metrics` — Prometheus exposition (`prom-client`, bearer-gated via `METRICS_BEARER_TOKEN` in production) + 30s queue depth collector across all queues.
- **Observability:** Every worker registered in `workers[]` gets both `attachSentryToWorker()` and `attachMetricsToWorker()`.
- **Graceful Shutdown:** `SIGINT`/`SIGTERM` stops depth collector, closes health server, drains all 49 workers (`worker.close()`), closes queues, quits Redis, with hard timeout `WORKER_SHUTDOWN_TIMEOUT_MS` (default `120_000ms`).

### Active BullMQ Workers Registry (All 49 Workers Started in `apps/worker/src/main.ts`)

| # | Queue Name | Source File | Trigger / Cron Schedule | Concurrency / Rate Limiter | Retries / Backoff (Retention) | DB Tables | External APIs Called | Failure / Idempotency Handling |
| :-: | --- | --- | --- | --- | --- | --- | --- | --- |
| 1 | `call.fetch-recording` | `queues/calls.ts` | Event: Zoom/Twilio Voice webhook | `5` / none | `5` / exp `15s` (1d / 7d) | `call_sessions` | Twilio Recordings, Zoom Recordings, S3 | Zoom passes URL straight to Deepgram; Teams/Meet stubbed |
| 2 | `call.transcribe` | `queues/calls.ts` | Chained from `call.fetch-recording` | `2` / none | `4` / exp `10s` (1d / 7d) | `call_sessions` | S3 presigner, Deepgram Nova-3 | Chains to `call.analyze` |
| 3 | `call.analyze` | `queues/calls.ts` | Chained from `call.transcribe` or manual API | `1` / none | `3` / exp `10s` (1d / 7d) | `call_sessions`, `call_summaries` | Anthropic Claude (`@anthropic-ai/sdk`) | Deletes prior `call_summaries` before insert; chains high-conf (`>=0.8`) to `call.update-deal` |
| 4 | `call.update-deal` | `queues/calls.ts` | Chained from `call.analyze` | `10` / none | `3` / exp `5s` (1d / 7d) | `ai_insights` | None | Human-in-the-loop only; Redis NX claim `calls:dealupdate:{id}` (24h) |
| 5 | `webhook.delivery` | `queues/webhook-delivery.ts` | Event: API domain events & workflow `call_webhook` | `20` / none | `5` / exp `30s` (7d / 30d) | `webhook_subscriptions`, `webhook_deliveries` | Partner HTTPS endpoints (SSRF-safe) | SERUM gated; stable `eventId` & `t`; auto-disables sub at `10` failures |
| 6 | `dust-poll` | `queues/dust-poll.ts` | Repeatable every `5m` (fanout) + manual API | `5` / `10 per 1s` | `3` / exp `5s` (1d / 7d) | `orgs`, `sync_events`, `opportunities`, `leads`, `notes`, `company_enrichments`, `audit_log` | Dust Workspace API | Window-bucketed jobId; per-org circuit breaker (3 fails → 10m cooldown); 5m conflict window |
| 7 | `dust-webhook` | `queues/webhook-processor.ts` | Repeatable every `10s` drain | `1` (default) / none | `3` / exp `5s` (1d / 7d) | `sync_events`, `opportunities`, `leads`, `notes`, `company_enrichments`, `ai_insights`, `audit_log` | None | Atomic `status='received'` guard prevents duplicate `AiInsight` on concurrent drain |
| 8 | `company-enrich-apollo` | `queues/company-enrich-apollo.ts` | Event: API company enrich trigger | `5` / none | `5` / exp `30s` (1d / 7d) | `company_enrichments`, `companies`, `audit_log` | Apollo MCP/REST, GDELT Doc v2 | Verifies HMAC job signature; 7d cache TTL |
| 9 | `document-extract` | `queues/document-extract.ts` | Event: API file/RFP upload | `DOCUMENT_EXTRACT_CONCURRENCY` (`2`) / `DOCUMENT_EXTRACT_RATE_MAX` (`10/min`) | `3` / exp `5s` (1d / 7d) | `document_extractions`, `document_versions`, `bid_documents`, `account_solutions`, `account_products` | S3/Local FS, OmniParse, Local OCR, Direct LLM/Dust | Sandboxed text extraction; atomic state transitions |
| 10 | `calendar-push` | `queues/calendar-sync.ts` | Event: API calendar CRUD + `30m` stranded sweep | `5` / none | `4` / exp `3s` (1d / 7d) | `calendar_events`, `integration_tokens` | Google Calendar v3, MS Graph `/me/events` | Redis push-claim idempotency; HTTP 412 sets `CONFLICT` (no retry); SERUM gated; no token refresh |
| 11 | `calendar-pull-incremental` | `queues/calendar-sync.ts` | Repeatable every `2m` (fanout) | `3` / none | `3` / exp `5s` (1d / 7d) | `calendar_events`, `integration_tokens` | Google Calendar v3, MS Graph `/me/calendarView/delta` | HTTP 410 resets syncToken; SERUM gated; fanout misses provider filter |
| 12 | `calendar-watch-renew` | `queues/calendar-sync.ts` | Cron `0 3 * * *` (daily 03:00 UTC fanout) | `2` / none | `2` / fixed `30s` (1d / 7d) | `integration_tokens` | Google Calendar `/events/watch` | Renews channels `<24h` from expiry; overwrites `deltaState` |
| 13 | `email.outlook.pull-incremental` | `queues/email-sync.ts` | Graph webhook + Repeatable every `5m` (fanout) | `5` / `10 per 1s` | `5` / exp `10s` (1d / 7d) | `integration_tokens`, `email_messages`, `contacts` | MS Graph Mail delta + Entra token refresh | On 429 moves job to delayed (`Retry-After`); on 410 resets deltaLink; single page only |
| 14 | `email.outlook.pull-historical` | `queues/email-sync.ts` | Event: Outlook OAuth callback | `2` / none | `3` / fixed `30s` (1d / 7d) | `integration_tokens`, `email_messages`, `contacts` | MS Graph Mail delta | Resets `deltaState: {}` (caution: shared with calendar) |
| 15 | `email.outlook.subscription-renew` | `queues/email-sync.ts` | Cron `0 2 * * *` (daily 02:00 UTC) | `1` / none | `3` / exp `60s` (1d / 7d) | `graph_subscriptions`, `integration_tokens` | MS Graph `/v1.0/subscriptions` | Renews subs expiring `<26h`; recreates on 404 |
| 16 | `sms.send` | `queues/sms.ts` | Event: bulk fanout / async SMS | `1` / `1 per 1s` (A2P 10DLC) | `3` / exp `5s` (500 / 100) | `sms_consents`, `integration_tokens`, `sms_messages` | Twilio Messages REST | TCPA opt-out check; Redis 24h claim `sms:claim:{jobId}` prevents duplicate sends |
| 17 | `sms.bulk-send` | `queues/sms.ts` | Event: bulk cadence SMS | `5` / none | `2` / fixed `10s` (100 / 50) | None | None (enqueues `sms.send`) | Staggers child jobs by `1s * index` |
| 18 | `yjs.compact` | `queues/yjs-compaction.ts` | Cron `YJS_COMPACT_CRON` (default `0 */6 * * *`) | `1` / `1 per 1s` | BullMQ default | `yjs_documents`, `yjs_updates` | None | Merges CRDT deltas into snapshot + prunes old rows (`YJS_PRUNE_DAYS`) |
| 19 | `cs.compute-health-scores` | `queues/cs.ts` | Cron `0 1 * * *` (nightly 01:00 UTC) | `5` / none | `3` / exp `10s` (1d / 7d) | `orgs`, `subscriptions`, CS health tables | None | Cursor-paginated orgs; per-account try/catch |
| 20 | `cs.send-nps-surveys` | `queues/cs.ts` | Cron `0 9 1 1,4,7,10 *` (quarterly 09:00 UTC) | `2` / none | `3` / exp `10s` (1d / 7d) | `orgs`, NPS tables | None (DB survey tokens) | Per-org error isolation |
| 21 | `cs.detect-churn-signals` | `queues/cs.ts` | Cron `0 2 * * *` (nightly 02:00 UTC) | `3` / none | `3` / exp `10s` (1d / 7d) | `orgs`, churn/CS tables | None | Per-org error isolation |
| 22 | `cs.surface-expansion-ops` | `queues/cs.ts` | Cron `0 7 * * 1` (Monday 07:00 UTC) | `2` / none | `3` / exp `10s` (1d / 7d) | `orgs`, expansion tables | None | Per-org error isolation |
| 23 | `cs.create-renewal-opps` | `queues/cs.ts` | Cron `30 0 * * *` (daily 00:30 UTC) | `3` / none | `3` / exp `10s` (1d / 7d) | `orgs`, `subscriptions`, `opportunities` | None | Per-org error isolation |
| 24 | `predictive.retrain` | `queues/predictive-retrain.ts` | Cron `0 2 * * 0` (Sunday 02:00 UTC) + manual API | `2` / `4 per 1m` | `3` / exp `60s` (7d / 30d) | `orgs`, `opportunities`, `leads`, ML model tables | Optional S3 (`BACKUP_S3_BUCKET`) + Python XGBoost (`PREDICTIVE_USE_XGBOOST`) | Content-addressed `modelVersion`; fanout per org |
| 25 | `competitor.research` | `queues/competitor-research.ts` | Event: API competitor research trigger | `2` / `10 per 1m` | `3` / exp `10s` (7d / 30d) | `competitor_profiles`, `competitor_insights`, `audit_log` | USAspending.gov, Tavily, Public Web (SSRF-safe), Direct LLM/Dust | Cite-or-omit URL guard; supersedes prior active insights atomically |
| 26 | `workflow.dispatch` | `queues/workflow-dispatch.ts` | Event: domain `record_created` / `stage_changed` | `5` / none | `3` / exp `5s` (7d / 30d) | `workflows`, `workflow_runs`, target CRM tables | Enqueues `webhook.delivery` for `call_webhook` effect | Evaluates matching workflows; logs per-workflow `WorkflowRun` |
| 27 | `workflow.schedule` | `queues/workflow-schedule.ts` | Repeatable every `15m` | `1` / none | `2` / fixed `30s` (1d / 7d) | `workflows`, `workflow_runs` | Enqueues `webhook.delivery` for `call_webhook` | Atomic due-claim via `updateMany` prevents double-fire |
| 28 | `bid.deadline-alerts` | `queues/bid-deadline-alerts.ts` | Repeatable every `60m` | `1` / none | `2` / fixed `30s` | `opportunities`, `notifications` | None | Alerts at 7/3/1 days before due date; dedups existing alerts |
| 29 | `report.scheduled` | `queues/scheduled-reports.ts` | Repeatable every `60m` | `1` / none | `2` / fixed `30s` | `analytics_reports`, `analytics_report_runs`, `notifications` | None | Atomic claim on `nextRunAt` |
| 30 | `task.kam-alerts` | `queues/task-kam-alerts.ts` | Repeatable every `60m` | `1` / none | `2` / fixed `30s` | `tasks`, `kam_initiatives`, `notifications`, `notification_prefs` | None | Due-soon/overdue tasks + stale KAM initiative nudges; dedup query |
| 31 | `rfp.orchestrate` | `queues/rfp-orchestrator.ts` | Event: RFP pipeline upload (`POST /rfp-pipeline`) | `1` / none | `1` / none (7d / 30d) | `rfp_orchestrations` (raw SQL) | None (enqueues `rfp.requirement-extract`) | No retry (fresh upload required); conductor for pipeline |
| 32 | `rfp-orchestration-reaper` | `queues/rfp-orchestrator.ts` | Repeatable every `5m` | `1` (default) / none | BullMQ default | `rfp_orchestrations` (raw SQL) | None | Reaps stuck/timed-out RFP orchestrations |
| 33 | `rfp.requirement-extract` | `queues/rfp-requirement-extract.ts` | Chained from `rfp.orchestrate` | `2` / `20 per 1m` | `3` / exp `10s` (7d / 30d) | `requirements`, `rfp_orchestrations`, `ai_invocations` | Direct LLM / Dust, OmniParse/OCR | Fans out `rfp.embed-requirement` & `rfp.story-match` |
| 34 | `rfp.story-match` | `queues/rfp-story-match.ts` | Fan-out per requirement | `16` / none | `4` / exp `5s` (7d / 30d) | `requirements`, `references`, `reference_embeddings` | Direct LLM / Dust (optional rerank) | Hybrid pgvector + keyword matching |
| 35 | `rfp.section-draft` | `queues/rfp-section-draft.ts` | Fan-out per proposal section | `4` / `8 per 1m` | `3` / exp `15s` (7d / 30d) | `proposals`, `proposal_sections`, `ai_invocations` | Direct LLM / Dust (SERUM gated) | When all sections done → chains `rfp.legal-scan`; fail-open placeholder |
| 36 | `rfp.compliance-fill` | `queues/rfp-compliance-fill.ts` | Fan-out per compliance row | `6` / `30 per 1m` | `3` / exp `10s` (7d / 30d) | `compliance_matrix_rows` (legacy direct) OR `bid_facts`, `bid_fact_citations` (when `RFP_PROPOSE_FACTS=true`), `ai_invocations` | Direct LLM / Dust (SERUM gated) | Dual mode: direct-write fail-open `PARTIAL` (flag off) vs SERUM-gated propose-only `BidFact(PROPOSED)` (flag on; note `approvalConfirmed` bug) |
| 37 | `rfp.embed-reference` | `queues/rfp-embed-reference.ts` | Event: Reference / SuccessStory create/update | `4` / `30 per 1m` | `5` / exp `5s` (1d / 7d) | `references`, `reference_embeddings` | Cohere `/v2/embed` | Skips unchanged `contentHash`; zero-vector dev fallback |
| 38 | `rfp.embed-requirement` | `queues/rfp-embed-requirement.ts` | Chained after `rfp.requirement-extract` | `8` / `60 per 1m` | `5` / exp `5s` (1d / 7d) | `requirements`, `requirement_embeddings` | Cohere `/v2/embed` | Same content-hash dedup |
| 39 | `rfp.legal-scan` | `queues/rfp-legal-scan.ts` | Chained after all `rfp.section-draft` complete | `4` / `8 per 1m` | `3` / exp `10s` (7d / 30d) | `proposals`, `proposal_sections`, `document_versions`, `audit_log` | Direct LLM / Dust (SERUM gated) | Chains to `rfp.proposal-compile` |
| 40 | `rfp.proposal-compile` | `queues/rfp-proposal-compile.ts` | Chained after `rfp.legal-scan` | `2` / none | `2` / exp `15s` (7d / 30d) | `proposals`, `proposal_sections` | Direct LLM / Dust (SERUM gated) | Chains to `rfp.qa-review` |
| 41 | `rfp.qa-review` | `queues/rfp-qa-review.ts` | Chained after `rfp.proposal-compile` | `2` / none | `2` / exp `30s` (7d / 30d) | `proposals`, `ai_invocations` | Direct LLM / Dust (SERUM gated) | Transitions proposal to `awaiting_approval` human gate |
| 42 | `signature.poll` | `queues/signatures.ts` | Repeatable every `6h` + single-request trigger | `5` / none | `3` / exp `30s` | `signature_requests`, `signature_events` | DocuSign v2.1 (sandbox auth hardcoded!) | Sweeps `SENT` DocuSign requests `>7d` old; terminal transition guard |
| 43 | `signature.reminder` | `queues/signatures.ts` | Manual / scheduled reminder enqueue | `10` / none | `3` / exp `60s` | `signature_requests`, `signature_events` | **None (STUB)** | Logs intent & writes synthetic `DELIVERED` event without emailing |
| 44 | `crew-run` | `queues/crew-run.ts` | Event: API crew kickoff (`POST /crews/:id/run`) | `2` / `20 per 1m` | `2` / exp `10s` (1d / 7d) | `crews`, `crew_agents`, `crew_tasks`, `crew_runs` (raw SQL) | Direct LLM / Dust (via `dust-executor.ts`) | Fail-open per agent; atomic claim & cooperative cancel |
| 45 | `crew-run-reaper` | `queues/crew-run.ts` | Repeatable every `5m` | `1` (default) / none | BullMQ default | `crew_runs` (raw SQL) | None | Marks stalled running crew runs as timed-out/failed |
| 46 | `migration` | `queues/migration.ts` | Event: CSV / SFDC CSV / HubSpot migration start | `4` / none | `5` / exp `10s` (7d / 30d) | `migration_jobs`, `integration_configs`, `companies`, `contacts`, `leads`, `opportunities`, `audit_log` | HubSpot CRM v3 (for `HUBSPOT_OAUTH`) | 100-row chunked chaining; SERUM gated; writes undo `AuditLog`; no HubSpot token refresh |
| 47 | `sentry.smoke` | `queues/sentry-smoke.ts` | Event: `POST /api/v1/ops/sentry-smoke` | `1` / none | `1` / fixed `1s` (1d / 7d) | None | Sentry (`@sentry/node`) | Deliberately throws to prove worker Sentry capture |
| 48 | `tenant-export` | `queues/tenant-export.ts` | Event: GDPR Art. 20 `POST /api/v1/tenant-export` | `2` / none | `3` / exp `30s` (7d / 30d) | `tenant_exports` + all org-scoped entity tables | Local FS / S3 (`tenant-export-storage.ts`) | Idempotent status claim; streams gzipped NDJSON + presigned download |
| 49 | `ai-audit-retention` | `queues/ai-audit-retention.ts` | Cron `AI_AUDIT_RETENTION_CRON` (default `30 3 * * *`) | `1` / none | `2` / fixed `60s` (7d / 30d) | `ai_invocations` | None | Daily purge of records older than `AI_AUDIT_RETENTION_DAYS` (default `90d`) |

### Orphaned / Unconsumed Queue Configurations (Zero Worker Consumers)

Defined in `packages/shared/src/queue-config.integrations.ts` but **never started** in `apps/worker/src/main.ts` and never consumed anywhere in `apps/worker/src/queues/`:

| Queue Constant | Queue Name | Intended Purpose | Actual Status |
| --- | --- | --- | --- |
| `EMAIL_PULL_INCREMENTAL` | `email-pull-incremental` | Periodic Gmail + Graph email sync | **ORPHANED** — Gmail has no background sync worker; Outlook uses `email.outlook.pull-incremental` instead |
| `EMAIL_TRACK_OPEN` | `email-track-open` | Async DB batch writes for email open pixels | **ORPHANED** — `routes/track.ts` itself is also unregistered |
| `ZAPIER_WEBHOOK` | `zapier-webhook` | Outbound HMAC fan-out to `ZapierSubscription` | **ORPHANED** — `routes/integrations/zapier.ts` is unregistered |
| `SLACK_SEND_MESSAGE` | `slack.send-message` | Rate-limited Slack channel Block Kit posts | **ORPHANED** — `slack.service.ts` exists but no worker consumes this queue |
| `SLACK_DM_USER` | `slack.dm-user` | Rate-limited Slack 1:1 DM delivery | **ORPHANED** — no worker consumes this queue |
| `PREDICTIVE_SCORE` | `predictive.score` | On-demand lead/opportunity ML inference | **ORPHANED** — only `predictive.retrain` has a worker; inference runs synchronously in API |

---

## Verified Facts vs. Assumptions & Open Questions

### Verified Facts (100% Confirmed in Source Code)
- Every file path, route prefix, env var name, tool count (`34`), active worker count (`49`), orphaned queue count (`6`), and defect cited above was directly verified against repository source code.
- **No external secret values** were exposed; all integrations use env vars or AES-256-GCM encrypted DB columns (`INTEGRATION_TOKEN_KEY` / `PII_ENCRYPTION_MASTER_KEY`).

### Assumptions, Unknowns & Open Questions for Principal Architect
1. **Production Deployment Reverse-Proxy Routing for Double-Prefixed Routes:** Do production ingress / Azure Front Door rules rewrite `/api/v1/integrations/(gmail|microsoft|slack)/*` to `/api/v1/integrations/integrations/*`, or are Gmail OAuth, Outlook Mail OAuth, Outlook Webhooks, and Slack OAuth currently broken in production?
2. **Twilio Webhook Content-Type:** Are Twilio SMS/Voice webhooks currently in production behind a gateway converting form-urlencoded to JSON, or do real Twilio webhooks hit HTTP 415 due to missing `@fastify/formbody`?
3. **Google Calendar / Meet & MS Calendar / Teams Priority:** Should dedicated OAuth flows (`google_workspace` with `calendar.events` and Microsoft `Calendars.ReadWrite` + `OnlineMeetings.ReadWrite`) plus worker-side token refresh be completed, or are Calendar/Meet/Teams deferred?
4. **DocuSign Production Readiness:** Should DocuSign OAuth host (`account-d.docusign.com` vs `account.docusign.com`) be driven from an env var / per-org `IntegrationConfig`, and should `signature.reminder` be wired to a real email transport (Resend/SMTP)?
5. **Dead Surface Cleanup vs Activation:** Confirm disposition for unregistered/dead surfaces: `zapier.ts` + `integrations/zapier-app`, `track.ts`, `packages/integrations`, the 6 unconsumed queue configs, `docs/observability/datadog.md`, and unused `.env.example` keys (`RESEND_API_KEY`, `VAPID_*`, `ECB_RATES_URL`, `GOOGLE_OAUTH_*`, `DD_*`).
6. **External Vendor Specs Marked `TODO` in Code:** Confirm live API contracts for 360Learning (`lms-360learning.ts`), InfoSearch (`infosearch-client.ts`), and Sillage REST path (`sillage-signals.ts`) once production vendor credentials are provisioned.
