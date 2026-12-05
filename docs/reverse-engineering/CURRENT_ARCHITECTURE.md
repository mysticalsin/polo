# Current Architecture — BidStack 360° / Polo PreSales

> **Reverse-Engineered From Ground Truth:** Source code inspection of `/home/antigravity/mysticalsin/polo` (HEAD `0ddf0a5`).
> **Scope:** Complete monorepo topology, runtime components, frontend architecture & 132-file screen/route map, backend/worker/MCP services, data stores, external integrations, deployment topologies, and CI/CD pipelines.
> **Ground-Truth Rule:** Every claim cites concrete files, symbols, routes, or config keys. Documentation contradictions (e.g., `SPEC.md`, `docs/ARCHITECTURE.md`) are explicitly flagged.

---

## 1. Executive Architectural Snapshot

The repository (`mysticalsin/polo`, package root `bidstack-360`, UI brand **Polo PreSales** for Mantu Group, legacy/internal name **BidStack 360°** / `BIDCRM`) is a **pnpm 10 + Node.js 24 LTS TypeScript monorepo** that evolved from a lightweight bid-intelligence CRM prototype (~24 frontend files, 10 Prisma tables) into a broad, monolithic pre-sales and CRM suite spanning **7 applications**, **11 packages** (1 excluded from workspace), and **2 external integration bundles**.

| Dimension | Verified Count | Ground-Truth Source |
| :--- | :---: | :--- |
| Applications (`apps/*`) | **7** | `web`, `api`, `worker`, `mcp-server`, `marketing`, `docs` (non-buildable markdown + script), `chrome-extension` |
| Workspace & Library Packages (`packages/*`) | **11** | `db`, `shared`, `dust-client`, `memos`, `odoo-mcp-client`, `eslint-rules`, `integrations` (dead), `twenty-bidstack` (excluded), `sdk-go`, `sdk-python`, `sdk-ruby` |
| External App Bundles (`integrations/*`) | **2** | `integrations/zapier-app`, `integrations/slack-app` |
| Prisma Schema | **156 models / 72 enums / 83 migrations** | `packages/db/prisma/schema.prisma` (5,546 LOC); `20260510231247_init` → `20260803120000_bid_fact_ledger` |
| REST API Surface (`apps/api`) | **541 explicit route handlers / 153 registrations** | `apps/api/src/server.routes.ts` (534 registered + 7 orphaned in `track.ts`, `zapier.ts`; 17 global plugins in `server.ts`; +1 `/api/docs` Swagger UI) |
| Async Worker Process (`apps/worker`) | **49 active BullMQ workers (+ 6 orphaned configs)** | Single Node.js process (`apps/worker/src/main.ts`, 36 `start*()` registrations, 58 `new Queue`/`new Worker` declarations across 29 queue modules) |
| MCP Server (`apps/mcp-server`) | **34 MCP tools** | `apps/mcp-server/src/tools/index.ts` across 3 scopes (`read`, `write`, `kam`), Streamable HTTP + legacy SSE |
| Web Frontend Routes & Pages (`apps/web`) | **71 route declarations / 55 top-level pages / 132 inventory files** | `apps/web/src/routes/*.tsx` + `apps/web/src/pages/**` (69 page sub-modules + 7 route files + `App.tsx`) |
| Zustand Global Stores (`apps/web`) | **14 stores** | `apps/web/src/stores/*.ts` |
| RBAC Catalogue | **53 permissions / 14 seeded roles** | `packages/db/src/seed.rbac.ts` (note: duplicate case `'Read-only'` and `'Read-Only'`) |
| Environment Variables | **331 in `.env.example` / 423 in code** | 31 truly unreferenced in `.env.example`; ~197 undocumented app/script/E2E vars in code |
| Automated Test Files | **423 files** | API: 146, Web: 178 (incl. 55 Playwright E2E specs), Worker: 53, Shared: 21, MCP: 9, DB: 8, others: 8 |

---

## 2. System Context & Runtime Architecture

```mermaid
flowchart TB
    subgraph Clients["Client Surfaces"]
        WebSPA["apps/web\nReact 18 + Vite 6 + Tailwind 4\nPWA + Yjs IndexedDB\nDev :38081 / Prod Nginx :8080"]
        MktSPA["apps/marketing\nStatic Vite React SPA\nNginx :8080 (Host :8081)"]
        ChromeExt["apps/chrome-extension\nMV3 Extension\nGmail/Outlook/LinkedIn/HubSpot"]
        ExternalClients["External API Consumers\nSDKs (Go/Python/Ruby)\nZapier / Slack / Webhooks"]
        DustPlatform["Dust Workspace\nAI Agents & MCP Client"]
    end

    subgraph Runtime["Backend Services (Node.js 24 LTS)"]
        API["apps/api\nFastify 5 + Zod + Pino\nREST /api/v1/*, SSE, WS /api/realtime,\nWS /api/yjs-sync, Chromium PDF\nPort :4000"]
        Worker["apps/worker\nSingle-Process BullMQ Monolith\n38+ Queues/Workers + Worker Thread Sandbox\nOCR (ocrmypdf/tesseract/gs) + Python ML\nHealth/Metrics :4002"]
        MCP["apps/mcp-server\nFastify MCP Server (34 Tools)\nStreamable HTTP /mcp + SSE /mcp/sse\nTraffic :4001 (Compose :3001) / Health :4003"]
    end

    subgraph DataStores["Primary Data & State Layer"]
        PG[("PostgreSQL 16 + pgvector\n156 Prisma Models\nHNSW vector(1024) Embeddings\nAES-256-GCM PII Middleware\nHost :5433 -> :5432")]
        Redis[("Redis 7\nBullMQ Queues, Rate Limits,\nAPI Response Cache, Dedup,\nWS Presence, OAuth Locks\nHost :6380 -> :6379")]
        ObjStore[("S3-Compatible Object Storage\nRFP PDFs, Attachments,\nSigned PDFs, GDPR Exports\n(Local disk in dev)")]
    end

    subgraph External["External Systems & Sidecars"]
        Clerk["Clerk Auth / SSO\n(Google / Entra / JWT)\nWebhook /webhooks/clerk"]
        LLMs["Multi-LLM Providers\nAnthropic, OpenAI, NVIDIA NIM,\nMoonshot Kimi, Google Gemma"]
        OdooMCP["Odoo ERP MCP Sidecar\n(ivnvxd/mcp-server-odoo)\nGlobal-only, ERP_ENABLED=false"]
        Comms["Mail, Calendar & Comms\nGmail, Microsoft Graph, Resend,\nTwilio SMS/Voice, Zoom, Teams, Slack"]
        Intel["Intel & Enrichment\nApollo, Wikidata/Wikipedia, Google News,\nSillage, InfoSearch, 360Learning, SharePoint"]
        Signing["E-Signature & Collab\nDocuSign API + Webhook,\nAppFlowy Iframe Embed"]
        Obs["Observability\nSentry, OpenTelemetry OTLP,\nPrometheus /metrics"]
    end

    WebSPA -- "HTTPS /api/v1/* + SSE\nWS /api/realtime & /api/yjs-sync" --> API
    ChromeExt -- "Bearer API Key /api/v1/*" --> API
    ExternalClients -- "REST + Webhooks" --> API
    DustPlatform -- "JSON-RPC 2.0 /mcp" --> MCP
    DustPlatform -- "HMAC Webhook /webhooks/dust" --> API

    API --> PG
    API --> Redis
    API --> ObjStore
    Worker --> PG
    Worker --> Redis
    Worker --> ObjStore
    MCP --> PG
    MCP --> Redis

    API --> Clerk
    API --> LLMs
    API --> OdooMCP
    API --> Comms
    API --> Intel
    API --> Signing
    API --> DustPlatform
    Worker --> DustPlatform
    Worker --> LLMs
    Worker --> Comms
    Worker --> Intel
    Worker --> Signing

    API -.-> Obs
    Worker -.-> Obs
    WebSPA -.-> Obs
```

---

## 3. Monorepo Workspace & Package Dependency Graph

The workspace is configured via `pnpm-workspace.yaml` (`apps/*`, `packages/*`, explicitly excluding `!packages/twenty-bidstack`).

```mermaid
flowchart LR
    subgraph Apps["Deployable & Auxiliary Apps"]
        web["@bidstack/web\n(apps/web)"]
        api["@bidstack/api\n(apps/api)"]
        worker["@bidstack/worker\n(apps/worker)"]
        mcp["@bidstack/mcp-server\n(apps/mcp-server)"]
        mkt["@bidstack/marketing\n(apps/marketing)"]
        ext["chrome-extension\n(apps/chrome-extension)"]
        docs["apps/docs\n(Markdown + script only)"]
    end

    subgraph InternalPkgs["Active Internal Packages"]
        shared["@bidstack/shared\nZod schemas, types,\nqueue configs, crypto, LLM"]
        db["@bidstack/db\nPrisma 5 client, PII/soft-delete\nmiddleware, SERUM policy, seeds"]
        dust["@bidstack/dust-client\nTyped Dust HTTP + HMAC"]
        memos["@bidstack/memos\nMemOS trace/policy/world-model"]
        odoo["@bidstack/odoo-mcp-client\nStreamable-HTTP JSON-RPC client"]
        eslint["packages/eslint-rules\ndesign-law & raw-button lint"]
    end

    subgraph OrphanOrExternal["Dead, Excluded & Polyglot Packages"]
        deadInt["@bidstack/integrations\n(DEAD: 0 workspace imports)"]
        twenty["packages/twenty-bidstack\n(EXCLUDED verbatim Twenty overlay)"]
        sdks["SDKs: sdk-go / sdk-python / sdk-ruby\n(Drifted REST contract)"]
        zapier["integrations/zapier-app\n(API route unregistered)"]
        slack["integrations/slack-app\n(YAML manifest)"]
    end

    web --> shared
    api --> shared
    api --> db
    api --> dust
    api --> memos
    api --> odoo
    worker --> shared
    worker --> db
    worker --> dust
    worker --> memos
    worker --> odoo
    mcp --> shared
    mcp --> db
    mcp --> dust
    mcp --> odoo
    db --> shared
    memos --> db
```

---

## 4. Major Component Inventory

| Component | Path & Entry Point | Runtime Port(s) | Key Dependencies | Responsibilities & Verified Implementation Notes |
| :--- | :--- | :--- | :--- | :--- |
| **Web SPA** | `apps/web/src/main.tsx` → `App.tsx` | Dev `38081`, Preview `4173`, Prod Nginx `8080` | React 18, Vite 6, React Router 6, Tailwind 4.3.3, `@tanstack/react-query`, Zustand, `nuqs`, Radix UI, Framer Motion, Recharts, TipTap, Yjs, `y-indexeddb`, `i18next`, `@clerk/clerk-react`, `@sentry/react` | Main CRM & Bid/Pre-sales SPA. Lazy-loaded 55 top-level pages, 14 Zustand stores, `NuqsAdapter` URL state, offline PWA shell (`sw.js`), 7-language i18n with RTL (`ar`), light/dark theme + accent system. |
| **REST & Realtime API** | `apps/api/src/main.ts` → `server.ts` → `server.routes.ts` | `4000` (`PORT_API`) | Fastify 5, `fastify-type-provider-zod`, Prisma 5, `ioredis`, BullMQ, `@fastify/websocket`, `@fastify/helmet`, `@fastify/cors`, `@fastify/rate-limit`, `@fastify/compress`, `@fastify/swagger`, Puppeteer + Chromium, Pino, Sentry, OpenTelemetry | Primary synchronous HTTP/WS/SSE backend. 17 core Fastify plugins + 153 route registrations (540 handlers). Hosts `/api/realtime` WS, `/api/yjs-sync` CRDT WS, RFP SSE stream, Prometheus `/metrics`, `/livez`, `/readyz`, `/health`, and headless Chromium HTML→PDF rendering. |
| **Async Worker** | `apps/worker/src/main.ts` | Health/Metrics `4002` (`WORKER_HEALTH_PORT`) | BullMQ, `ioredis`, Prisma 5, `pdf-parse`, `mammoth`, `node-pptx-parser`, `word-extractor`, `simple-statistics`, `ocrmypdf`, `tesseract`, `ghostscript`, `qpdf`, `python3` | Single-process monolith running **38+ BullMQ queues/workers**: Dust poll/webhook, Apollo/Wikidata enrichment, sandboxed Worker-Thread document extraction + OCR, 10-stage RFP automation pipeline, multi-agent Crew runner, call transcription/analysis, calendar/email 2-way sync, Twilio SMS, Customer Success scoring/churn/NPS, e-signature poll/reminders, predictive ML retraining, Yjs compaction, workflow dispatch/cron, alerts, scheduled reports, CSV/SF/HubSpot migration, GDPR export, AI audit retention. |
| **MCP Server** | `apps/mcp-server/src/main.ts` → `server.ts` | Traffic `4001` (`PORT_MCP`, Compose maps `3001`), Health `4003` (`MCP_HEALTH_PORT`) | Fastify 5, `@modelcontextprotocol/sdk` (`^1.29.0`), Zod, Prisma 5, `ioredis`, `@fastify/rate-limit` (note: `@bidstack/odoo-mcp-client` is the hand-rolled JSON-RPC client, whereas `apps/mcp-server` uses the official SDK) | Exposes **34 CRM/Bid/KAM tools** to Dust and external MCP clients via Streamable HTTP (`POST/GET/DELETE /mcp`), legacy SSE (`GET /mcp/sse`, `POST /mcp/messages`), and discovery (`GET /.well-known/mcp`). Enforces API key scopes (`read`, `write`, `kam`), SERUM runtime policy, and per-key minute + hourly Redis rate limits. |
| **Marketing Site** | `apps/marketing/src/main.tsx` → `App.tsx` | Nginx `8080` (Compose prod `8081:8080`) | React 18, Vite 6, React Router 6, Tailwind 4 | Fully static marketing site (`/` home + interactive `KanbanDemo`, `/pricing`, `/legal/{terms,privacy,dpa,security}`). No DB/Redis/API dependencies. Has own `Dockerfile` and `nginx.conf`. |
| **API Docs (Partial)** | `apps/docs/scripts/build-api-reference.mjs` | None (no server/build) | Pure Node.js script + 7 Markdown files | **Not a runnable site**: lacks `package.json`, Astro/Starlight config, and build tooling. Contains 7 hand-written API guide `.md` files and a generator script that fetches `/api/openapi.json` to emit Markdown. |
| **Chrome Extension** | `apps/chrome-extension/manifest.json` | Browser MV3 extension | Vanilla JS/CSS (no bundler) | Manifest V3 extension ("Polo PreSales CRM" v0.1.0) injecting sidebar/quick-add UI into Gmail, Outlook Web, LinkedIn (`/in/*`, `/company/*`), and HubSpot (`app.hubspot.com`). Talks to API via stored API key (`src/background/api.js`). |
| **Database Layer** | `packages/db/src/index.ts`, `prisma/schema.prisma` | — | Prisma 5, `pgvector` extension, `crypto` | 156 Prisma models, 72 enums, 83 migrations. Implements soft-delete middleware (`deletedAt`), AES-256-GCM PII field encryption middleware (`Contact`, `Lead`, `KamConsultant`), opt-in `BIDSTACK_TENANT_SCOPE_GUARD`, `serum-runtime-policy.ts` (1,577 LOC), and RBAC/demo/prod seeders. |
| **Shared Schemas** | `packages/shared/src/index.ts` | — | Zod 3 | Canonical wire contracts, BullMQ queue config constants (`queue-config.{core,integrations,rfp}.ts`), crypto helpers, multi-LLM provider types, workflow engine evaluator, RFP crew layout definitions. |
| **Dust Client** | `packages/dust-client/src/index.ts` | — | Native `fetch`, `crypto` | Typed Dust workspace API client (conversations, agent messages, datasource upsert/list) + HMAC webhook signature verification. |
| **MemOS Package** | `packages/memos/src/index.ts` | — | `@bidstack/db` | 3-tier memory/trace logger (`MemosTrace`, `MemosPolicy`, `MemosWorldModel`) invoked by bid scoring and proposal flows. |
| **Odoo MCP Client** | `packages/odoo-mcp-client/src/index.ts` | — | Zod, Pino, `fetch` | Hand-rolled Streamable-HTTP JSON-RPC 2.0 client for `ivnvxd/mcp-server-odoo` with exponential backoff and URL credential scrubbing. |
| **ESLint Design Rules** | `packages/eslint-rules/*.js` | — | ESLint custom rules | Enforces `design-law.js` (no arbitrary geometry/spacing outside token scale) and `no-raw-button-strings.js`. |
| **Twenty Overlay** | `packages/twenty-bidstack/` | — | Excluded from `pnpm-workspace.yaml` | Preserved verbatim from original handoff zip for a hypothetical Twenty CRM fork migration (`PRESERVATION-NOTE.md`). Untouched and uninstalled. |
| **Dead Integrations Pkg** | `packages/integrations/src/index.ts` | — | None | Defines `OdooPlugin`, `SalesforcePlugin`, `MicrosoftPlugin` in an `IntegrationRegistry`, but has **zero imports** anywhere in `apps/` or `packages/`. |
| **Polyglot SDKs** | `packages/sdk-{go,python,ruby}` | — | Go 1.x stdlib, Python `httpx`, Ruby `net/http` | Thin REST SDKs for external integrations. **Verified contract drift**: all 3 expose a `/deals` resource (404 on live API) and expect `?page=&perPage=` + `{ data, meta }` instead of cursor pagination `{ items, nextCursor }`. |

---

## 5. Frontend Architecture Deep-Dive (`apps/web`)

### 5.1 Bootstrap, Provider Hierarchy & Shell (`apps/web/src/main.tsx`, `App.tsx`)

1. **Pre-paint Initialization**: Inline script in `apps/web/index.html` applies `data-theme="light|dark"` from `localStorage('bidstack-theme')` or `prefers-color-scheme`; `main.tsx` calls `initSentry()`, `initAccent()`, `reportWebVitals()`, and boots `i18next` (`src/i18n/index.ts`) before React mounts.
2. **React Query Client & Offline Persistence**: `QueryClient` configured with `staleTime: 120_000` (2m), `gcTime: 600_000` (10m), `refetchOnWindowFocus: true`, `refetchOnReconnect: true`, 5xx-only retries (max 2 for queries, 1 for mutations). `lib/queryCache.ts` hydrates and persists query snapshots to `localStorage` and wipes on auth transitions.
3. **Chunk-Rot Recovery**: `main.tsx:90-98` listens for `vite:preloadError` (hashed chunk 404 after redeploy) and reloads once per 10s via `sessionStorage('bidstack:chunk-reload-at')`.
4. **Provider Stack**:
   `React.StrictMode` → `AuthProvider` (Clerk lazy dynamic import or stub/demo auth via `lib/auth.tsx`) → `QueryClientProvider` → `BrowserRouter` → `ErrorBoundary` → `NuqsAdapter` (`nuqs/adapters/react-router/v6`) → `App` (`MotionConfig`).
5. **Application Shell (`components/layout/AppShell.tsx`)**:
   - **Collapsible Navigation Rail (`Sidebar.tsx`, `navConfig.ts`)**: 56px collapsed icon rail with hover flyouts / expanded accordion across 6 sections (`Home`, `Sales`, `Accounts`, `Pipeline`, `Bids & RFP`, `Workspace`) + dynamic `Starred`/`Recent` account shortcuts (`useAccountHistory`) + single `Settings` entry + live Dust connection status footer. Module-gated nav items (`serum`, `agentStudio`, `appflowy`) are hidden until enabled via `OrgSettings` (`useAppModules`). Brand header hardcodes **`Polo PreSales` / `Mantu · Bid & presales`**.
   - **Topbar (`Topbar.tsx`)**: Skip-to-content link, mobile drawer hamburger, dynamic path breadcrumbs (`useCrumbs`), global search trigger (`TopbarSearch`), spring-animated theme toggle, notification bell (`TopbarNotifications`), multi-currency selector (`CurrencySelector`), Help drawer (`?`), user avatar + role chip + tour launcher + sign-out.
   - **Global Overlays mounted in `App.tsx`**: `CommandPalette` (`⌘K`), `QuickAddMenu`, `HelpDrawer`, `Toaster`, `ConfirmHost`, `PromptHost`, `ConfettiHost`, `LiveAnnouncer`, `WebVitalsHud`, `ProductTour`, `SampleDataBanner`, `TemplatePicker`, `GlobalInteractionSound`, `RouteProgress`, `MobileNav`, `RouteAnnouncer`, `OfflineIndicator`.
   - **Verified Shell Bug**: `App.tsx:40` sets `isShellLess = location.pathname === '/login' || location.pathname.startsWith('/sign/')`, omitting `/book/:slug` (`PublicBookingPage`) and `/sso-callback` (`SsoCallbackPage`), causing public booking visitors to render inside `AppShell`.
   - **Verified Nested Transition Bug**: `<PageTransition>` is wrapped 2× (and 3× on `/rfp/:id/pipeline`) across `App.tsx:80`, `AppRoutes.tsx:80`, and `BidRoutes.tsx:43`.

### 5.2 Design System, Table-Kit, Sheets & URL State

- **Tokens & Styling**: `apps/web/src/index.css` (**6,056 LOC**) + `apps/web/src/styles/cockpit.css` (**3,337 LOC**) + `org-dashboard.css` (10.6 KB). Uses Tailwind CSS 4.3.3 (`@import 'tailwindcss'`), CSS variable semantic tokens with WCAG AA-verified ratios, deep green brand accent (`--brand-primary: #006b4f`, changed from blue in commit `94fa425`), SERUM glass tokens, dark mode via `[data-theme="dark"]`, and user-selectable accent presets (`lib/accent.ts`, `stores/accent.ts`).
- **Dense Table-Kit (`components/table-kit/*`, `lib/table/*`)**: Recently introduced (commits `1ae866a`–`b519f8c`) headless table/dashboard primitives (`data-table.tsx`, `table.tsx`, `simple-table.tsx`, `card-table.tsx`, `stat-card.tsx`, `status-indicator.tsx`, `sourced-value.tsx`, `table-pagination.tsx`, `dropdown-menu.tsx`) backed by `nuqs` URL list-state (`list-search-params.ts`, `use-table-query.ts`) adhering to the "merge law" (writes merge keys rather than replacing query string). **Adoption Status**: wired on `ProposalsPage`, `ReferencesPage`, `BidNoBidPage`, `ComplianceMatrix`, and `/dev/table-kit`; legacy list pages still use `Table.tsx`, `SpotlightTable.tsx`, or custom markup with `useSearchParams`.
- **Record Sheets / Drawers (`components/ui/Sheet.tsx`, `lib/use-sheet-param.ts`)**: Radix Dialog-backed slide-over sheets bound to URL query param `?record=<id>` with `history: 'push'` so Back closes the sheet. **Adoption Status**: currently consumed by **1 page only** (`ProposalsPage.tsx`).

### 5.3 Zustand Global Stores (`apps/web/src/stores/`)

| Store File | Exported Hook | Persistence | Purpose |
| :--- | :--- | :---: | :--- |
| `accent.ts` | `useAccentStore` | `localStorage` | Custom brand accent color override |
| `accountHistory.ts` | `useAccountHistory` | `localStorage` | LRU recent accounts (max 5 shown) + starred/favorite accounts in sidebar |
| `cockpitLayout.ts` | `useCockpitLayout` | `localStorage` (user-scoped) | Per-user visibility toggles for 21 Account Cockpit blocks |
| `currency.ts` | `useCurrencyStore` | `localStorage` | Active display currency, FX conversion rates, geo-coordinate currency detection |
| `onboarding.ts` | `useOnboardingStore` | `localStorage` (user-scoped) | Guided product tour step state, completion flags, checklist progress |
| `preferences.ts` | `usePreferences` | `localStorage` (user-scoped) | Motion preference (`system`/`reduced`/`full`), UI sound toggle, density |
| `quickAdd.ts` | `useQuickAddStore` | In-memory | Controls global Quick Add modal open/active entity tab |
| `recentSearches.ts` | `useRecentSearches` | `localStorage` | Command palette & global search recent queries |
| `rfpPipeline.ts` | `useRfpPipelineStore` | In-memory | Live SSE progress state for active RFP automation orchestrations |
| `savedViews.ts` | `useSavedViews` | `localStorage` | Client-side cached/fallback saved filter views |
| `taskOrder.ts` | `useTaskOrder` | `localStorage` | Local drag-and-drop ordering of tasks |
| `theme.ts` | `useThemeStore` | `localStorage` | `light` / `dark` mode synced to `document.documentElement[data-theme]` |
| `ui.ts` | `useUiStore` | `localStorage` | Sidebar collapsed state, accordion section states, mobile nav drawer |
| `undoStack.ts` | `useUndoStore` / `useGlobalUndoHotkey` | In-memory | Global `⌘Z` undo stack for reversible UI mutations |

### 5.4 Data Layer, Real-Time, i18n, PWA & Bundle Strategy

- **HTTP Client (`apps/web/src/lib/api.ts`)**: Thin `fetch` wrapper injecting Clerk/demo Bearer tokens, automatic single retry with forced token refresh on `401`/`403`, path normalization (`/api/*` → `/api/v1/*`), optional `VITE_API_URL` cross-origin prefix, `downloadFromApi()` blob downloader, and gated E2E stub role header (`VITE_ENABLE_E2E_ROLE_HEADER`).
- **Real-Time & Collaboration**:
  - **Presence (`hooks/usePresence.ts`)**: Polls DB-backed `GET/POST /api/v1/presence` every 15s (3-beat 45s staleness window). Deliberately avoids the broken Redis/WS entity presence route (`/presence/entity/:type/:id`). Only `useOrgPresence()` (`hooks/useUsers.ts`) polls Redis-backed `/presence/org` for team online dots.
  - **Yjs CRDT (`lib/yjs-client.ts`, `hooks/useYjsField.ts`)**: Custom JSON+base64 WebSocket client to `/api/yjs-sync` with `y-indexeddb` offline persistence and cursor broadcasting. **Limitation**: hardcodes `window.location.host` (breaks cross-origin hybrid deploys).
  - **RFP Progress Stream (`hooks/rfp/`)**: EventSource SSE against `GET /api/v1/bid-workspaces/:workspaceId/rfp/:orchestrationId/stream`.
- **i18n (`apps/web/src/i18n/index.ts`)**: `i18next` + `i18next-http-backend` + `LanguageDetector` (cookie `bidstack-locale` → `localStorage` → `navigator`). **7 shipped locales** (`en`, `fr`, `es`, `pt`, `it`, `zh`, `ar` with `RTL_LOCALES` support) × **10 JSON namespaces** (`common`, `auth`, `crm`, `settings`, `onboarding`, `ai`, `reports`, `signatures`, `integrations`, `rfp`) under `apps/web/public/locales/{lng}/{ns}.json`.
- **PWA (`apps/web/public/sw.js`, `manifest.json`, `main.tsx:107-217`)**: Cache name `bidstack-v4-network-owned-routes`. Precaches shell + Vite manifest assets; network-only bypass for `/api/`, `/auth/`, `/oauth/`, `/trpc/`, `/webhooks/dust`, `/download`, `/export`; network-first for SPA navigations with `/index.html` fallback; stale-while-revalidate for static assets.
- **Vite Code Splitting (`apps/web/vite.config.ts`)**: Explicit `manualChunks` isolating `react`, `react-dom`, `router`, `tanstack`, `radix`, `state`, `zod`, `clerk`, `sentry`, `icons` (`lucide-react`), `motion` (`framer-motion`), `charts` (Recharts + Redux/Immer + `d3@3`), `maps` (`react-simple-maps` + `d3-geo`), `editor` (TipTap + ProseMirror), `collab` (Yjs), `dnd` (`@dnd-kit`), and `vendor`.

---

## 6. Complete Frontend Screen, Route & File Map

### 6.1 All 71 Declared Routes (`apps/web/src/routes/*.tsx`)

| Module | Route Path | Guard | Target Component / Redirect | URL State / Sheet / Notes |
| :--- | :--- | :--- | :--- | :--- |
| **Public** | `/login` | Public | `LoginPage` | Shell-less (`isShellLess=true`). Clerk / Demo passwordless / Dev stub. |
| **Public** | `/sign/:token` | Public | `PublicSignPage` | Shell-less (`isShellLess=true`). External e-signature canvas & audit flow. |
| **Public** | `/book/:slug` | Public | `PublicBookingPage` | **Bug**: renders inside `AppShell` (missing from `App.tsx:40` `isShellLess`). |
| **Public** | `/sso-callback` | Public | `SsoCallbackPage` (inline Clerk callback) | **Bug**: renders inside `AppShell` (missing from `App.tsx:40`). |
| **Public** | `/` | Public | `<Navigate to="/dashboard" replace />` | Root redirect. |
| **Core** | `/dashboard` | `RequireAuth` | `DashboardPage` | Org-level KPI dashboard (`OrgDashboard`) + account switcher. |
| **Core** | `/quick-start` | `RequireAuth` | `QuickStartPage` | Onboarding checklist & template quick-launcher. |
| **Core** | `/search` | `RequireAuth` | `SearchPage` | Full-page cross-entity search (`?q=`). |
| **Core** | `/serum` | `RequireAuth` | `SerumMissionControlPage` | SERUM runtime status & AI governance console (nav hidden unless `serumEnabled`). |
| **Core** | `/agent-studio` | `RequireAuth` | `AgentStudioPage` | Multi-agent Crew studio; authoring admin-gated inside page (`agentStudioEnabled`). |
| **Core** | `/agents` | `RequireAuth` | `AgentStudioPage` | Route alias for `/agent-studio`. |
| **CRM & Accounts** | `/accounts` | `RequireAuth` | `AccountsPage` | Unified All / Key / Top accounts (`?view=all|key|top`). |
| **CRM & Accounts** | `/accounts/:accountId` | `RequireAuth` | `DashboardPage` | Account 360° Cockpit (21 toggleable blocks, `cockpitLayout` store). |
| **CRM & Accounts** | `/key-accounts` | Public redirect | `<Navigate to="/accounts?view=key" replace />` | Legacy bookmark redirect. |
| **CRM & Accounts** | `/top-accounts` | Public redirect | `<Navigate to="/accounts?view=top" replace />` | Legacy bookmark redirect. |
| **CRM & Accounts** | `/kam` | `RequireAuth` | `KamAccountPage` | Key Account Management cockpit (initiatives, sessions, drafts, handoffs, prospections). |
| **CRM & Accounts** | `/workspace` | `RequireAuth` | `WorkspacePage` | AppFlowy iframe embed (gated by `appflowyEnabled` + URL in `OrgSettings`). |
| **CRM & Accounts** | `/companies` | `RequireAuth` | `CompaniesPage` | Company CRUD directory, hierarchy & duplicate merge. |
| **CRM & Accounts** | `/companies/:id` | `RequireAuth` | `CompanyDetailPage` | Company profile, hierarchy tree, contacts, opportunities, tabs. |
| **CRM & Accounts** | `/contacts` | `RequireAuth` | `ContactsPage` | Contacts list with vim keyboard nav (`j/k/gg/G`), CSV import, context menu. |
| **CRM & Accounts** | `/contacts/:id` | `RequireAuth` | `ContactDetailPage` | Contact detail, custom fields, activities, notes, tags. |
| **Leads** | `/leads` | `RequireAuth` | `LeadsPage` | Lead list + stage rot badges + lead conversion (`LeadKanbanView` exists in components). |
| **Leads** | `/leads/new` | `RequireAuth` | `NewLeadPage` | Lead creation form. |
| **Leads** | `/leads/:id` | `RequireAuth` | `LeadDetailPage` | Lead detail + `ConvertLeadDialog` + predictive score. |
| **Pipeline & Sales** | `/opportunities` | `RequireAuth` | `OpportunitiesPage` | Opportunities list/board switcher, inline edits, bulk bar, CSV export. |
| **Pipeline & Sales** | `/opportunities/:id` | `RequireAuth` | `OpportunityDetailPage` | 360° Opportunity cockpit (intel, timeline, contacts, docs, e-sign, calls, bid score). |
| **Pipeline & Sales** | `/pipeline` | `RequireAuth` | `PipelinePage` | Drag-and-drop Kanban stage board (hard-capped at 50 items per `GAP_AUDIT`). |
| **Pipeline & Sales** | `/forecasts` | `RequireAuth` | `ForecastsPage` | Sales forecast quotas, historical chart, projections. |
| **Pipeline & Sales** | `/sales-toolkits` | `RequireAuth` | `SalesToolkitsPage` | 360Learning Mantu Academy courses + internal/SharePoint sales toolkit store. |
| **Pipeline & Sales** | `/win-loss` | `RequireAuth` | `WinLossPage` | Win/loss reason analytics, dominant loss-pattern alert, recent closed table. |
| **Pipeline & Sales** | `/sector-view` | `RequireAuth` | `SectorViewPage` | Global sector/industry presence & FTE volumetrics breakdown. |
| **Pipeline & Sales** | `/cross-sell` | `RequireAuth` | `CrossSellPage` | Cross-sell whitespace matrix & action tracker. |
| **Pipeline & Sales** | `/territories` | `RequireAuth` | `TerritoriesPage` | Interactive `WorldMap`, territory CRUD, industry/account segments, lead routing rules. |
| **Bids & RFP** (`BidRoutes.tsx`) | `/bid-matrix` | `RequireAuth` | `BidNoBidPage` | Bid/No-Bid 10-criteria scorecard (`ScoreInstrumentPanel`, `CriteriaTable`, `nuqs` params). |
| **Bids & RFP** (`BidRoutes.tsx`) | `/rfp-response` | Public redirect | `<Navigate to="/proposals" replace />` | Merged into Proposals. |
| **Bids & RFP** (`BidRoutes.tsx`) | `/rfp/:id/pipeline` | `RequireAuth` | `RfpPipelinePage` | Live SSE RFP automation pipeline (upload → extract → match → draft → legal → QA → gate). |
| **Bids & RFP** (`BidRoutes.tsx`) | `/proposals` | `RequireAuth` | `ProposalsPage` | Dense `table-kit` + `nuqs` shareable filters + **only page using URL `<Sheet>` (`?record=`)**. |
| **Bids & RFP** (`BidRoutes.tsx`) | `/proposals/:id` | `RequireAuth` | `ProposalDetailPage` | Full proposal editor, sections, compliance matrix, propose-only `BidFact` strip. |
| **Bids & RFP** (`BidRoutes.tsx`) | `/intake` | `RequireAuth` | `IntakePage` | 4-step smart document intake wizard (Receive → Extract → Review → Publish). |
| **Bids & RFP** (`BidRoutes.tsx`) | `/references` | `RequireAuth` | `ReferencesPage` | Dense `table-kit` + `nuqs` shareable filters for past project references library. |
| **Tasks & Comms** | `/tasks` | `RequireAuth` | `TasksPage` | Task list, filters, local ordering (`useTaskOrder`), overdue tracking. |
| **Tasks & Comms** | `/tasks/:id` | `RequireAuth` | `TaskDetailPage` | Task detail, comments, mentions, attachments. |
| **Tasks & Comms** | `/workload` | `RequireAuth` | `WorkloadPage` | Team workload / owner capacity drilldown (open bids + tasks per owner). |
| **Tasks & Comms** | `/calendar` | `RequireAuth` | `CalendarPage` | Calendar events, bid deadlines strip, booking pages management (`CreateEventModal`). |
| **Tasks & Comms** | `/calls` | `RequireAuth` | `CallsPage` | Global call sessions, recordings, transcripts, AI call analysis summaries. |
| **Analytics** | `/reports` | Public redirect | `<Navigate to="/analytics" replace />` | Legacy canned reports redirect. |
| **Analytics** | `/reports/list` | `RequireAuth` | `ReportsListPage` | Saved custom analytics reports library. |
| **Analytics** | `/reports/new` | `RequireAuth` | `ReportBuilderPage` | Custom analytics report builder (entity, filters, measures, group-by, preview). |
| **Analytics** | `/reports/:id/edit` | `RequireAuth` | `ReportBuilderPage` | Edit saved custom analytics report. |
| **Analytics** | `/analytics` | `RequireAuth` | `AnalyticsDashboardPage` | Multi-widget analytics dashboards (`Recharts` widgets, KPI cards). |
| **Analytics** | `/dashboards` | `RequireAuth` | `DashboardsListPage` | Manage saved custom analytics dashboards. |
| **Service Desk** | `/service-desk` | `RequireAuth` | `ServiceDeskPage` | Post-sale ticket/case queue with SLA & priority filters. |
| **Service Desk** | `/service-desk/:id` | `RequireAuth` | `ServiceCaseDetailPage` | Service case detail, comments, status workflow. |
| **Custom Objects** | `/custom-objects` | Public redirect | `<Navigate to="/settings/custom-objects" replace />` | Bare path redirect to admin. |
| **Custom Objects** | `/custom-objects/new` | `RequireAuth` | `CustomObjectEditorPage` | **Auth inconsistency**: `RequireAuth` here vs `RequireAdmin` on `/settings/custom-objects/:id`. |
| **Custom Objects** | `/custom-objects/:id` | `RequireAuth` | `CustomObjectDetailPage` | **Bug**: page reads `:objectKey` & `:recordId`, not `:id`. |
| **Custom Objects** | `/o/:objectKey` | `RequireAuth` | `CustomObjectListPage` | Dynamic custom object record list. |
| **Custom Objects** | `/o/:objectKey/:recordId` | `RequireAuth` | `CustomObjectDetailPage` | Dynamic custom object record detail. |
| **Ops** (`OpsRoutes.tsx`) | `/workflows` | `RequireAuth` | `WorkflowsPage` | Workflow list, active toggle, manual run, `NewWorkflowDialog` (form-based, not visual graph). |
| **Ops** (`OpsRoutes.tsx`) | `/settings` | `RequireAuth` | `SettingsPage` | 16-tab hub (`?tab=overview|serum|appearance|notifications|security|workspace|crm|data-import|top-accounts|groups|opportunity-filters|rfp-analytics|modules|integrations|webhooks|developer|audit-log`). |
| **Ops** (`OpsRoutes.tsx`) | `/integrations` | `RequireAuth` | `IntegrationsPage` | Standalone integration command center (also embedded as Settings tab). |
| **Ops** (`OpsRoutes.tsx`) | `/webhooks` | `RequireAuth` | `WebhooksPage` | Standalone outbound webhooks UI (also embedded as Settings tab). |
| **Admin** (`AdminRoutes.tsx`) | `/admin/rfp` | `RequireAdmin` | `AdminRfpPage` | RFP analytics & monitoring dashboard (also embedded in Settings). |
| **Admin** (`AdminRoutes.tsx`) | `/audit-log` | `RequireAdmin` | `AuditLogPage` | Forensic audit stream, diffs, cadence chart (also embedded in Settings). |
| **Admin** (`AdminRoutes.tsx`) | `/admin/custom-objects` | `RequireAdmin` | `CustomObjectsAdminPage` | Custom object schema admin (duplicate of `/settings/custom-objects`). |
| **Admin** (`AdminRoutes.tsx`) | `/settings/custom-objects` | `RequireAdmin` | `CustomObjectsAdminPage` | Canonical custom object schema admin. |
| **Admin** (`AdminRoutes.tsx`) | `/settings/custom-objects/:id` | `RequireAdmin` | `CustomObjectEditorPage` | Edit custom object schema, fields, relations. |
| **Admin** (`AdminRoutes.tsx`) | `/admin/predictive` | `RequireAdmin` | `PredictiveAdminPage` | Predictive ML model registry & retrain triggers. |
| **Admin** (`AdminRoutes.tsx`) | `/roles` | `RequireAdmin` | `RolesPage` | RBAC roles & permission matrix management (also embedded in Settings). |
| **Dev** (`DevRoutes.tsx`) | `/dev/table-kit` | Dev-only (compiled out in prod) | `TableKitPlayground` | Design-system specimen sheet (`import.meta.env.DEV` tree-shaken in prod). |
| **Fallback** | `*` | Authenticated shell | Inline 404 screen | Links back to `/dashboard`. |

*(Total: **71 `<Route>` declarations** = 49 in `AppRoutes.tsx` + 7 in `BidRoutes.tsx` + 7 in `AdminRoutes.tsx` + 4 in `OpsRoutes.tsx` + 1 in `DevRoutes.tsx` + 3 inline/wildcard/redirect entries counted in inventory; exact deterministic count matches `web_routes_inventory.json` `route_decl_count: 71`.)*

### 6.2 Complete 132-File Accounting (`web_routes_inventory.json`)

The deterministic inventory captures **132 `.tsx` files** across `App.tsx`, `routes/`, and `pages/`:
- **Shell & Routing (8 files):** `App.tsx`, `routes/{AdminRoutes,AppRoutes,AuthGuards,BidRoutes,DevRoutes,OpsRoutes,lazyPages}.tsx`.
- **55 Top-Level Routed Pages (`apps/web/src/pages/*.tsx`):** Every single one of the 55 top-level pages is imported in `lazyPages.tsx` (0 top-level orphans).
- **69 Page Sub-Module `.tsx` Files (`apps/web/src/pages/*/*.tsx`):**
  - `accountsPage/` (7): `AccountCard`, `AccountDashboardWidgets`, `AccountsAllSegment`, `AccountsChrome`, `AccountsKeySegment`, `AccountsTopSegment`, `StrategicSignalInsight`.
  - `audit-log/` (4): `AuditLogFilters`, `AuditLogHero`, `AuditLogInsights`, `AuditLogTable`.
  - `bidNoBid/` (4): `CriteriaCategoryFilter`, `CriteriaTable`, `OverrideDialog`, `ScoreInstrumentPanel`.
  - `calendarPage/` (2): `CreateEventModal`, `DeadlinesRow`.
  - `companiesPage/` (2): `CompanyRow`, `NewCompanyDialog`.
  - `companyDetail/` (2): `CompanyDetailsForm`, `CompanyTabs`.
  - `contacts/` (2): `ContactContextMenu`, `ContactTable`.
  - `customObjectEditor/` (3): `FieldsSection`, `ObjectSettingsForm`, `RelationsSection`.
  - `dev/` (2): `TableKitPlayground`, `TableKitTables`.
  - `forecasts/` (4): `ForecastChart`, `ForecastList`, `ForecastProjection`, `NewForecastDialog`.
  - `intake/` (4): `ExtractStep`, `PublishStep`, `ReceiveStep`, `ReviewStep`.
  - `integrations/` (9): `AgentProviderCredentialsCard` (**ORPHANED — 660 LOC, 0 imports!**), `ConnectionCommandCenter`, `ConnectionRunway`, `ConnectionTester`, `DustAgentsCard`, `DustCredentialsCard`, `IntegrationAtoms`, `IntegrationHero`, `WebhookEventsCard`.
  - `kam/` (3): `KamAccountPage` (routed), `kamAccountControls`, `kamPanels`.
  - `leadDetail/` (1): `ConvertLeadDialog`.
  - `leadsPage/` (1): `LeadRow`.
  - `opportunities/` (5): `OppIndustryBreakdown`, `OppInlineEditCells`, `OppToolbar`, `OpportunitiesTableHead`, `OpportunityRow`.
  - `opportunityDetail/` (3): `BidScoreCard`, `IntelCards`, `TimelinePanel`.
  - `pipelineBoard/` (2): `PipelineCard`, `StageColumn`.
  - `proposalsPage/` (1): `proposals-columns`.
  - `referencesPage/` (2): `NewReferenceDialog`, `reference-columns`.
  - `salesToolkits/` (1): `ToolkitStoreSection`.
  - `territoriesPage/` (1): `TerritoryPanels`.
  - `winLoss/` (1): `WinLossRecentTable`.
  - `workflowsPage/` (1): `NewWorkflowDialog`.
  - `workload/` (2): `OwnerDrilldown`, `WorkloadTable`.
  *(Note: `pages/agentStudio/` also holds non-`.tsx`/helper sub-files; `pages/` contains 148 total non-test `.ts`/`.tsx` files.)*

---

## 7. Backend, Worker & MCP Architecture Details

### 7.1 Fastify API Plugin Pipeline (`apps/api/src/server.ts`)

Incoming requests pass through this ordered chain:
1. **URL Rewrite**: `rewriteUrl` (`apps/api/src/server.ts:62-68`) rewrites unversioned `/api/*` → `/api/v1/*` (except `/api/v*`) **before route matching** — colliding with unversioned mounts `/api/realtime`, `/api/yjs-sync`, `/api/docs`, `/api/openapi.json`, and `/api/openapi.yaml`.
2. **Request ID & Telemetry**: `genReqId` (`X-Request-Id`), Pino structured logger with credential redaction (`authorization`, `cookie`, `x-api-key`, `*.secret`, `*.token`) + `privacyLogSerializers` / `privacyLogHooks` (URL/query PII scrub), `onResponse` Prometheus metrics (`httpRequestsTotal`, `httpRequestDuration`).
3. **Security & Transport**: `@fastify/helmet` (CSP delegated to `securityHeadersPlugin`), `@fastify/cors` (`PUBLIC_BASE_URL` allowlist; production rejects loopback), `@fastify/sensible`, `@fastify/compress` (Brotli/Gzip > 1 KB).
4. **Core Custom Plugins**: `openapiPlugin` (gated by `OPENAPI_DOCS_ENABLED=true`), `apiVersioningPlugin`, `errorHandlerPlugin`, `authPlugin` (Clerk JWT / API key / Demo Bearer / Dev loopback stub), `sentryPlugin`, `rbacPlugin` (`requirePermission`, `requireRole`, `requireHumanActor`, `hasPermission` + bounded short-TTL cache), `securityHeadersPlugin`, `idempotencyPlugin`, `mutationAuditPlugin`, `cacheHeadersPlugin`, `queryGuardPlugin`, `redisCachePlugin`.
5. **WebSocket & Health Plugins**: `realtimePlugin` (`/api/realtime` WS + Redis presence/lock), `yjsCollabPlugin` (`/api/yjs-sync` CRDT WS), `healthRoute` (`/livez`, `/readyz`, `/health`, `/metrics`). Note both WS mounts collide with `rewriteUrl` above.
6. **Rate Limiting**: `@fastify/rate-limit` per-user/org (`u:<orgId>:<userId>`) or per-IP (`ip:<ip>`) backed by Redis in production (`RATE_LIMIT_REDIS_REQUIRED=true` fails closed at boot), plus opt-in per-org aggregate cap (`API_RATE_LIMIT_PER_ORG_MAX`).

### 7.2 Single-Process BullMQ Worker (`apps/worker/src/main.ts`)

All asynchronous jobs execute inside **one Node.js process** sharing one `IORedis` connection, exposing `/livez`, `/health` (checks Redis + `SELECT 1` DB), and `/metrics` (bearer-protected in prod) on port `4002`:
- **Core & Integrations (12 queues)**: `dust-poll`, `webhook-processor`, `company-enrich-apollo`, `document-extract` (spawns isolated `worker_threads` sandbox `extract-text-sandbox.ts` + CLI `ocrmypdf`/`tesseract`/`ghostscript`), `calendar-push`, `calendar-pull-incremental`, `calendar-watch-renew`, `outlook-pull-incremental`, `outlook-pull-historical`, `outlook-subscription-renew`, `sms-send`, `sms-bulk-send`, `webhook-delivery`.
- **RFP Automation & Multi-Agent Crews (13 queues)**: `rfp-orchestrator` (+ reaper), `rfp-requirement-extract`, `rfp-story-match`, `rfp-section-draft`, `rfp-compliance-fill` (propose-only `BidFact` writer), `rfp-embed-reference`, `rfp-embed-requirement`, `rfp-legal-scan`, `rfp-proposal-compile`, `rfp-qa-review`, `crew-run` (+ reaper), `competitor-research`.
- **Voice/Video Calls & Customer Success (9 queues)**: `call-fetch-recording`, `call-transcribe`, `call-analyze`, `call-update-deal`, `cs-health`, `cs-nps`, `cs-churn`, `cs-expansion`, `cs-renewal`.
- **Operations, Workflows, Compliance & Maintenance (12 queues)**: `yjs-compaction`, `predictive-retrain` (pure-JS `simple-statistics` logistic regression / optional Python XGBoost sidecar), `workflow-dispatch`, `workflow-schedule`, `bid-deadline-alerts`, `scheduled-reports`, `task-kam-alerts`, `signature-poll`, `signature-reminder`, `migration`, `tenant-export` (GDPR Art. 20), `ai-audit-retention` (EU AI Act Art. 50 / GDPR Art. 22), `sentry-smoke`.

### 7.3 MCP Server (`apps/mcp-server`)

- **Endpoints**: `POST/GET/DELETE /mcp` (Streamable HTTP with `Mcp-Session-Id`), `GET /mcp/sse` + `POST /mcp/messages` (legacy SSE), `GET /.well-known/mcp` (metadata discovery), `GET /health` (on both traffic port `:4001` and dedicated probe port `:4003`).
- **34 Tools across 3 Scopes** (`apps/mcp-server/src/tools/index.ts`):
  - **19 Legacy/Core Tools**: `opportunities.{list,get}`, `opportunity.update`, `contacts.{list,get,create}`, `tasks.{list,create,update}`, `leads.{list,get,create,update,convert}`, `notes.{list,create}`, `proposal.draft`, `spotlight_ref`, `sales_toolkits_list`.
  - **7 Dust Canonical `crm_*` Tools**: `crm_search_companies`, `crm_create_deal`, `crm_update_deal`, `crm_enrich_company`, `crm_list_activities`, `crm_create_activity`, `crm_generate_insights`.
  - **8 KAM Tools**: `kam_list_accounts`, `kam_list_initiatives`, `kam_get_kpis`, `kam_read_prospections` (`read` scope); `kam_ingest_transcript`, `kam_propose_session_draft`, `kam_update_task_status`, `kam_log_prospection` (`kam` staging scope — intentionally isolated from canonical `write` scope).

---

## 8. Deployment Topologies

### 8.1 Topology A — Local & Self-Hosted Docker Compose

```mermaid
flowchart LR
    subgraph Compose["docker-compose.yml / docker-compose.prod.yml"]
        Migrate["migrate (one-shot)\nrun-safe-migrate-deploy.mjs\nRequires backup proof in prod"]
        Web["web (nginx-unprivileged)\nContainer :8080\n(BUG in dev compose: 80:80;\nprod compose: 8080:8080)"]
        Mkt["marketing (prod only)\nnginx-unprivileged\nHost :8081 -> :8080"]
        API["api (Node 24 + Chromium)\n:4000 (Prod: 2 replicas, 512M)"]
        Worker["worker (Node 24 + OCR + Python)\n:4002 (Prod: 1 replica, 512M)"]
        MCP["mcp-server (Node 24)\n:4001 (Dev :3001) / Health :4003"]
        PG[("postgres\npgvector/pgvector:pg16\nDev :5433 -> :5432")]
        Redis[("redis\nredis:7-alpine\nDev :6380 -> :6379")]
    end

    Migrate -- "completes before apps" --> PG
    Web -- "proxy /api & /webhooks/dust\n(NO WS Upgrade header!)" --> API
    API --> PG
    API --> Redis
    Worker --> PG
    Worker --> Redis
    MCP --> PG
    MCP --> Redis
```

**Verified Compose & Container Findings:**
- `Dockerfile` defines 7 stages (`base`, `builder`, `worker-builder`, `migrate`, `api`, `web`, `worker`, `mcp-server`) using `node:24-alpine` + `pnpm@10.27.0` and runs all runtime containers as non-root `bidstack` / `nginx`. Separate standalone Dockerfiles also exist at `apps/api/Dockerfile`, `apps/worker/Dockerfile`, and `apps/marketing/Dockerfile`.
- **Port Mismatch Bug**: `docker-compose.yml:94` maps `80:80` for `web`, while `Dockerfile:135` copies `apps/web/nginx.conf` which listens on **port 8080** (`docker-compose.prod.yml:120` correctly maps `8080:8080`). Root `nginx.conf` (port 80) is unused dead config.
- **Nginx Proxy Gaps**: `apps/web/nginx.conf` lacks WebSocket `Upgrade`/`Connection` headers on `/api` (breaking `/api/realtime` and `/api/yjs-sync` behind Nginx) and sets `proxy_read_timeout 30s` (truncating long SSE RFP streams).
- **Heavy Containers**: `api` installs full `chromium` for Puppeteer PDF rendering; `worker` installs `ocrmypdf`/`tesseract`/`ghostscript`/`python3` AND copies the entire unpruned `worker-builder` `/app` workspace (including devDependencies) to avoid pnpm hoisting breaks.

### 8.2 Topology B — Azure Enterprise Production (`infra/azure/main.bicep`)

> **Verified Status:** Compiles cleanly with Bicep (`0.44.1`), passes `scripts/verify-azure-infra-policy.mjs`, **NEVER `what-if`'d or deployed** to a live Azure subscription (`infra/azure/README.md:1-16`).

```mermaid
flowchart TB
    Internet["Public Users & Webhooks"] --> AFD["Azure Front Door Premium + WAF\n(DRS 2.1 + Bot Rules)\n/* -> web | /api/* & /webhooks/* -> api"]

    subgraph VNet["Azure VNet (Zone-Redundant)"]
        subgraph ACASubnet["ACA Infrastructure Subnet (Managed Env 2024-10-02-preview)"]
            WebACA["Container App: web\nnginx :8080 (external)"]
            ApiACA["Container App: api\nFastify :4000 (external, min 2)\nTRUSTED_PROXIES=2"]
            WorkerACA["Container App: worker\n2Gi, KEDA Redis scaler,\nno ingress, grace 150s"]
            McpACA["Container App: mcp\nInternal :4001 / Health :4003"]
            MigrateJob["Container Apps Job: migrate\nOne-shot prisma migrate deploy\n(Direct PG URL, no PgBouncer)"]
        end

        subgraph DataSubnets["Private Data Subnets + Private DNS"]
            PGFlex[("PostgreSQL 16 Flexible Server\nPrivate Subnet, HA ZoneRedundant,\nPgBouncer :6432, pgvector/pgcrypto/pg_trgm,\nEntra Admin + 35d Geo-Backup")]
            RedisPrem[("Azure Cache for Redis Premium\nPrivate Endpoint, Zone-Redundant,\nnoeviction + AOF")]
            KV["Azure Key Vault\nPrivate Endpoint, RBAC,\nPurge Protection, User-Assigned MI"]
        end
    end

    AFD --> WebACA
    AFD --> ApiACA
    ApiACA --> PGFlex
    ApiACA --> RedisPrem
    WorkerACA --> PGFlex
    WorkerACA --> RedisPrem
    McpACA --> PGFlex
    McpACA --> RedisPrem
    MigrateJob --> PGFlex
    ACASubnet -. "Managed Identity Secrets" .-> KV
    ACASubnet -. "OTel + Diagnostics" .-> ObsAz["Log Analytics + App Insights\n+ Metric Alerts (PG storage / Redis mem)"]
```

*(Note: Azure Blob Storage is NOT provisioned by `main.bicep` — runtime still requires S3-compatible `S3_*` credentials; true Entra passwordless token auth is not yet wired in Prisma.)*

### 8.3 Topology C — Demo & Preview Deployments

- **Retired Vercel Demo (`vercel.json`)**: Commit `0ddf0a5` configured a catch-all 307 redirect `/(.*)` → `https://polo-preview.tony-walteur.workers.dev/$1` (Cloudflare Workers preview), while retaining the `pnpm --filter @bidstack/web build:demo` build command.
- **Railway + Cloudflare Tunnel Stopgap (`scripts/demo-local-backend.mjs`)**: Previously served static SPA on Vercel (`VITE_API_URL` baked at build time) talking cross-origin to Railway (`api-production-3437.up.railway.app`). When Railway is down, `demo-local-backend.mjs` boots local Docker Postgres+Redis + local API (`:4100`) behind a Cloudflare Quick Tunnel, then rebuilds and redeploys the SPA with the tunnel hostname.

---

## 9. CI/CD, Security Gates & Operations Tooling

- **GitHub Actions (`.github/workflows/`, 9 workflows, SHA-pinned actions)**:
  - `ci.yml`: Unit tests, full-history secret scan, integration tests (`pgvector/pgvector:pg16` + Redis 7), smoke E2E.
  - `e2e.yml`: Sharded Playwright full suite + report merge across Chromium/Firefox/WebKit.
  - `deploy.yml`: Triggered on `workflow_run`, runs gates, builds images, deploys (while `infra/azure/deploy.workflow.yml.draft` remains an inactive Azure CD draft).
  - `gitleaks.yml`, `semgrep.yml`, `dependency-review.yml`, `supply-chain.yml` (Checkov IaC soft-fail + vuln scan), `lighthouse.yml`, `tsdoc-coverage.yml`.
- **Load Testing (`load-tests/`)**: k6 suites `baseline.js` (100 VUs × 5m, p95 < 100ms), `spike.js` (0→2000 VUs), `soak.js` (50 VUs × 30m), plus `scripts/load-test-rfp.ts` and `scripts/run-k6-load-test.mjs`. Executed manually (never certified against staging).
- **Operations & Release Evidence (`scripts/`, 35 scripts)**: Includes PII encryption/rollback (`encrypt-existing-pii.ts`, `decrypt-pii-rollback.ts`), webhook secret backfill (`encrypt-webhook-secrets.ts`), token rotation (`rotate-integration-tokens.ts`), safe migrate wrapper (`run-safe-migrate-deploy.mjs`), and **16 custom release-evidence generators/verifiers** led by `verify-deploy-evidence.mjs` (**7,707 LOC**) and `run-deploy-evidence-bundle.mjs` (**2,561 LOC**).

---

## 10. Verified Facts vs. Assumptions & Unknowns

| Category | Verified Facts (Code Ground Truth) | Assumptions / Unknowns (Not Verifiable From Repo) |
| :--- | :--- | :--- |
| **Runtime Topology** | All 7 apps, 11 packages, 156 Prisma models, 541 explicit API handlers, 49 active BullMQ workers (+ 6 orphaned configs), 34 MCP tools, and 71 web routes verified directly from source. | Live deployment state of `polo-preview.tony-walteur.workers.dev` (Cloudflare Workers) is outside this repository. |
| **Production Infra** | `docker-compose.prod.yml` is the only tested deployment stack; `infra/azure/main.bicep` compiles cleanly but has never run `az deployment group what-if`. | Live cloud IAM, VNet firewalls, TLS certificates, S3 bucket policies, Postgres TDE/volume encryption, and backup schedules/restore RTO/RPO are **UNKNOWN** (`production-readiness/UNKNOWN_ITEMS.md`). |
| **Data Encryption** | AES-256-GCM PII middleware is wired in `packages/db`, covering `Contact`, `Lead`, and `KamConsultant`. `User.email` and 4 comms tables remain plaintext. | Whether any live staging/production database has executed `scripts/encrypt-existing-pii.ts` or `encrypt-webhook-secrets.ts` is **UNKNOWN** (no live DB ciphertext artifact committed). |
| **External Systems** | Odoo ERP MCP (`ERP_ENABLED=false`), InfoSearch, Sillage, 360Learning, SharePoint, AppFlowy, DocuSign, Dust, Twilio, Zoom, Teams, Slack, Gmail, MS Graph all have concrete clients/routes in code. | Live credentials, API contract parity with Sillage/InfoSearch/360Learning/ABC OM, and group security sign-off status are external to the codebase. |
