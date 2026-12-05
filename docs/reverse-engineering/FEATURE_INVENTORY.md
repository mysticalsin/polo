# Exhaustive Feature Inventory — BidStack 360° / Polo PreSales

> **Reverse-Engineered From Ground Truth:** `/home/antigravity/mysticalsin/polo` (HEAD `0ddf0a5`).
> **Coverage:** **66 features** (major and minor) spanning all 7 apps, 11 packages, 156 Prisma models, 541 explicit API handlers, 49 active BullMQ workers (+ 6 orphaned queue configs), 34 MCP tools, and 71 web routes.
> **13 Mandatory Attributes Documented Per Feature:** (1) Feature & Status, (2) Purpose, (3) User/Personas, (4) Frontend, (5) Backend, (6) Database, (7) APIs, (8) Integrations, (9) Permissions, (10) Behavior & Edge Cases, (11) Dependencies, (12) Criticality, (13) Tests & Gaps.

---

## Status Legend & Executive Summary

| Status Badge | Count | Meaning |
| :--- | :---: | :--- |
| **`Shipped`** | **44** | End-to-end implemented across frontend, backend, and DB/worker |
| **`Partial`** | **10** | Core built, but missing key UI wiring, incomplete migration, or verified live bugs (`F04, F05, F06, F13, F16, F20, F21, F45, F51, F56`) |
| **`Stub / Heuristic`** | **4** | Returns deterministic/rule-based stub or sample fallback without live upstream (`F19, F27, F36, F41`) |
| **`Feature-Flagged`** | **3** | Gated off by default via env var or `OrgSettings` module toggle (`F42, F44, F57`) |
| **`Backend-Only`** | **1** | API/DB/workers implemented with **zero** frontend UI consumption (`F58`) |
| **`Dead / Unregistered`** | **1** | Code exists on disk, but routes/packages are never registered or imported (`F48`) |
| **`Compound / Mixed Status`** | **3** | Multi-part features spanning mixed states: `F63` (Shipped Art. 20 / Backend-Only Art. 17), `F65` (Feature-Flagged ERP / Removed Q2C), `F66` (Shipped MCP / Drifted SDKs & Chrome Ext / Dead Zapier) |
| **Total Inventoried** | **66** | Complete platform surface (`44 + 10 + 4 + 3 + 1 + 1 + 3 = 66`) |

### Master Index

| # | Domain | Feature | Status | Criticality |
| :-: | :--- | :--- | :--- | :--- |
| F01 | Shell & UX | Org Dashboard & Account 360° Cockpit | `Shipped` | Critical |
| F02 | Shell & UX | Navigation Rail, Topbar, MobileNav & Account Shortcuts | `Shipped` | Critical |
| F03 | Shell & UX | Global Search, Command Palette (`⌘K`) & Quick Add | `Shipped` | High |
| F04 | Shell & UX | Saved Views & Shareable `nuqs` URL List-State | `Partial` | Medium |
| F05 | Shell & UX | Dense Table-Kit, Inline Editing, Bulk Actions & Undo Stack | `Partial` | High |
| F06 | Shell & UX | URL-Bound Record Sheets / Drawers (`?record=`) | `Partial` | Medium |
| F07 | Shell & UX | Mobile PWA, Offline Cache, i18n (7 Locales/RTL) & Dark Mode | `Shipped` | High |
| F08 | Shell & UX | Onboarding Templates, Sample Data, Quick Start & Product Tour | `Shipped` | Medium |
| F09 | Shell & UX | Help Center Drawer & Global Keyboard Shortcuts | `Shipped` | Low |
| F10 | Core CRM | Companies, Account Hierarchy & Account Enrichment | `Shipped` | Critical |
| F11 | Core CRM | Accounts Directory (All / Key / Top Leaderboard) | `Shipped` | High |
| F12 | Core CRM | Contacts & Opportunity Decision Unit | `Shipped` | Critical |
| F13 | Core CRM | Leads, Conversion & Lead Stage Rot | `Partial` | High |
| F14 | Core CRM | Duplicate Detection & Entity Merge | `Shipped` | Medium |
| F15 | Core CRM | Opportunities CRUD & 360° Opportunity Intelligence | `Shipped` | Critical |
| F16 | Core CRM | Pipeline Kanban Board & Configurable Stages | `Partial` | Critical |
| F17 | Core CRM | Tasks, Activities, Notes, Comments & `@Mentions` | `Shipped` | High |
| F18 | Core CRM | Territories, World Map & Lead Routing Rules | `Shipped` | Medium |
| F19 | Core CRM | Tags & AI Tag Suggestions | `Stub / Heuristic` | Low |
| F20 | Core CRM | Custom Fields (Per-Entity Definitions & Values) | `Partial` | Medium |
| F21 | Core CRM | Custom Objects (Dynamic Schema, Fields, Relations & Records) | `Partial` | Medium |
| F22 | Bid & RFP | Bid/No-Bid 10-Criteria Matrix & MemOS Trace Engine | `Shipped` | Critical |
| F23 | Bid & RFP | Smart Document Intake & Sandboxed OCR Extraction | `Shipped` | Critical |
| F24 | Bid & RFP | RFP Automation Engine (10-Queue Pipeline, pgvector & SSE) | `Shipped` | Critical |
| F25 | Bid & RFP | Bid Workspace, Compliance Matrix & Propose-Only `BidFact` Ledger | `Shipped` | Critical |
| F26 | Bid & RFP | Proposals Composer & Sections Management | `Shipped` | Critical |
| F27 | Bid & RFP | Project References Library & Spotlight Ref | `Stub / Heuristic` | High |
| F28 | Bid & RFP | Competitor Radar & Automated Competitor Research | `Shipped` | High |
| F29 | Bid & RFP | Win/Loss Review & Org-Wide Loss Pattern Flagging | `Shipped` | High |
| F30 | Bid & RFP | Sales Toolkits Store, 360Learning LMS & SharePoint Import | `Shipped` | Medium |
| F31 | Bid & RFP | Sector / Vertical Presence View & FTE Volumetrics | `Shipped` | Medium |
| F32 | Bid & RFP | Cross-Sell Whitespace Matrix & Actions | `Shipped` | Medium |
| F33 | Bid & RFP | Contract Agreements, MSA Rate-Card Extraction & Governance Comitology | `Shipped` | High |
| F34 | KAM | KAM Cockpit (Accounts, Initiatives, Consultants, Tasks, Reports) | `Shipped` | High |
| F35 | KAM | KAM Sessions, Transcript Drafts, ABC OM Handoffs & Prospections | `Shipped` | High |
| F36 | Intel | Open-Web News/Wikidata, Sillage Buying Intent & InfoSearch Leads | `Stub / Heuristic` | Medium |
| F37 | Analytics | Custom Analytics Dashboards, Report Builder & Scheduled Reports | `Shipped` | High |
| F38 | Analytics | Legacy Canned CRM Reports (`/reports/*`) | `Shipped` | Low |
| F39 | Analytics | Team Workload & Owner Capacity Drilldown | `Shipped` | Medium |
| F40 | Analytics | Sales Forecasts & Pipeline Projections | `Shipped` | Medium |
| F41 | AI & ML | AI Assistant (Email Draft, Sentiment, Meeting Prep, Enrich, Intel) | `Stub / Heuristic` | Medium |
| F42 | AI & ML | Multi-Agent Crews & Agent Studio | `Feature-Flagged` | Medium |
| F43 | AI & ML | Predictive ML Lead & Deal Scoring | `Shipped` | Medium |
| F44 | AI & ML | SERUM AI Governance Control Plane & Mission Control | `Feature-Flagged` | High |
| F45 | Comms | Calendar Two-Way Sync, Bid Deadlines & Public Booking (`/book/:slug`) | `Partial` | Medium |
| F46 | Comms | Voice/Video Calls, Recording, Transcription & AI Call Analysis | `Shipped` | Medium |
| F47 | Comms | Email OAuth (Gmail/MS Graph), Email Send & Email Templates | `Shipped` | High |
| F48 | Comms | Email Open Pixel & Click Tracking (`track.ts`) | `Dead / Unregistered` | Low |
| F49 | Comms | Twilio SMS Messaging, Opt-In Consent & Spend Caps | `Shipped` | Low |
| F50 | Comms | Slack Integration (OAuth, Slash Commands & Events API) | `Shipped` | Medium |
| F51 | Comms | Notifications Center, Email Alerts & Push Subscriptions | `Partial` | High |
| F52 | Docs & Sign | Document Templates & Headless Chromium PDF Generation | `Shipped` | Medium |
| F53 | Docs & Sign | E-Signatures (Internal Public Signing & DocuSign Webhook) | `Shipped` | High |
| F54 | Docs & Sign | File Storage & Presigned Upload Pipeline (S3 / Local) | `Shipped` | Critical |
| F55 | Automation | Workflow Automation Engine (Event Dispatch & Cron Schedules) | `Shipped` | High |
| F56 | Collab | Real-Time Presence, Entity Locks & Yjs Collaborative Editing | `Partial` | Medium |
| F57 | Collab | AppFlowy Collaborative Workspace Iframe Embed | `Feature-Flagged` | Low |
| F58 | Post-Sale | Customer Success (Health, Churn, NPS, Renewals, Expansion) | `Backend-Only` | Medium |
| F59 | Post-Sale | Service Desk Case Management | `Shipped` | Medium |
| F60 | Platform | Auth (Clerk/SSO/API Keys), RBAC (53 Perms / 14 Roles), Access Groups & Audit Log | `Shipped` | Critical |
| F61 | Platform | User Settings Hub (16 Tabs), Org Settings, Feature Flags & Multi-Currency FX | `Shipped` | High |
| F62 | Platform | Data Migration & Import (CSV, Salesforce CSV, HubSpot OAuth) | `Shipped` | High |
| F63 | Platform | GDPR Art. 20 Tenant Export & Art. 17 Subject Erasure | `Backend-Only` (Art. 17) / `Shipped` (Art. 20) | Critical |
| F64 | Platform | Outbound Webhooks, Custom Plugins, Operational Monitoring & Public Demo Mode | `Shipped` | High |
| F65 | Ecosystem | ERP / Odoo MCP Proxy (`ERP_ENABLED`) & Removed Sales Orders / Invoices | `Removed` (SO/Inv) / `Feature-Flagged` (ERP) | Medium |
| F66 | Ecosystem | MCP Server (34 Tools), Chrome Extension, Zapier App, SDKs (Go/Py/Rb), Marketing & Docs | `Shipped` (MCP/Ext/Mkt) / `Dead` (Zapier) / `Drifted` (SDKs) | High |

---

## Domain 1: Application Shell, Navigation & UX Foundations

### F01 — Org Dashboard & Account 360° Cockpit (`Shipped`)
1. **Feature**: Dual-mode landing dashboard serving both organization-wide pipeline KPIs (`OrgDashboard`) and a per-account 360° cockpit (`/accounts/:accountId`) with 21 per-user toggleable intelligence cards (Tech Stack, Financials, News/Signals, Contracts/MSAs, Governance, Opportunities, Contacts, Notes, Files, References, ERP Kit, InfoSearch).
2. **Purpose**: Give executives a portfolio health snapshot and bid/account managers a single-screen account command center.
3. **User**: All authenticated roles (Sales, Presales, Manager, Executive, Admin).
4. **Frontend**: `apps/web/src/pages/DashboardPage.tsx` (`/dashboard`, `/accounts/:accountId`), `components/dashboard/OrgDashboard.tsx` + 13 widgets under `components/dashboard/widgets/`, `components/cockpit/TechStackCard.tsx` (3,495 LOC), `stores/cockpitLayout.ts`, `styles/cockpit.css` (3,337 LOC), `styles/org-dashboard.css`.
5. **Backend**: `apps/api/src/routes/crm/dashboard.ts`, `routes/crm/summary.ts`, `routes/crm/widgets.ts`, `services/crm/dashboard.{service,cockpit,queries,defaults,utils}.ts`.
6. **Database**: `DashboardWidget`, `Company`, `CompanyEnrichment`, `CompanyFieldOverride`, `Opportunity`, `Contact`, `Task`, `AccountSolution`, `AccountProduct`, `ReleaseScore`.
7. **APIs**: `GET /api/v1/crm/dashboard`, `GET /api/v1/crm/summary`, `PATCH /api/v1/crm/widgets`, `GET /api/v1/crm/release-score`.
8. **Integrations**: Dust, Apollo, Wikidata/Wikipedia, Google News RSS, InfoSearch, Odoo ERP MCP (optional).
9. **Permissions**: Authenticated org member; scoped by M7 `UserGroup` access scope (`lib/access-scope.ts`).
10. **Behavior**: Hydrates 21 toggleable blocks from user-scoped `localStorage` (`useCockpitLayout`). Revenue block hidden unless `SHOW_REVENUE_BLOCK=true` (`/config/features`). Known historical intermittent 500 noted in `docs/qa/known-issues.md` C-2.
11. **Dependencies**: `@bidstack/db`, `@bidstack/shared`, React Query, Recharts.
12. **Criticality**: **Critical**.
13. **Tests**: `apps/web/src/pages/DashboardPage.test.tsx`, `stores/cockpitLayout.test.ts`, `apps/web/e2e/account-detail.spec.ts`, `apps/api/src/routes/crm/dashboard.test.ts`. Gap: `TechStackCard.tsx` (3,495 LOC) lacks granular unit isolation.

### F02 — Navigation Rail, Topbar, MobileNav & Account Shortcuts (`Shipped`)
1. **Feature**: Collapsible 56px icon rail / accordion sidebar (`Home`, `Sales`, `Accounts`, `Pipeline`, `Bids & RFP`, `Workspace`, `Settings`), Topbar with breadcrumbs/theme/notifications/currency/help/tour/sign-out, responsive `MobileNav`, and LRU Recent + Starred account shortcuts.
2. **Purpose**: Fast cross-module navigation with live overdue-task and open-bid badges plus hover route prefetching.
3. **User**: All authenticated users.
4. **Frontend**: `components/layout/{AppShell,Sidebar,Topbar,MobileNav,navConfig,PageHeader,RouteProgress,RouteAnnouncer,OfflineIndicator}.tsx`, `stores/{ui,accountHistory}.ts`, `lib/prefetch.ts`.
5. **Backend**: Uses `GET /api/v1/opportunities/count`, `GET /api/v1/tasks/summary`, `GET /api/v1/integrations/dust/status`, `GET /api/v1/org-settings/app-modules`.
6. **Database**: `OrgSettings` (`appModules`), `Opportunity`, `Task`.
7. **APIs**: `GET /api/v1/org-settings/app-modules`, `GET /api/v1/opportunities/count`, `GET /api/v1/tasks/summary`, `GET /api/v1/integrations/dust/status`.
8. **Integrations**: Dust status indicator in sidebar footer.
9. **Permissions**: Authenticated; `serum`, `agentStudio`, `appflowy` nav doors hidden unless enabled in `OrgSettings`.
10. **Behavior**: Collapses to 56px icon rail with hover flyouts; prefetches route chunks on hover/focus/touch; displays live Dust sync timestamp. **Edge-case bug**: `App.tsx:40` fails to exclude `/book/:slug` and `/sso-callback` from `AppShell`. Brand string hardcoded to `Polo PreSales` / `Mantu · Bid & presales`.
11. **Dependencies**: React Router 6, Zustand, Radix Tooltip, Framer Motion.
12. **Criticality**: **Critical**.
13. **Tests**: `PageHeader.test.tsx`, `stores/ui.test.ts`, `apps/web/e2e/navigation.spec.ts`, `apps/web/e2e/a11y/keyboard-nav.spec.ts`.

### F03 — Global Search, Command Palette (`⌘K`) & Quick Add (`Shipped`)
1. **Feature**: Cross-entity full-text search page (`/search`), global `⌘K` Command Palette with recent search history and route jumps, and global `QuickAddMenu` modal.
2. **Purpose**: Instant keyboard-driven navigation and rapid creation of leads, opportunities, contacts, and tasks from any screen.
3. **User**: All authenticated roles.
4. **Frontend**: `pages/SearchPage.tsx` (`/search`), `components/command/CommandPalette.tsx`, `components/layout/topbar/TopbarSearch.tsx`, `components/quickadd/QuickAddMenu.tsx`, `hooks/{useGlobalSearch,useCommandPalette}.ts`, `stores/{recentSearches,quickAdd}.ts`, `lib/palette-recents.ts`.
5. **Backend**: `apps/api/src/routes/search.ts`.
6. **Database**: Queries `Opportunity`, `Company`, `Contact`, `Lead`, `Task`, `Proposal`, `Reference`, `ServiceCase` (org-scoped).
7. **APIs**: `GET /api/v1/search?q=...`.
8. **Integrations**: None.
9. **Permissions**: Authenticated org-scoped read; Quick Add mutations obey target entity write permissions.
10. **Behavior**: Debounced cross-entity search; respects `⌘K`/`Ctrl+K` shortcut and `⌘.` close (`useCmdDotClose`).
11. **Dependencies**: `@bidstack/db`, React Query, Zustand.
12. **Criticality**: **High**.
13. **Tests**: `apps/api/src/routes/search.test.ts`, `apps/web/e2e/critical-controls.spec.ts`. Gap: `SearchPage.tsx` has no unit test.

### F04 — Saved Views & Shareable `nuqs` URL List-State (`Partial`)
1. **Feature**: Server-persisted filter presets (`SavedView`) plus URL-synchronized filter/sort/hide/expand state via `nuqs` (`NuqsAdapter` + `list-search-params.ts`).
2. **Purpose**: Allow users to bookmark and share exact filtered/sorted views with teammates without losing params on refresh.
3. **User**: All authenticated roles.
4. **Frontend**: `components/ui/SavedViewsBar.tsx`, `stores/savedViews.ts`, `lib/table/{list-search-params,use-table-query}.ts`, `pages/ProposalsPage.tsx`, `pages/ReferencesPage.tsx`, `pages/BidNoBidPage.tsx`, `components/rfp/compliance/compliance-matrix-search-params.ts`.
5. **Backend**: `apps/api/src/routes/saved-views.ts`.
6. **Database**: `SavedView` (`orgId`, `userId`, `entityType`, `name`, `filters`, `sort`, `isShared`).
7. **APIs**: `GET /api/v1/saved-views`, `POST /api/v1/saved-views`, `PATCH /api/v1/saved-views/:id`, `DELETE /api/v1/saved-views/:id`.
8. **Integrations**: None.
9. **Permissions**: Plugin `preHandler` hook in `saved-views.ts` checks org membership & owner/admin edit rights.
10. **Behavior**: `nuqs` writes merge keys instead of replacing the URL query string ("merge law"). **Partial adoption**: only 4 surfaces (`Proposals`, `References`, `BidNoBid`, `ComplianceMatrix`) migrated to `nuqs`; ~15 other list pages still use raw `useSearchParams` or local state; `main.tsx:231` even retains a stale comment claiming no page uses `nuqs` yet.
11. **Dependencies**: `nuqs`, React Router 6, Prisma.
12. **Criticality**: **Medium**.
13. **Tests**: `lib/table/list-search-params.test.ts`, `lib/table/use-table-query.test.tsx`, `pages/ReferencesPage.test.tsx`. Gap: `apps/api/src/routes/saved-views.ts` lacks a dedicated API unit test file.

### F05 — Dense Table-Kit, Inline Editing, Bulk Actions & Undo Stack (`Partial`)
1. **Feature**: Composable headless table system (`table-kit`), inline table cell editors (`OppInlineEditCells`), multi-select `BulkActionBar`, and global `⌘Z` `undoStack`.
2. **Purpose**: High-density spreadsheet-like productivity for reviewing bids, references, and opportunities.
3. **User**: Sales, Presales, Manager, Admin.
4. **Frontend**: `components/table-kit/{data-table,table,simple-table,card-table,stat-card,status-indicator,sourced-value,table-pagination,dropdown-menu,empty,skeleton}.tsx`, `pages/dev/TableKitPlayground.tsx` (`/dev/table-kit`), `components/ui/{Table,SpotlightTable,BulkActionBar,SavedFlash}.tsx`, `pages/opportunities/OppInlineEditCells.tsx`, `stores/undoStack.ts`.
5. **Backend**: Backed by entity list/patch/bulk endpoints (`opportunities`, `proposals`, `references`, `contacts`, `leads`, `tasks`).
6. **Database**: Entity tables.
7. **APIs**: Entity CRUD + bulk endpoints.
8. **Integrations**: None.
9. **Permissions**: Inherits entity read/write permissions.
10. **Behavior**: `table-kit` encodes row expansion (`?expand=`) and hidden columns (`?hide=`) in URL via `nuqs`. **Partial**: Coexists with two legacy table layers (`ui/Table.tsx` and `ui/SpotlightTable.tsx`), creating three inconsistent table patterns across the app.
11. **Dependencies**: `nuqs`, Radix DropdownMenu, Tailwind 4.
12. **Criticality**: **High**.
13. **Tests**: `apps/web/e2e/bulk-actions.spec.ts`, `pages/OpportunitiesPage.test.tsx`, `pages/ReferencesPage.test.tsx`. Gap: `table-kit/data-table.tsx` lacks direct component unit tests.

### F06 — URL-Bound Record Sheets / Drawers (`Partial`)
1. **Feature**: Slide-over detail sheets bound to `?record=<id>` via `useSheetParam` (`history: 'push'`), allowing users to inspect records without leaving a filtered list.
2. **Purpose**: Eliminate list-to-detail context loss and keep browser Back button closing the drawer.
3. **User**: Presales, Sales, Managers.
4. **Frontend**: `components/ui/Sheet.tsx`, `lib/use-sheet-param.ts`, `pages/ProposalsPage.tsx`.
5. **Backend**: Uses existing entity detail endpoints.
6. **Database**: N/A (UI navigation pattern).
7. **APIs**: `GET /api/v1/proposals/:id` (only consumer today).
8. **Integrations**: None.
9. **Permissions**: Inherits underlying entity read/write permissions.
10. **Behavior**: Opening pushes `?record=<id>` while preserving all `nuqs` filter/sort params; Escape/overlay/Back removes `?record` cleanly. **Partial**: Shipped on **1 page only (`ProposalsPage`)**; Opportunities, Contacts, Leads, Companies, Tasks, References still navigate away to full pages.
11. **Dependencies**: Radix Dialog, `nuqs`.
12. **Criticality**: **Medium**.
13. **Tests**: `apps/web/src/lib/use-sheet-param.test.tsx`.

### F07 — Mobile PWA, Offline Cache, i18n (7 Locales + RTL) & Dark Mode (`Shipped`)
1. **Feature**: Installable Progressive Web App (`manifest.json`, `sw.js`), persistent React Query cache (`localStorage`), 7-language runtime i18n (`en`, `fr`, `es`, `pt`, `it`, `zh`, `ar` with RTL), WCAG AA light/dark theme tokens, customizable accent color, motion preference (`system`/`reduced`/`full`), and optional UI interaction sound effects.
2. **Purpose**: Cross-regional EU/global usability, offline shell resilience, and WCAG 2.2 AA accessibility.
3. **User**: All users.
4. **Frontend**: `apps/web/public/{sw.js,manifest.json,locales/*/*.json}`, `src/i18n/index.ts`, `src/lib/{accent,queryCache,soundEngine,web-vitals}.ts`, `src/stores/{theme,accent,preferences}.ts`, `components/settings/{AppearanceSection,LanguageSwitcher}.tsx`, `components/sound/GlobalInteractionSound.tsx`, `components/layout/OfflineIndicator.tsx`.
5. **Backend**: `apps/api/src/routes/org-settings.ts` (`/org-settings/locale`).
6. **Database**: `OrgSettings` (default locale/currency).
7. **APIs**: `GET /api/v1/org-settings/locale`, `PUT /api/v1/org-settings/locale`.
8. **Integrations**: Crowdin config (`crowdin.yml`) for localization workflow.
9. **Permissions**: Personal preferences local; org locale requires `settings:write` / `admin`.
10. **Behavior**: `sw.js` (`bidstack-v4-network-owned-routes`) strictly bypasses `/api/`, `/auth/`, `/oauth/`, `/download`, `/export` and falls back to cached `/index.html` offline. Theme applied pre-paint to prevent FOUC.
11. **Dependencies**: `i18next`, `i18next-http-backend`, `i18next-browser-languagedetector`, Framer Motion `MotionConfig`.
12. **Criticality**: **High**.
13. **Tests**: `src/i18n/i18n.test.ts`, `lib/service-worker-policy.test.ts`, `lib/accent.test.ts`, `lib/queryCache.test.ts`, `lib/soundEngine.test.ts`, `stores/preferences.test.ts`, `e2e/flows/pwa-offline.spec.ts`, `e2e/a11y/{axe,color-contrast,keyboard-nav}.spec.ts`.

### F08 — Onboarding Templates, Sample Data, Quick Start & Product Tour (`Shipped`)
1. **Feature**: Guided first-run experience with interactive `ProductTour`, `/quick-start` checklist, `TemplatePicker` installing industry presets (`b2b-saas`, `agency-consulting`, `enterprise`, `inside-sales`), and removable demo `SampleDataBanner`.
2. **Purpose**: Reduce time-to-value for new tenants and demo workspaces.
3. **User**: Newly provisioned Admins and Members.
4. **Frontend**: `pages/QuickStartPage.tsx` (`/quick-start`), `components/onboarding/{ProductTour,SampleDataBanner,TemplatePicker}.tsx`, `hooks/useOnboarding.ts`, `stores/onboarding.ts`.
5. **Backend**: `apps/api/src/routes/onboarding.ts`, `services/onboarding-templates/*.ts`.
6. **Database**: Populates `PipelineStage`, `Opportunity`, `Company`, `Contact`, `Lead`, `Task` tagged as sample data.
7. **APIs**: `GET /api/v1/onboarding/templates`, `GET /api/v1/onboarding/sample-data/status`, `POST /api/v1/onboarding/templates/:template/install`, `DELETE /api/v1/onboarding/sample-data`.
8. **Integrations**: None.
9. **Permissions**: `settings:write` for template install / sample-data purge.
10. **Behavior**: Hydrates onboarding state only once `user?.id` is authenticated (`App.tsx:54`, fixed after `MISTAKES.md` auto-start blocker bug).
11. **Dependencies**: `@bidstack/db`, Zustand.
12. **Criticality**: **Medium**.
13. **Tests**: `pages/QuickStartPage.test.tsx`, `hooks/useOnboarding.test.tsx`, `stores/onboarding.test.ts`, `apps/web/e2e/flows/onboarding.spec.ts`.

### F09 — Help Center Drawer & Global Keyboard Shortcuts (`Shipped`)
1. **Feature**: Slide-over `HelpDrawer` (`?` hotkey) with searchable in-app articles, helpfulness feedback submission, and `KeyboardShortcutsHelp` overlay (`useGlobalShortcuts`).
2. **Purpose**: Self-service documentation and power-user keyboard navigation discoverability.
3. **User**: All authenticated users.
4. **Frontend**: `components/help/{HelpDrawer,useHelpDrawer}.tsx`, `components/KeyboardShortcutsHelp.tsx`, `hooks/{useGlobalShortcuts,useKeyboardShortcuts}.ts`.
5. **Backend**: `apps/api/src/routes/help.ts`.
6. **Database**: Logs article feedback to `AuditLog` / telemetry.
7. **APIs**: `POST /api/v1/help/articles/:slug/feedback`.
8. **Integrations**: None.
9. **Permissions**: Authenticated user.
10. **Behavior**: `?` opens HelpDrawer when focus is not inside an input/textarea; collects thumbs-up/down article feedback.
11. **Dependencies**: React, Tailwind.
12. **Criticality**: **Low**.
13. **Tests**: `components/KeyboardShortcutsHelp.test.tsx`. Gap: `apps/api/src/routes/help.ts` has no dedicated test file.

---

## Domain 2: Core CRM Entities & Territory Operations

### F10 — Companies, Account Hierarchy & Account Enrichment (`Shipped`)
1. **Feature**: Company CRUD (`/companies`, `/companies/:id`), parent/child `AccountHierarchyTree`, per-field override layer (`CompanyFieldOverride` — "le vrai du faux" External vs Internal attribution), Technical Stack detection & suggestions (`TechStackCard`), company logo resolution, and Apollo/Wikidata enrichment worker.
2. **Purpose**: Maintain golden customer profiles distinguishing verified internal Mantu facts from external web/Apollo signals.
3. **User**: Sales, Presales, KAM, Manager, Admin.
4. **Frontend**: `pages/CompaniesPage.tsx`, `pages/CompanyDetailPage.tsx`, `pages/companiesPage/{CompanyRow,NewCompanyDialog}.tsx`, `pages/companyDetail/{CompanyDetailsForm,CompanyTabs}.tsx`, `components/AccountHierarchyTree.tsx`, `components/cockpit/TechStackCard.tsx`, `hooks/useEnrichCompany.ts`.
5. **Backend**: `apps/api/src/routes/companies.ts`, `routes/crm/companies.ts` (778 LOC), `routes/company-logo.ts`, `services/crm/company-enrichment.service.ts`, `apps/worker/src/queues/company-enrich-apollo.ts` (1,517 LOC).
6. **Database**: `Company`, `CompanyEnrichment`, `CompanyFieldOverride`, `AccountSolution`, `AccountProduct`.
7. **APIs**: `GET/POST /api/v1/companies`, `GET/PATCH/DELETE /api/v1/companies/:id`, `GET /api/v1/companies/:id/hierarchy`, `GET /api/v1/crm/companies/{search,lookup,:id}`, `POST /api/v1/crm/companies/:id/enrich`, `POST /api/v1/crm/companies/autopopulate-from-sales`, `GET/PUT/POST /api/v1/crm/companies/:companyKey/technical-stack*`, `PUT/DELETE /api/v1/crm/companies/:companyKey/field-overrides*`, `GET /api/v1/company-logo`.
8. **Integrations**: Wikidata/Wikipedia (default keyless), Apollo API/MCP, Brandfetch / Logo.dev (`BRANDFETCH_LOGO_TOKEN`, `LOGO_DEV_TOKEN`), BuiltWith/Wappalyzer MCP (optional).
9. **Permissions**: `companies:read`, `companies:write`, `accounts:read`, `accounts:write`; M7 access-group scoped.
10. **Behavior**: **Architectural split**: `companies.ts` keys by UUID `Company.id`, whereas `crm/companies.ts` keys by normalized string `companyKey` on `CompanyEnrichment`. Field overrides take precedence over external enrichment with source badges.
11. **Dependencies**: `@bidstack/db`, BullMQ, Redis.
12. **Criticality**: **Critical**.
13. **Tests**: `apps/api/src/routes/companies.test.ts`, `apps/worker/src/queues/company-enrich-apollo.test.ts`. Gap: `CompaniesPage.tsx` and `CompanyDetailPage.tsx` lack unit tests; `crm/companies.ts` technical-stack routes are lightly tested.

### F11 — Accounts Directory (All / Key / Top Leaderboard) (`Shipped`)
1. **Feature**: Unified `/accounts` surface with segmented views (`?view=all|key|top`) replacing legacy `/key-accounts` and `/top-accounts` routes, displaying admin-curated global Top-10 accounts (`topAccountRank`) with automatic pipeline leaderboard fallback (`source: 'auto'`).
2. **Purpose**: Focus executives and account directors on strategic Key Accounts and Top-10 revenue accounts.
3. **User**: Executive, Manager, Sales, Presales, Admin.
4. **Frontend**: `pages/AccountsPage.tsx` (`/accounts`, redirects `/key-accounts`, `/top-accounts`), `pages/accountsPage/{AccountCard,AccountDashboardWidgets,AccountsAllSegment,AccountsChrome,AccountsKeySegment,AccountsTopSegment,StrategicSignalInsight}.tsx`, `components/settings/TopAccountsSection.tsx`, `hooks/{useKeyAccounts,useTopAccounts}.ts`.
5. **Backend**: `apps/api/src/routes/accounts.ts` (504 LOC), `routes/accounts.helpers.ts`.
6. **Database**: `Company` (`tier`, `topAccountRank`, `keyAccountSince`, `keyAccountOwnerId`, `keyAccountNotes`), `Opportunity`.
7. **APIs**: `GET /api/v1/accounts/key`, `PATCH /api/v1/accounts/:id/key`, `GET /api/v1/accounts/top`, `PUT /api/v1/accounts/top`, `GET /api/v1/accounts/:id/summary`.
8. **Integrations**: None.
9. **Permissions**: `accounts:read`, `accounts:write`; Top-10 curation requires `settings:write` / `admin`.
10. **Behavior**: **Domain split**: `accounts.ts` defines Key Account via `Company.tier === 'key'`, whereas `kam-accounts.ts` defines Key Account via `Company.kamStatus !== 'identified'`.
11. **Dependencies**: `@bidstack/db`, `lib/access-scope.ts`.
12. **Criticality**: **High**.
13. **Tests**: `hooks/useKeyAccounts.pagination.test.tsx`, `apps/api/src/routes/accounts.test.ts`, `apps/web/e2e/accounts.spec.ts`. Gap: `AccountsPage.tsx` lacks unit test.

### F12 — Contacts & Opportunity Decision Unit (`Shipped`)
1. **Feature**: Contacts directory with vim keyboard navigation (`j`/`k`/`gg`/`G`), right-click ARIA context menu, bulk CSV import, PII-encrypted email/phone storage, and opportunity decision-unit mapping (`OpportunityContact` with influence 1–5 and sentiment).
2. **Purpose**: Map stakeholder buying committees and preserve GDPR-compliant contact records.
3. **User**: Sales, Presales, KAM, Service Desk, Admin.
4. **Frontend**: `pages/ContactsPage.tsx` (`/contacts`), `pages/ContactDetailPage.tsx` (`/contacts/:id`), `pages/contacts/{ContactTable,ContactContextMenu}.tsx`, `components/contact/ContactCsvImportDialog.tsx`, `hooks/useOpportunityContacts.ts`.
5. **Backend**: `apps/api/src/routes/contacts.ts`, `routes/opportunity-contacts.ts`.
6. **Database**: `Contact` (`email`, `emailHash`, `phone` — AES-256-GCM encrypted when `PII_FIELD_ENCRYPTION=true`), `OpportunityContact` (`role`, `influence`, `sentiment`).
7. **APIs**: `GET/POST /api/v1/contacts`, `GET/PATCH/DELETE /api/v1/contacts/:id`, `POST /api/v1/contacts/import`, `GET/POST/PATCH/DELETE /api/v1/opportunities/:id/contacts*`.
8. **Integrations**: Chrome Extension, MCP Server (`contacts.*`), Gmail/Outlook sync.
9. **Permissions**: `contacts:read`/`write`; `opportunities:write` for decision-unit links.
10. **Behavior**: Prisma PII middleware rewrites email equality queries to `emailHash`. **Edge case**: if `PII_FIELD_ENCRYPTION=true` is enabled before running `scripts/encrypt-existing-pii.ts`, legacy rows with `emailHash=NULL` become invisible to email lookups.
11. **Dependencies**: `@bidstack/db` PII middleware, `lib/csv-parse.ts`.
12. **Criticality**: **Critical**.
13. **Tests**: `packages/db/src/pii-field-encryption.integration.test.ts`, `apps/api/src/routes/contacts.test.ts`, `apps/web/e2e/contacts.spec.ts`. Gap: `opportunity-contacts.ts` and `ContactsPage`/`ContactDetailPage` lack unit tests.

### F13 — Leads, Conversion & Lead Stage Rot (`Partial`)
1. **Feature**: Lead intake & CRUD (`/leads`, `/leads/new`, `/leads/:id`), lead-to-opportunity/company/contact conversion (`ConvertLeadDialog`), configurable stage-rot thresholds (`LeadStageRotConfig`), and recovery play suggestions.
2. **Purpose**: Qualify inbound/prospected leads, detect stalled leads, and convert qualified prospects into pipeline opportunities.
3. **User**: SDR, Sales, Sales Manager, Admin.
4. **Frontend**: `pages/{LeadsPage,NewLeadPage,LeadDetailPage}.tsx`, `pages/leadsPage/LeadRow.tsx`, `pages/leadDetail/ConvertLeadDialog.tsx`, `components/settings/LeadRotSection.tsx`, `hooks/{useLeads,useLeadRot}.ts`. (Note: `LeadKanbanView` exists in components but is **unrouted** per `GAP_AUDIT_2026-06-28.md`.)
5. **Backend**: `apps/api/src/routes/leads.ts`, `routes/leads.{read,write}.routes.ts`, `routes/lead-rot.ts`.
6. **Database**: `Lead` (PII-encrypted `email`/`phone`/`emailHash`), `LeadStageRotConfig`.
7. **APIs**: `GET/POST /api/v1/leads`, `GET/PATCH/DELETE /api/v1/leads/:id`, `POST /api/v1/leads/:id/convert`, `GET/PUT /api/v1/lead-rot/config`, `GET /api/v1/lead-rot/stale`, `POST /api/v1/lead-rot/:leadId/recover`.
8. **Integrations**: MCP Server (`leads.*`), Chrome Extension, Predictive ML Scoring.
9. **Permissions**: `leads:read`/`write`; `settings:write` for rot thresholds.
10. **Behavior**: Lead conversion atomically creates/links Company + Contact + Opportunity. **Stub**: `lead-rot.ts:117` recovery suggestions are rule-based stubs, not live AI agent calls. **Partial**: `LeadKanbanView` is unrouted.
11. **Dependencies**: `@bidstack/db`, `@dnd-kit`.
12. **Criticality**: **High**.
13. **Tests**: `hooks/useLeads.test.tsx`, `apps/api/src/routes/leads.test.ts`, `apps/web/e2e/leads.spec.ts`, `e2e/flows/lead-management.spec.ts`. Gap: `lead-rot.ts` and all 3 Lead pages lack unit tests.

### F14 — Duplicate Detection & Entity Merge (`Shipped`)
1. **Feature**: Automated detection of duplicate `Company` and `Contact` records and atomic merge endpoint reassigning child relations.
2. **Purpose**: Maintain CRM hygiene after CSV/HubSpot/Salesforce imports and multi-user data entry.
3. **User**: Sales Manager, Admin.
4. **Frontend**: `hooks/useDuplicates.ts` + duplicate review UI in Settings / Companies / Contacts.
5. **Backend**: `apps/api/src/routes/duplicates.ts`.
6. **Database**: `Company`, `Contact`, plus child FK tables updated on merge.
7. **APIs**: `GET /api/v1/duplicates/companies`, `GET /api/v1/duplicates/contacts`, `POST /api/v1/duplicates/merge`.
8. **Integrations**: None.
9. **Permissions**: `companies:read`, `contacts:read` (and write on merge).
10. **Behavior**: Matches normalized names/domains/emails; merges subordinate into survivor record and soft-deletes duplicate with `AuditLog`.
11. **Dependencies**: `@bidstack/db`.
12. **Criticality**: **Medium**.
13. **Tests**: `hooks/useDuplicates.test.tsx`, `apps/api/src/routes/duplicates.test.ts`.

### F15 — Opportunities CRUD & 360° Opportunity Intelligence (`Shipped`)
1. **Feature**: Full opportunity lifecycle management (auto-minted `OP-NNNN` codes, `valueMicros` BigInt storage, inline editing, bulk CSV import/export, 360° `intel` JSONB payload, unified activity timeline, and exec brief generator).
2. **Purpose**: Core revenue & bid-piloting entity tying together customer intel, decision units, proposals, calls, documents, and forecasts.
3. **User**: Sales, Presales, Manager, Executive, Admin.
4. **Frontend**: `pages/OpportunitiesPage.tsx` (`/opportunities`), `pages/OpportunityDetailPage.tsx` (`/opportunities/:id`), `pages/opportunities/{OppToolbar,OpportunitiesTableHead,OpportunityRow,OppInlineEditCells,OppIndustryBreakdown}.tsx`, `pages/opportunityDetail/{BidScoreCard,IntelCards,TimelinePanel}.tsx`, `hooks/{useOpportunities,useOpportunityBrief,useOpportunityTimeline,useOpportunityFilters}.ts`.
5. **Backend**: `apps/api/src/routes/opportunities.ts`, `opportunities.{mutations,transitions,export,helpers}.ts`, `opportunity-timeline.ts`, `account-intel.ts`.
6. **Database**: `Opportunity` (`code`, `customer` free-text string + optional `companyId`, `stage`, `valueMicros`, `probability`, `dueDate`, `intel` JSONB, `viewCount`), `AiInsight`.
7. **APIs**: `GET/POST /api/v1/opportunities`, `GET /api/v1/opportunities/{count,export,:id,:id/timeline}`, `PATCH/DELETE /api/v1/opportunities/:id`, `POST /api/v1/opportunities/{import,:id/stage,:id/brief}`, `GET/POST /api/v1/account-intel/*`.
8. **Integrations**: Dust push (`pushOpportunityToDust`), Outbound Webhooks, Workflow triggers, MCP Server (`opportunities.*`, `crm_*_deal`).
9. **Permissions**: `opportunities:read`/`write`; M7 access-group scoping enforced on list & detail-by-id.
10. **Behavior**: `mintNextCode` retries up to 5× on `P2002` collisions. Stage moves trigger Dust push, webhook fan-out, and workflow dispatch. **Stub**: `POST /opportunities/:id/brief` returns stub output when Dust is unconfigured. **Debt**: `Opportunity.customer` remains free-text alongside `Company`.
11. **Dependencies**: `@bidstack/db`, `@bidstack/dust-client`, BullMQ.
12. **Criticality**: **Critical**.
13. **Tests**: `pages/OpportunitiesPage.test.tsx`, `hooks/useStageMutation.test.tsx`, `apps/api/src/routes/opportunities.test.ts`, `apps/web/e2e/opportunities.spec.ts`. Gap: `OpportunityDetailPage.tsx` and `opportunities.{mutations,transitions}.ts` lack dedicated unit tests.

### F16 — Pipeline Kanban Board & Configurable Stages (`Partial`)
1. **Feature**: Drag-and-drop opportunity Kanban board (`/pipeline`) with stage column totals, weighted pipeline value, confetti celebration on `Closed Won`, and admin-configurable `PipelineStage` metadata.
2. **Purpose**: Visual deal progression and customizable sales/bid stage governance.
3. **User**: Sales, Presales, Manager, Admin.
4. **Frontend**: `pages/PipelinePage.tsx` (`/pipeline`), `pages/pipelineBoard/{StageColumn,PipelineCard}.tsx`, `components/settings/PipelineStagesSection.tsx`, `hooks/{useStageMutation,usePipelineStages}.ts`.
5. **Backend**: `apps/api/src/routes/pipeline-stages.ts`, `routes/opportunities.transitions.ts`.
6. **Database**: `Pipeline`, `PipelineStage`, `Opportunity`.
7. **APIs**: `GET /api/v1/pipeline-stages`, `PATCH /api/v1/pipeline-stages/:id`, `POST /api/v1/opportunities/:id/stage`.
8. **Integrations**: Webhooks, Dust push, Workflows.
9. **Permissions**: `opportunities:write` for drag transitions; `settings:write` for stage configuration.
10. **Behavior**: Optimistic UI update on drag with rollback on error. **Partial/Limitation**: Pipeline board hard-caps loaded opportunities at **50 items** (`GAP_AUDIT_2026-06-28.md` §4), silently hiding deals in large orgs.
11. **Dependencies**: `@dnd-kit`, React Query, Framer Motion.
12. **Criticality**: **Critical**.
13. **Tests**: `lib/pipeline-stages.test.ts`, `hooks/useStageMutation.test.tsx`, `apps/web/e2e/flows/pipeline.spec.ts`. Gap: `PipelinePage.tsx` and `pipeline-stages.ts` lack unit tests.

### F17 — Tasks, Activities, Notes, Comments & `@Mentions` (`Shipped`)
1. **Feature**: Follow-up task manager (`/tasks`, `/tasks/:id`) with local drag ordering (`useTaskOrder`), meeting note importer, unified `Activity` log with attendees, threaded entity `Comment`s, and `@Mention` notifications.
2. **Purpose**: Day-to-day execution tracking and async team collaboration attached to any CRM/bid record.
3. **User**: All authenticated roles.
4. **Frontend**: `pages/{TasksPage,TaskDetailPage}.tsx`, `components/task/*`, `components/notes/*`, `hooks/{useTasks,useNotes,useMentions}.ts`, `stores/taskOrder.ts`.
5. **Backend**: `apps/api/src/routes/{tasks,activities,notes,collaboration}.ts`, `apps/worker/src/queues/task-kam-alerts.ts`.
6. **Database**: `Task`, `Activity`, `ActivityAttendee`, `Note` (`accountId` free-text string), `Comment`, `Mention`.
7. **APIs**: `GET/POST/PATCH/DELETE /api/v1/tasks*`, `GET /api/v1/tasks/summary`, `GET/POST/PATCH/DELETE /api/v1/activities*`, `GET/POST/PATCH/DELETE /api/v1/notes*`, `POST /api/v1/notes/import-meeting`, `GET/POST/DELETE /api/v1/comments*`.
8. **Integrations**: MCP Server (`tasks.*`, `notes.*`, `crm_*_activity`), Notifications engine.
9. **Permissions**: `tasks:read`/`write`, `activities:read`/`write`, `comments:read`/`write`.
10. **Behavior**: `@mention` parsing fires real notification rows; repeatable worker scans due-soon/overdue tasks. **Debt**: `Note.accountId` is free-text `VarChar` without FK constraint; `ActivityAttendee.email` sits outside `PII_MAP`.
11. **Dependencies**: `@bidstack/db`, BullMQ.
12. **Criticality**: **High**.
13. **Tests**: `apps/api/src/routes/tasks.test.ts`, `apps/api/src/routes/notes.test.ts`, `apps/api/src/routes/collaboration.test.ts`. Gap: `TasksPage`/`TaskDetailPage` lack unit tests.

### F18 — Territories, World Map & Lead Routing Rules (`Shipped`)
1. **Feature**: Geographic/segment territory CRUD, interactive SVG `WorldMap` mission-control analytics (with industry & account breakdown), and priority-ordered `LeadRoutingRule` engine with dry-run evaluator.
2. **Purpose**: Automate regional lead assignment and visualize global pipeline footprint.
3. **User**: Sales Manager, Operations, Admin.
4. **Frontend**: `pages/TerritoriesPage.tsx` (`/territories`), `pages/territoriesPage/TerritoryPanels.tsx`, `components/territories/WorldMap.tsx` (673 LOC), `hooks/useTerritories.ts`.
5. **Backend**: `apps/api/src/routes/{territories,territories-routing,territories-forecast}.ts`, `lib/geo/iso-country-codes.ts`. *(Note: `services/territories/{territories,lead-routing}.service.ts` are dead orphaned duplicates.)*
6. **Database**: `Territory`, `LeadRoutingRule`.
7. **APIs**: `GET/POST/PATCH/DELETE /api/v1/territories*`, `GET /api/v1/territories/{analytics,segments}`, `GET/POST/PATCH/DELETE /api/v1/lead-routing-rules*`, `POST /api/v1/lead-routing-rules/evaluate`.
8. **Integrations**: None.
9. **Permissions**: `territories:read`, `territories:write`.
10. **Behavior**: Evaluates rules priority-descending on lead creation or dry-run; maps ISO-A2 → A3 country codes for TopoJSON world map.
11. **Dependencies**: `react-simple-maps`, `d3-geo`, `topojson-client` (pulls dual `d3@2.x` tree into Vite bundle).
12. **Criticality**: **Medium**.
13. **Tests**: `pages/TerritoriesPage.test.tsx`, `apps/api/src/routes/territories.test.ts`. Gap: `territories-routing.ts` and `territories-forecast.ts` lack dedicated unit tests.

### F19 — Tags & AI Tag Suggestions (`Stub / Heuristic`)
1. **Feature**: Org-scoped colored `Tag` taxonomy assignable to any entity (`EntityTag`) plus a `/tags/suggest` endpoint.
2. **Purpose**: Flexible ad-hoc categorization and filtering across accounts, opportunities, contacts, and leads.
3. **User**: All authenticated roles (Admin/Sales/Presales manage tags).
4. **Frontend**: `components/tags/*`, `components/settings/TagsSection.tsx`, `hooks/useTags.ts`.
5. **Backend**: `apps/api/src/routes/tags.ts`, `routes/tags.helpers.ts`.
6. **Database**: `Tag`, `EntityTag`.
7. **APIs**: `GET/POST/PATCH/DELETE /api/v1/tags*`, `POST /api/v1/tags/{apply,remove,suggest}`, `GET /api/v1/tags/entity/:type/:id`.
8. **Integrations**: Planned Dust prompt tuning (not wired).
9. **Permissions**: Plugin `preHandler`: `tags:read` / `tags:write`.
10. **Behavior**: **Stub**: `POST /api/v1/tags/suggest` (`tags.ts:289`) uses deterministic keyword heuristics rather than LLM/Dust classification.
11. **Dependencies**: `@bidstack/db`.
12. **Criticality**: **Low**.
13. **Tests**: `components/settings/TagsSection.test.tsx`, `apps/api/src/routes/tags.test.ts`.

### F20 — Custom Fields (`Partial`)
1. **Feature**: Admin-defined typed custom fields (`CustomFieldDefinition`) stored as EAV records (`CustomFieldValue`) for core CRM entities.
2. **Purpose**: Extend entity schemas per tenant without database migrations.
3. **User**: Admin (definitions), Sales/Presales/Members (values).
4. **Frontend**: `components/settings/CustomFieldsSection.tsx`, `components/CustomFieldValuesSection.tsx`.
5. **Backend**: `apps/api/src/routes/custom-fields.ts`.
6. **Database**: `CustomFieldDefinition`, `CustomFieldValue`.
7. **APIs**: `GET/POST/PATCH/DELETE /api/v1/custom-fields/definitions*`, `GET/PATCH /api/v1/custom-fields/values`, `GET /api/v1/custom-fields/values/bulk`.
8. **Integrations**: SDKs (`custom_fields`).
9. **Permissions**: `customFields:read`, `customFields:write`.
10. **Behavior**: **Partial**: Per `docs/qa/known-issues.md` P1-7, check detail-page adoption — historically wired to Contact detail first and inconsistently across Company/Lead/Task detail surfaces; `PATCH /opportunities/:id` does upsert `customFieldValues`.
11. **Dependencies**: `@bidstack/db`.
12. **Criticality**: **Medium**.
13. **Tests**: `apps/web/e2e/flows/custom-fields.spec.ts`. Gap: `apps/api/src/routes/custom-fields.ts` has **no API unit test**.

### F21 — Custom Objects (`Partial`)
1. **Feature**: Salesforce-style user-defined object schemas (`CustomObjectDef`) with custom fields, typed relations (`CustomObjectRelation`), full-text record search, and dynamic record browsing (`/o/:objectKey`, `/o/:objectKey/:recordId`).
2. **Purpose**: Let enterprise tenants model domain-specific entities (e.g., partner certifications, sites, assets) without engineering deploys.
3. **User**: Admin (schema authoring), Authenticated members (record CRUD).
4. **Frontend**: `pages/{CustomObjectsAdminPage,CustomObjectEditorPage,CustomObjectListPage,CustomObjectDetailPage}.tsx`, `pages/customObjectEditor/{ObjectSettingsForm,FieldsSection,RelationsSection}.tsx`, `components/custom-objects/*`.
5. **Backend**: `apps/api/src/routes/custom-objects.ts`, `custom-objects.{defs,records}.routes.ts`, `services/custom-object.service.ts`.
6. **Database**: `CustomObjectDef`, `CustomObjectRecord`, `CustomObjectRelation`.
7. **APIs**: `GET/POST/PUT/DELETE /api/v1/custom-objects*`, `GET/POST /api/v1/custom-objects/:id/{fields,relations}`, `GET/POST/PUT/DELETE /api/v1/custom-objects/:id/records*`, `GET /api/v1/custom-objects/:id/records/search`.
8. **Integrations**: SDKs (`custom_objects`).
9. **Permissions**: `customObjects:read`, `customObjects:write`; server-side value validation enforced.
10. **Behavior**: **Route bugs in `AppRoutes.tsx`**: `/custom-objects/new` uses `RequireAuth` instead of `RequireAdmin` (inconsistent with `/settings/custom-objects/:id`), and `/custom-objects/:id` renders `CustomObjectDetailPage` which expects `:objectKey` and `:recordId` params (not `:id`).
11. **Dependencies**: `@bidstack/db`.
12. **Criticality**: **Medium**.
13. **Tests**: `apps/web/e2e/flows/custom-objects.spec.ts`. Gap: Zero unit tests on `custom-objects.{defs,records}.routes.ts` or any of the 4 CustomObject pages.

---

## Domain 3: Bid Management, RFP Automation & Pre-Sales Intelligence

### F22 — Bid/No-Bid 10-Criteria Matrix & MemOS Trace Engine (`Shipped`)
1. **Feature**: Structured 10-criteria Bid/No-Bid qualification scorecard (`/bid-matrix`) with weighted instrument panel, category filter (`nuqs`), human decision override dialog, AI calibration endpoint, and MemOS 3-tier memory logging (`l1`/`l2`/`l3` traces, policies, world model).
2. **Purpose**: Standardize go/no-go qualification decisions and capture institutional bid-decision rationale.
3. **User**: Presales, Bid Manager, Manager, Executive.
4. **Frontend**: `pages/BidNoBidPage.tsx` (`/bid-matrix`), `pages/bidNoBid/{ScoreInstrumentPanel,CriteriaTable,CriteriaCategoryFilter,OverrideDialog}.tsx`, `pages/bidNoBid/bid-no-bid-search-params.ts`, `pages/opportunityDetail/BidScoreCard.tsx`, `components/scoring/*`.
5. **Backend**: `apps/api/src/routes/bid-scores.ts`, `packages/memos/src/index.ts`, `apps/worker/src/agent/evidence.ts` (verbatim evidence arithmetic).
6. **Database**: `BidScore`, `MemosTrace`, `MemosPolicy`, `MemosWorldModel`.
7. **APIs**: `GET/POST/PATCH /api/v1/bid-scores*`, `POST /api/v1/bid-scores/:id/override`, `POST /api/v1/bid-scores/:id/calibrate`.
8. **Integrations**: Dust AI (optional calibration; falls back to stub context when no Dust key).
9. **Permissions**: `bid-scores:read`, `bid-scores:write`.
10. **Behavior**: Uses `nuqs` so switching `opportunityId` preserves `category`/`sort`. Non-UUID actor sentinels (`'system'`) are coerced to `NULL` in `MemosTrace.userId` and preserved in `metadata.actor`.
11. **Dependencies**: `@bidstack/memos`, `@bidstack/db`, `table-kit`, `nuqs`.
12. **Criticality**: **Critical**.
13. **Tests**: `packages/memos/src/index.test.ts`, `apps/worker/src/agent/evidence.test.ts`, `apps/api/src/routes/bid-scores.test.ts`, `apps/web/e2e/{bid-matrix,bid-no-bid}.spec.ts`. Gap: `BidNoBidPage.tsx` lacks unit test.

### F23 — Smart Document Intake & Sandboxed OCR Extraction (`Shipped`)
1. **Feature**: 4-step document intake wizard (`/intake`: Receive → Extract → Review → Publish) that ingests PDF, DOCX, PPTX, DOC, or scanned PDFs, runs text extraction inside a memory-capped Node `worker_threads` sandbox + CLI OCR (`ocrmypdf` / `tesseract` / `ghostscript`) or external OmniParse, and extracts structured opportunity/account/contract fields via active LLM.
2. **Purpose**: Turn unstructured RFP packets and MSAs into structured CRM records without manual re-keying.
3. **User**: Presales, Bid Manager, Sales.
4. **Frontend**: `pages/IntakePage.tsx` (`/intake`), `pages/intake/{ReceiveStep,ExtractStep,ReviewStep,PublishStep}.tsx`.
5. **Backend**: `apps/api/src/routes/files.ts`, `routes/contract-agreements.ts`, `apps/worker/src/queues/document-extract.ts`, `apps/worker/src/lib/{extract-text,extract-text-sandbox,extract-text-worker,contract-extract-fields,contract-extract-llm}.ts`.
6. **Database**: `DocumentExtraction`, `FileAttachment`, `BidDocument`, `DocumentVersion`, `SourceChunk`.
7. **APIs**: `POST /api/v1/files/upload-url`, `POST /api/v1/files/finalize`, `POST /api/v1/contract-agreements/extract`, `GET /api/v1/contract-agreements/extractions/:id`, `POST /api/v1/contract-agreements/extractions/:id/approve`.
8. **Integrations**: Optional OmniParse (`OMNIPARSE_BASE_URL`), Dust extract agent (`DUST_DOCUMENT_EXTRACT_AGENT_ID`), Active org LLM (Anthropic/OpenAI/NVIDIA NIM/Kimi/Gemma).
9. **Permissions**: `files:write`, `documents:write`.
10. **Behavior**: Runs untrusted PDF/DOCX parsers (`pdf-parse@2.x`, `mammoth`, `node-pptx-parser`, `word-extractor`) in an isolated Worker Thread with resource limits so malicious files cannot OOM the worker process.
11. **Dependencies**: `pdf-parse`, `mammoth`, `node-pptx-parser`, `word-extractor`, system binaries `ocrmypdf`, `tesseract`, `ghostscript`, `qpdf`.
12. **Criticality**: **Critical**.
13. **Tests**: `apps/worker/src/lib/extract-text{,-sandbox}.test.ts`, `apps/worker/src/queues/document-extract{,.contract}.test.ts`, `apps/web/e2e/intake.spec.ts`. Gap: `IntakePage.tsx` lacks unit test.

### F24 — RFP Automation Engine (10-Queue Pipeline, pgvector & SSE) (`Shipped`)
1. **Feature**: End-to-end automated RFP processing pipeline (`/rfp/:id/pipeline`) triggered on RFP upload: chunks document → extracts requirements → computes `vector(1024)` embeddings (PostgreSQL `pgvector` HNSW) → matches past references (story match) → drafts sections & fills compliance matrix → runs 5-persona review crew (Legal, Finance, Marketing, Presales, Bid) → compiles proposal → runs QA review → pauses at mandatory human approval gate, streaming live stage events via SSE.
2. **Purpose**: Accelerate RFP response drafting from days to minutes while keeping humans in control of final approvals.
3. **User**: Presales, Bid Manager, Legal/Finance Reviewers, Admin (`/admin/rfp`).
4. **Frontend**: `pages/RfpPipelinePage.tsx` (`/rfp/:id/pipeline`), `pages/AdminRfpPage.tsx` (`/admin/rfp`), `components/rfp/*`, `components/settings/RfpAnalyticsSection.tsx`, `hooks/rfp/*`, `stores/rfpPipeline.ts`.
5. **Backend**: `apps/api/src/routes/{rfp-pipeline,rfp-pipeline-stream,bid-workspace-rfp}.ts`, `apps/worker/src/queues/{rfp-orchestrator,rfp-requirement-extract,rfp-story-match,rfp-section-draft,rfp-compliance-fill,rfp-embed-reference,rfp-embed-requirement,rfp-legal-scan,rfp-proposal-compile,rfp-qa-review}.ts`.
6. **Database**: `RfpOrchestration`, `RfpCrewLayout`, `Requirement`, `RequirementReferenceMatch`, `ReferenceEmbedding`, `RequirementEmbedding` (`vector(1024)`), `AiInvocation`.
7. **APIs**: `POST /api/v1/opportunities/:opportunityId/rfp/upload`, `GET /api/v1/bid-workspaces/:workspaceId/rfp/:orchestrationId/stream` (SSE), `POST /api/v1/bid-workspaces/:workspaceId/matrix/:rowId/rfp-autofill`, `POST /api/v1/bid-workspaces/:workspaceId/rfp/:orchestrationId/approve-drafting`, `POST /api/v1/proposals/:proposalId/rfp-approve`.
8. **Integrations**: Dust 5 review agents (`DUST_RFP_REVIEW_*_AGENT_ID`), Multi-LLM router (`RFP_LLM_PROVIDER` / NVIDIA NIM / Anthropic / OpenAI / Kimi / Gemma), `pgvector`.
9. **Permissions**: `documents:read`/`write`, `proposals:write`; `/admin/rfp` requires `RequireAdmin`.
10. **Behavior**: Uses TOCTOU-safe conditional `updateMany` inside `$transaction` for approval gates + reaper queue for stalled orchestrations. **Infra hazard**: `apps/web/nginx.conf` 30s `proxy_read_timeout` drops long SSE streams behind Nginx.
11. **Dependencies**: `pgvector/pgvector:pg16`, BullMQ, Redis, `@bidstack/shared` (`queue-config.rfp.ts`, `rfp-crew.ts`).
12. **Criticality**: **Critical**.
13. **Tests**: `apps/worker/src/queues/__tests__/{rfp-orchestrator,rfp-requirement-extract-gates,rfp-story-match,rfp-embed-reference,rfp-review-crew,rfp-job-schemas,prompt-safety}.test.ts`, `apps/api/src/routes/rfp-pipeline.test.ts`. Gap: `rfp-pipeline-stream.ts` and `RfpPipelinePage`/`AdminRfpPage` lack unit tests.

### F25 — Bid Workspace, Compliance Matrix & Propose-Only `BidFact` Ledger (`Shipped`)
1. **Feature**: Dedicated bid workspace with versioned `BidDocument`s, `SourceChunk`s, `Requirement` extraction, `ComplianceMatrixRow` table (`nuqs`), `ReviewIssue`s, `ApprovalGate`s, `SubmissionPackage`s, and the immutable **Propose-Only `BidFact` Evidence Ledger** (ADR-0003) where agents propose answers with re-verified document citations and only named humans can `accept` or `dismiss` them into `ComplianceMatrixRow.answerDraft`.
2. **Purpose**: Enforce EU AI Act / enterprise governance so AI never silently overwrites official tender compliance answers.
3. **User**: Bid Manager, Presales, Legal/QA Reviewers.
4. **Frontend**: `components/rfp/` (compliance strip, proposed-answers strip, `compliance-matrix-search-params.ts`), `pages/ProposalDetailPage.tsx`.
5. **Backend**: `apps/api/src/routes/{bid-workspace,bid-workspace-requirements,bid-workspace-rfp,bid-facts}.ts`, `apps/worker/src/queues/rfp-compliance-fill.ts`, `apps/worker/src/agent/{facts,retrieval,evidence}.ts`.
6. **Database**: `BidOpportunity`, `BidDocument`, `DocumentVersion`, `SourceChunk`, `Requirement`, `ComplianceMatrixRow`, `ReviewIssue`, `ApprovalGate`, `SubmissionPackage`, `BidFact`, `BidFactCitation`, `BidFactDecision`, `AiInvocation`.
7. **APIs**: `GET/POST/PATCH /api/v1/bid-workspaces/*`, `GET /api/v1/bid-facts?subjectType=&subjectId=`, `POST /api/v1/bid-facts/:id/decide`.
8. **Integrations**: Active LLM + vector retrieval; EU AI Act `AiInvocation` audit sink (`ai-audit-retention` daily purge worker).
9. **Permissions**: `documents:read`/`write`, `proposals:read`/`write`.
10. **Behavior**: Feature-flagged via `RFP_PROPOSE_FACTS` (undocumented in `.env.example`). Conditional `updateMany` inside `$transaction` prevents race conditions when two reviewers decide the same `BidFact`; `logAiInvocation` fires post-commit so audit outage never blocks human decisions.
11. **Dependencies**: `@bidstack/db`, `nuqs`, `table-kit`.
12. **Criticality**: **Critical**.
13. **Tests**: `apps/worker/src/agent/{facts,facts.contract,retrieval,evidence}.test.ts`, `apps/api/src/routes/bid-facts.test.ts`, `components/rfp/__tests__/ComplianceMatrix.test.tsx`, `apps/web/e2e/compliance-strip.spec.ts`. Gap: `bid-workspace-requirements.ts` and `bid-workspace-rfp.ts` lack dedicated unit tests.

### F26 — Proposals Composer & Sections Management (`Shipped`)
1. **Feature**: Proposal workspace (`/proposals` dense `table-kit` + `nuqs` filters + URL `<Sheet>` preview, and `/proposals/:id` full composer) with multi-section rich-text editing, AI section drafting, approval status, and admin proposal analytics.
2. **Purpose**: Author, review, and finalize client proposals grounded in opportunity intel and references.
3. **User**: Presales, Sales, Bid Manager, External Partner (read-only), Admin.
4. **Frontend**: `pages/ProposalsPage.tsx`, `pages/ProposalDetailPage.tsx`, `pages/proposalsPage/proposals-columns.tsx`, `components/editor/*`.
5. **Backend**: `apps/api/src/routes/proposals.ts`, `proposals.helpers.ts`.
6. **Database**: `Proposal`, `ProposalSection`, `MemosTrace`.
7. **APIs**: `GET/POST/PATCH/DELETE /api/v1/proposals*`, `GET /api/v1/proposals/admin/analytics`, `PATCH /api/v1/proposals/:id/sections/:sectionId`, `POST /api/v1/proposals/:id/draft`.
8. **Integrations**: Dust / Active LLM drafting, MCP Server (`proposal.draft`), MemOS, Yjs collaborative editor.
9. **Permissions**: `proposals:read`, `proposals:write`; `/proposals/admin/analytics` requires `admin`.
10. **Behavior**: Only list page currently using `?record=<id>` slide-over `<Sheet>`.
11. **Dependencies**: `@tiptap/*`, `table-kit`, `nuqs`, `@bidstack/memos`.
12. **Criticality**: **Critical**.
13. **Tests**: `pages/ProposalDetailPage.test.tsx`, `apps/mcp-server/src/tools/proposal-draft.test.ts`, `apps/api/src/routes/proposals.test.ts`. Gap: `ProposalsPage.tsx` lacks unit test.

### F27 — Project References Library & Spotlight Ref (`Stub / Heuristic`)
1. **Feature**: Curated library of past client case studies (`/references` with dense `table-kit` + `nuqs` filters, usage tracking, vector embeddings for RFP story-matching) plus `ProjectReference` ("Spotlight Ref") validation endpoint on accounts.
2. **Purpose**: Reuse proven delivery credentials in new bids and ground RFP responses in verified customer proofs.
3. **User**: Presales, Sales, Bid Manager, Marketing.
4. **Frontend**: `pages/ReferencesPage.tsx` (`/references`), `pages/referencesPage/{NewReferenceDialog,reference-columns}.tsx`, `hooks/{useReferences,useProjectReferences}.ts`.
5. **Backend**: `apps/api/src/routes/references.ts`, `routes/project-references.ts`, `services/project-reference.service.ts`, `apps/worker/src/queues/rfp-embed-reference.ts`.
6. **Database**: `Reference`, `ReferenceEmbedding`, `ProjectReference`.
7. **APIs**: `GET/POST/PATCH/DELETE /api/v1/references*`, `POST /api/v1/references/:id/use`, `GET /api/v1/project-references`, `PATCH /api/v1/project-references/:id/validate`.
8. **Integrations**: MCP Server (`spotlight_ref`), `pgvector` embeddings.
9. **Permissions**: `accounts:write` (plugin `preHandler` on `references.ts` and `project-references.ts`).
10. **Behavior**: `Reference` library is fully shipped; however **Spotlight Ref ingestion (`project-reference.service.ts`) is a documented STUB** (`TODO(Spotlight Ref)`) — read & validate only, no ingestion endpoint exists yet.
11. **Dependencies**: `@bidstack/db`, `table-kit`, `nuqs`.
12. **Criticality**: **High**.
13. **Tests**: `pages/ReferencesPage.test.tsx`, `apps/mcp-server/src/lib/reference-search.test.ts`, `apps/api/src/routes/references.test.ts`. Gap: `project-references.ts` lacks unit tests.

### F28 — Competitor Radar & Automated Competitor Research (`Shipped`)
1. **Feature**: Competitor profiles, battlecards, and per-opportunity competitor insights enriched asynchronously by a BullMQ research worker with SSRF-protected web fetching.
2. **Purpose**: Arm bid teams with counter-positioning and win-theme intel against rival bidders.
3. **User**: Presales, Sales, Manager.
4. **Frontend**: Competitor cards inside `pages/OpportunityDetailPage.tsx` / `opportunityDetail/IntelCards.tsx`.
5. **Backend**: `apps/api/src/routes/competitors.ts`, `apps/worker/src/queues/competitor-research.ts`, `apps/worker/src/lib/safe-research-fetch.ts`.
6. **Database**: `CompetitorProfile`, `CompetitorInsight`.
7. **APIs**: `GET/POST/PATCH/DELETE /api/v1/competitors*`, `POST /api/v1/competitors/:id/research`.
8. **Integrations**: Open web via `safe-research-fetch.ts` (SSRF guard) + active LLM.
9. **Permissions**: Authenticated org member / `opportunities:write`.
10. **Behavior**: Enqueues async web-research job and stores structured SWOT/battlecard insights linked to opportunity.
11. **Dependencies**: `@bidstack/shared` (`competitor-intel`), BullMQ.
12. **Criticality**: **High**.
13. **Tests**: `apps/worker/src/lib/safe-research-fetch.test.ts`. Gap: `apps/api/src/routes/competitors.ts` has no unit test.

### F29 — Win/Loss Review & Org-Wide Loss Pattern Flagging (`Shipped`)
1. **Feature**: Post-mortem win/loss reason capture per closed opportunity (`/win-loss`) with indexed org-wide aggregation flagging the dominant loss driver.
2. **Purpose**: Drive continuous commercial improvement from empirical closed-deal post-mortems.
3. **User**: Sales, Presales, Manager, Executive.
4. **Frontend**: `pages/WinLossPage.tsx` (`/win-loss`), `pages/winLoss/WinLossRecentTable.tsx`, `hooks/useWinLoss.ts`.
5. **Backend**: `apps/api/src/routes/win-loss.ts`.
6. **Database**: `WinLossRecord`.
7. **APIs**: `GET /api/v1/win-loss/patterns`, `GET /api/v1/win-loss/analysis`, `GET/PUT /api/v1/win-loss/:opportunityId`.
8. **Integrations**: Feature flag `WIN_LOSS_DATA_AVAILABLE` (`/config/features`).
9. **Permissions**: `opportunities:read`, `opportunities:write`.
10. **Behavior**: Upserts one `WinLossRecord` per closed opportunity; aggregates reasons across org and surfaces dominant pattern banner.
11. **Dependencies**: `@bidstack/db`.
12. **Criticality**: **High**.
13. **Tests**: `pages/WinLossPage.test.tsx`, `apps/api/src/routes/win-loss.test.ts`.

### F30 — Sales Toolkits Store, 360Learning LMS & SharePoint Import (`Shipped`)
1. **Feature**: Dual-source enablement hub (`/sales-toolkits`) combining live/fallback industry-tagged courses from Mantu Academy (360Learning LMS) and an internal `SalesToolkit` asset store with SharePoint document-library import.
2. **Purpose**: Surface relevant pitch decks, playbooks, and training courses directly by target industry.
3. **User**: Sales, Presales, SDR, Admin.
4. **Frontend**: `pages/SalesToolkitsPage.tsx` (`/sales-toolkits`), `pages/salesToolkits/ToolkitStoreSection.tsx`, `hooks/{useSalesToolkits,useSalesToolkitStore}.ts`.
5. **Backend**: `apps/api/src/routes/sales-toolkits.ts`, `lib/lms-360learning.ts`.
6. **Database**: `SalesToolkit`.
7. **APIs**: `GET /api/v1/sales-toolkits`, `GET/POST/PATCH/DELETE /api/v1/sales-toolkits/store*`, `POST /api/v1/sales-toolkits/store/import-sharepoint`.
8. **Integrations**: 360Learning (`LMS_360L_ENABLED`, hardcoded fallback `mantuacademy.360learning.com`), Microsoft SharePoint (`SHAREPOINT_*` — undocumented in `.env.example`), MCP Server (`sales_toolkits_list`).
9. **Permissions**: `documents:read`, `documents:write`.
10. **Behavior**: Falls back gracefully when LMS is disabled; throws 502 if LMS enabled and unreachable.
11. **Dependencies**: `@bidstack/db`.
12. **Criticality**: **Medium**.
13. **Tests**: Gap: Both `apps/api/src/routes/sales-toolkits.ts` and `SalesToolkitsPage.tsx` lack unit tests.

### F31 — Sector / Vertical Presence View & FTE Volumetrics (`Shipped`)
1. **Feature**: Industry-sector overview (`/sector-view`) aggregating company presence, active opportunities, and consultant/FTE volumetrics by vertical.
2. **Purpose**: Visualize Mantu's commercial strength per industry vertical globally.
3. **User**: Executive, Manager, Sales, Presales.
4. **Frontend**: `pages/SectorViewPage.tsx` (`/sector-view`), `hooks/useSectorView.ts`.
5. **Backend**: `apps/api/src/routes/sector-view.ts`.
6. **Database**: `Company`, `Opportunity`, `KamConsultant`.
7. **APIs**: `GET /api/v1/sector-view`.
8. **Integrations**: None (blocked on clean global consultant/offer data per `demo-feedback-status.md` §2).
9. **Permissions**: Authenticated org member (M7 scoped).
10. **Behavior**: Rolls up industry metrics per org. Note: `demo-feedback-status.md` notes consultant data quality outside France is ~50% incomplete.
11. **Dependencies**: `@bidstack/db`.
12. **Criticality**: **Medium**.
13. **Tests**: `pages/SectorViewPage.test.tsx`. Gap: `apps/api/src/routes/sector-view.ts` lacks unit test.

### F32 — Cross-Sell Whitespace Matrix & Actions (`Shipped`)
1. **Feature**: Account × Offer/Practice cross-sell opportunity tracker (`/cross-sell`) logging whitespace actions across Mantu brands/solutions.
2. **Purpose**: Systematically identify and track expansion plays into existing accounts.
3. **User**: KAM, Sales, Manager, Executive.
4. **Frontend**: `pages/CrossSellPage.tsx` (`/cross-sell`), `hooks/useCrossSell.ts` (or inline query).
5. **Backend**: `apps/api/src/routes/cross-sell.ts`.
6. **Database**: `CrossSellAction`, `AccountSolution`, `AccountProduct`.
7. **APIs**: `GET/POST/PATCH/DELETE /api/v1/cross-sell-actions*`.
8. **Integrations**: None.
9. **Permissions**: `accounts:read`/`write` / `opportunities:write`.
10. **Behavior**: Tracks proposed/in-progress/converted cross-sell plays per account.
11. **Dependencies**: `@bidstack/db`.
12. **Criticality**: **Medium**.
13. **Tests**: `pages/CrossSellPage.test.tsx`, `apps/api/src/routes/cross-sell.test.ts`, `apps/web/e2e/cross-sell.spec.ts`.

### F33 — Contract Agreements, MSA Rate-Card Extraction & Governance Comitology (`Shipped`)
1. **Feature**: Master Service Agreement (MSA) / framework contract tracker (`ContractAgreement`: countries covered, global rebate in bps, rate-card lines, next rate-review date) with OCR→LLM contract document extraction and review/approval flow, paired with account `GovernanceMeeting` & `GovernanceAction` comitology tracking.
2. **Purpose**: Centralize commercial terms, rate cards, renewal dates, and executive QBR/steering-committee actions on each account cockpit.
3. **User**: KAM, Sales, Legal, Finance, Presales.
4. **Frontend**: `components/account-intel/ContractAgreementsCard.tsx` (880 LOC), `hooks/useGovernance.ts`, Account Cockpit panels.
5. **Backend**: `apps/api/src/routes/contract-agreements.ts` (743 LOC), `routes/governance.ts`, `apps/worker/src/lib/contract-extract-{fields,llm}.ts`.
6. **Database**: `ContractAgreement`, `DocumentExtraction`, `GovernanceMeeting`, `GovernanceAction`.
7. **APIs**: `GET/POST/PATCH/DELETE /api/v1/contract-agreements*`, `POST /api/v1/contract-agreements/extract`, `GET /api/v1/contract-agreements/extractions/:id`, `POST /api/v1/contract-agreements/extractions/:id/approve`, `GET/POST/PATCH/DELETE /api/v1/governance-meetings*`, `POST/PATCH /api/v1/governance-meetings/:id/actions*`.
8. **Integrations**: Active org LLM + OCR pipeline + S3/local document hosting.
9. **Permissions**: `accounts:write` / `documents:write`.
10. **Behavior**: Uploads MSA PDF → extracts rate cards & rebate terms → human approves to prefill `ContractAgreement` linked back to source document.
11. **Dependencies**: `@bidstack/db`, BullMQ, OCR binaries.
12. **Criticality**: **High**.
13. **Tests**: `apps/worker/src/lib/contract-extract-{fields,llm}.test.ts`, `apps/api/src/routes/contract-agreements.test.ts`, `apps/api/src/routes/governance.test.ts`.

---

## Domain 4: Key Account Management (KAM) & External Intelligence

### F34 — KAM Cockpit: Accounts, Initiatives, Consultants, Tasks & Reports (`Shipped`)
1. **Feature**: Dedicated Key Account Management workspace (`/kam`) designating Key Accounts (`Company.kamStatus != 'identified'`), tracking multi-quarter `KamInitiative`s with state transitions, assigned `KamConsultant`s, initiative tasks/account todos, and 4 operational reports (account summary, owner rollup, portfolio rollup, stale initiative detection).
2. **Purpose**: Structure strategic account development plans beyond single deal opportunities.
3. **User**: KAM, Account Executive, Manager, Executive.
4. **Frontend**: `pages/kam/KamAccountPage.tsx` (`/kam`), `pages/kam/{kamAccountControls,kamPanels}.tsx`, `hooks/{useKam,useKamAccounts}.ts`.
5. **Backend**: `apps/api/src/routes/{kam-accounts,kam-initiatives,kam-tasks,kam-reports,kam-access}.ts`, `apps/worker/src/queues/task-kam-alerts.ts`.
6. **Database**: `Company` (`kamStatus`), `KamConsultant` (PII-encrypted `email`), `KamInitiative`, `Task`.
7. **APIs**: `GET /api/v1/kam/accounts{,/candidates}`, `PATCH /api/v1/kam/accounts/:companyId`, `GET/POST/PATCH/DELETE /api/v1/kam/initiatives*`, `POST /api/v1/kam/initiatives/:id/transition`, `GET/POST/PATCH/DELETE /api/v1/kam/{initiatives/:initiativeId/tasks,tasks/:id,accounts/:companyId/todos}`, `GET /api/v1/kam/reports/{account/:companyId,owners,rollup,stale}`.
8. **Integrations**: MCP Server (`kam_list_accounts`, `kam_list_initiatives`, `kam_update_task_status`, `kam_get_kpis`).
9. **Permissions**: `kam:read`, `kam:write`; strict cross-account visibility guard (`kam-access.ts` B3/B4 IDOR protection).
10. **Behavior**: Designation stamps `keyAccountSince` write-once; repeatable worker fires staleness nudges on neglected initiatives.
11. **Dependencies**: `@bidstack/db`, PII middleware.
12. **Criticality**: **High**.
13. **Tests**: `apps/api/src/routes/kam-{accounts,initiatives,tasks,reports}.test.ts`, `apps/mcp-server/src/tools/kam-tools.test.ts`, `apps/web/e2e/flows/kam-journey.spec.ts`.

### F35 — KAM Sessions, Transcript Drafts, ABC OM Handoffs & Prospections (`Shipped`)
1. **Feature**: Meeting session capture (`KamSession` + transcript pull), AI-proposed `KamSessionDraft`s requiring human approve/reject, structured `KamHandoff` export to Mantu's ABC Opportunity Management (JSON export preview + OM reference confirmation), and `KamProspection` import/logging.
2. **Purpose**: Bridge meeting transcripts and KAM discovery directly into formal opportunity handoffs without unreviewed AI writes.
3. **User**: KAM, Sales, Manager.
4. **Frontend**: `pages/kam/{KamAccountPage,kamPanels}.tsx`, `hooks/useKam.ts`.
5. **Backend**: `apps/api/src/routes/{kam-sessions,kam-drafts,kam-handoffs,kam-prospections}.ts`.
6. **Database**: `KamSession` (transcript stored plaintext outside `PII_MAP`), `KamSessionDraft`, `KamHandoff`, `KamProspection`.
7. **APIs**: `GET/POST/PATCH/DELETE /api/v1/kam/sessions*`, `POST /api/v1/kam/sessions/:id/pull-transcript`, `GET/POST/PATCH /api/v1/kam/{sessions/:sessionId/drafts,drafts/:id}`, `POST /api/v1/kam/drafts/:id/{approve,reject}`, `GET/POST /api/v1/kam/handoffs*` (`export`, `confirm`), `GET/POST /api/v1/kam/prospections{,/import}`.
8. **Integrations**: Dust KAM agent via isolated MCP `kam` scope (`kam_ingest_transcript`, `kam_propose_session_draft`, `kam_read_prospections`, `kam_log_prospection`); manual JSON export to ABC OM (live ABC API connector does not exist yet).
9. **Permissions**: `kam:read`, `kam:write`; MCP `kam` scope.
10. **Behavior**: Handoff confirmation requires an ABC OM reference ID (`GAP_AUDIT` 2026-06-29 fix). **Privacy gap**: `KamSession` transcripts remain plaintext at rest.
11. **Dependencies**: `@bidstack/db`.
12. **Criticality**: **High**.
13. **Tests**: `apps/api/src/routes/kam-{drafts,handoffs}.test.ts`, `apps/web/e2e/flows/kam-journey.spec.ts`. Gap: `kam-sessions.ts` and `kam-prospections.ts` lack unit tests.

### F36 — Open-Web Signals, Sillage Buying Intent & InfoSearch Leads (`Stub / Heuristic`)
1. **Feature**: External account intelligence feeds: open-web Google News & Wikidata enrichment, `POST /api/v1/sillage/account-signals` (buying-intent signals via MCP/REST), and `GET /api/v1/infosearch/leads` (lead intel + usage-logging webhook).
2. **Purpose**: Surface external buying triggers, news, and contact lists inside Account Cockpits with explicit "External" trust labels.
3. **User**: Sales, Presales, KAM.
4. **Frontend**: `hooks/{useOpenDataSignals}.ts`, Account Cockpit News/Signals & InfoSearch cards. (**Sillage has 0 frontend callers**.)
5. **Backend**: `apps/api/src/routes/{crm/connectors,sillage-signals,infosearch}.ts`, `providers/{open-data-connectors,sillage-signals}.ts`, `lib/infosearch-client.ts`.
6. **Database**: Cached/enrichment metadata on `CompanyEnrichment`.
7. **APIs**: `GET /api/v1/crm/open-data/signals`, `GET /api/v1/crm/connectors`, `POST /api/v1/sillage/account-signals`, `GET /api/v1/infosearch/leads`.
8. **Integrations**: Google News RSS, Wikidata/Wikipedia, Sillage (placeholder), InfoSearch MCP (`INFOSEARCH_ENABLED`).
9. **Permissions**: `accounts:read` (InfoSearch), `activities:read` (Sillage).
10. **Behavior**: **Stub/Fail-open**: Sillage client is a documented placeholder (`env.ts:206`) returning `{ signals: [], source: null }` and has no web UI; InfoSearch returns illustrative sample data (`preview: true`) when unconfigured (`TODO(InfoSearch)`).
11. **Dependencies**: Native `fetch`, `@bidstack/shared`.
12. **Criticality**: **Medium**.
13. **Tests**: `apps/api/src/routes/sillage-signals.test.ts`. Gap: `infosearch.ts` lacks unit tests.

---

## Domain 5: Analytics, Reporting, Workload & Forecasting

### F37 — Custom Analytics Dashboards, Report Builder & Scheduled Reports (`Shipped`)
1. **Feature**: Multi-widget analytics dashboards (`/analytics`, `/dashboards`), visual query report builder (`/reports/new`, `/reports/:id/edit`, `/reports/list`) supporting custom entities/filters/measures/group-bys and 10 chart types, plus BullMQ repeatable `scheduled-reports` delivery.
2. **Purpose**: Self-service BI reporting and executive dashboards without engineering SQL requests.
3. **User**: Manager, Executive, Sales, Presales, Admin.
4. **Frontend**: `pages/{AnalyticsDashboardPage,DashboardsListPage,ReportsListPage,ReportBuilderPage}.tsx`, `components/charts/*`, `components/reports/*`, `components/widgets/*`, `hooks/useReports.ts`, `lib/reportQuery.ts`.
5. **Backend**: `apps/api/src/routes/{analytics-reports,analytics-dashboards}.ts`, `apps/worker/src/queues/scheduled-reports.ts`.
6. **Database**: `AnalyticsReport`, `AnalyticsReportRun`, `AnalyticsDashboard`, `AnalyticsDashboardWidget`.
7. **APIs**: `GET/POST/PATCH/DELETE /api/v1/analytics/reports*`, `POST /api/v1/analytics/reports/:id/run`, `GET /api/v1/analytics/meta`, `GET/POST/PATCH/DELETE /api/v1/analytics/dashboards*` + widget CRUD.
8. **Integrations**: Resend email delivery for scheduled runs.
9. **Permissions**: `reports:read`, `reports:write`.
10. **Behavior**: Parameterized query execution over allowed entities/fields. **Known UX gaps** (`GAP_AUDIT_2026-06-28.md` §4): report schedule UI is display-only, and report "Run" button has half-wired result surfacing in some flows.
11. **Dependencies**: `recharts` (transitively pulls `@reduxjs/toolkit`, `react-redux`, `immer`, `d3@3`), BullMQ.
12. **Criticality**: **High**.
13. **Tests**: `lib/reportQuery.test.ts`, `apps/api/src/routes/analytics-{reports,dashboards}.test.ts`, `apps/web/e2e/flows/analytics.spec.ts`. Gap: None of the 4 Analytics/Report pages have unit tests.

### F38 — Legacy Canned CRM Reports (`/reports/*`) (`Shipped`)
1. **Feature**: Four static aggregate endpoints (`/reports/pipeline`, `/reports/leads`, `/reports/service-desk`, `/reports/tasks`). Frontend `/reports` now redirects to `/analytics`.
2. **Purpose**: Fast canned KPI feeds consumed by dashboard widgets and legacy API clients.
3. **User**: All authenticated roles with `reports:read`.
4. **Frontend**: `hooks/usePipelineReport.ts` (consumed by Org Dashboard); `/reports` redirects to `/analytics`.
5. **Backend**: `apps/api/src/routes/reports.ts`.
6. **Database**: `Opportunity`, `Lead`, `ServiceCase`, `Task`.
7. **APIs**: `GET /api/v1/reports/{pipeline,leads,service-desk,tasks}`.
8. **Integrations**: None.
9. **Permissions**: Plugin `preHandler`: `reports:read`.
10. **Behavior**: Fastify radix tree resolves static `/reports/{pipeline,...}` ahead of UUID-validated `/reports/:id`. Overlaps conceptually with F37.
11. **Dependencies**: `@bidstack/db`.
12. **Criticality**: **Low**.
13. **Tests**: `apps/api/src/routes/reports.test.ts`.

### F39 — Team Workload & Owner Capacity Drilldown (`Shipped`)
1. **Feature**: Per-owner capacity matrix (`/workload`) aggregating open bids, total pipeline value, and open/overdue tasks with drilldown panel (`OwnerDrilldown`).
2. **Purpose**: Prevent presales and bid-manager burnout by surfacing overloaded team members.
3. **User**: Manager, Presales Lead, Executive, Admin.
4. **Frontend**: `pages/WorkloadPage.tsx` (`/workload`), `pages/workload/{WorkloadTable,OwnerDrilldown}.tsx`, `hooks/useWorkload.ts`.
5. **Backend**: `apps/api/src/routes/analytics-workload.ts`.
6. **Database**: `User`, `Opportunity`, `Task`.
7. **APIs**: `GET /api/v1/analytics/workload`.
8. **Integrations**: None.
9. **Permissions**: `reports:read`.
10. **Behavior**: Computes per-owner active bid count, weighted value, and overdue tasks; drilldown opens owner's active items.
11. **Dependencies**: `@bidstack/db`.
12. **Criticality**: **Medium**.
13. **Tests**: `pages/WorkloadPage.test.tsx`, `apps/api/src/routes/analytics-workload.test.ts`.

### F40 — Sales Forecasts & Pipeline Projections (`Shipped`)
1. **Feature**: Period-based revenue forecast management (`/forecasts`) with quota tracking, historical chart, and weighted pipeline projection engine.
2. **Purpose**: Track team revenue targets against weighted open pipeline and closed-won bookings.
3. **User**: Sales Manager, Executive, Sales, Admin.
4. **Frontend**: `pages/ForecastsPage.tsx` (`/forecasts`), `pages/forecasts/{ForecastChart,ForecastList,ForecastProjection,NewForecastDialog}.tsx`, `hooks/useForecasts.ts`.
5. **Backend**: `apps/api/src/routes/territories-forecast.ts`, `routes/forecasts-projection.ts`, `routes/forecasts-projection.helpers.ts`.
6. **Database**: `Forecast`, `Opportunity`.
7. **APIs**: `GET/POST/DELETE /api/v1/forecasts*`, `GET /api/v1/forecasts/projection`.
8. **Integrations**: None.
9. **Permissions**: `territories:read`, `territories:write`.
10. **Behavior**: Computes weighted commit/best-case/pipeline projections using `valueMicros` × `probability`.
11. **Dependencies**: `@bidstack/db`, Recharts.
12. **Criticality**: **Medium**.
13. **Tests**: `apps/api/src/routes/forecasts-projection.test.ts`. Gap: `ForecastsPage.tsx` and `territories-forecast.ts` lack unit tests.

---

## Domain 6: AI Assistant, Multi-Agent Crews, Predictive ML & SERUM Control Plane

### F41 — AI Assistant & Multi-LLM Provider Credentials (`Stub / Heuristic`)
1. **Feature**: Contextual AI copilot supporting 6 actions (`email-draft`, `sentiment`, `meeting-prep`, `enrich`, `account-intel`, `bid-defense`) with per-org daily micro cost caps in Redis, prompt templates (`AiPromptTemplate`), feedback thumbs (`AiAssistantFeedback`), and per-org active LLM provider switching (Anthropic, OpenAI, NVIDIA NIM, Moonshot Kimi, Google Gemma).
2. **Purpose**: Embed vendor-independent generative AI directly into sales & presales workflows with cost guardrails.
3. **User**: Sales, Presales, Manager; Admin for provider credentials.
4. **Frontend**: `components/ai/*`, `components/settings/DataSourceCredentialsCard.tsx`. (**Note**: `pages/integrations/AgentProviderCredentialsCard.tsx` (660 LOC) is **orphaned dead code** with 0 imports.)
5. **Backend**: `apps/api/src/routes/ai-assistant.ts`, `routes/agent-provider-credentials.routes.ts`, `services/ai-assistant.{service,helpers,context,email.service,deals.service,contacts.service}.ts`.
6. **Database**: `AiAssistantSession`, `AiAssistantFeedback`, `AiPromptTemplate`, `IntegrationConfig`.
7. **APIs**: `POST /api/v1/ai-assistant/:action`, `GET /api/v1/ai-assistant/sessions`, `POST /api/v1/ai-assistant/feedback`, `GET/PUT/DELETE/POST /api/v1/integrations/agent-providers/*`.
8. **Integrations**: Dust, Anthropic Claude, OpenAI, NVIDIA NIM, Moonshot Kimi, Google Gemma.
9. **Permissions**: Authenticated org member; provider credentials require `admin` / `integrations:read`.
10. **Behavior**: Checks Redis daily cost cap (`DEFAULT_DAILY_CAP_MICROS`) before invoking LLM; **falls back to deterministic heuristic stubs** (`ai-assistant.{email,deals,contacts}.service.ts`) when Dust/LLM credentials are absent.
11. **Dependencies**: `@bidstack/dust-client`, `@bidstack/shared` (`llm/`), Redis.
12. **Criticality**: **Medium**.
13. **Tests**: `apps/worker/src/lib/{llm-provider,org-llm}.test.ts`, `apps/web/e2e/flows/ai-assistant.spec.ts`. Gap: `ai-assistant.ts` and `agent-provider-credentials.routes.ts` lack API unit tests.

### F42 — Multi-Agent Crews & Agent Studio (`Feature-Flagged`)
1. **Feature**: CrewAI-style multi-agent orchestration studio (`/agent-studio`, `/agents`) defining `CrewAgent`s, multi-step `Crew`s, `CrewTask`s, standard crew seeding, and BullMQ async `CrewRun` execution with cancel/retry and stale-run reaper.
2. **Purpose**: Allow presales/ops teams to compose and run reusable multi-agent research and drafting workflows.
3. **User**: Members (view/run — note authZ now requires `agents:write` + human actor for run/cancel/retry); Admins (authoring).
4. **Frontend**: `pages/AgentStudioPage.tsx` (`/agent-studio`, `/agents`), `pages/agentStudio/*`, `components/agent/*`, `hooks/agent/*`. Nav hidden unless `OrgSettings.appModules.agentStudioEnabled=true`.
5. **Backend**: `apps/api/src/routes/{crew-agents,crews}.ts` (762 LOC), `apps/worker/src/queues/crew-run.ts`, `apps/worker/src/crew/{engine,dust-executor}.ts`.
6. **Database**: `CrewAgent`, `Crew`, `CrewTask`, `CrewRun`.
7. **APIs**: `GET/POST/PATCH/DELETE /api/v1/crew-agents*`, `GET/POST/PATCH/DELETE /api/v1/crews*`, `POST /api/v1/crews/seed-standard`, `POST /api/v1/crews/:id/run`, `POST /api/v1/crew-runs/:id/{cancel,retry}`, `GET /api/v1/crew-runs{,/:id}`.
8. **Integrations**: Dust Agents, Active org LLM.
9. **Permissions**: `agents:read`, `agents:write` + `requireHumanActor` (hardened 2026-06-28 to block read-only roles & API keys from triggering compute).
10. **Behavior**: Sequentially/hierarchically executes `CrewTask`s in `apps/worker`; reaper fails hung runs.
11. **Dependencies**: BullMQ, `@bidstack/dust-client`.
12. **Criticality**: **Medium**.
13. **Tests**: `pages/AgentStudioPage.test.tsx`, `apps/worker/src/crew/{engine,dust-executor}.test.ts`, `apps/api/src/routes/crews.test.ts`. Gap: `crew-agents.ts` lacks unit test.

### F43 — Predictive ML Lead & Deal Scoring (`Shipped`)
1. **Feature**: Per-org machine-learning scoring for leads and opportunities with admin model registry (`/admin/predictive`), manual/scheduled retraining (`predictive-retrain` worker), and score explanations.
2. **Purpose**: Prioritize high-conversion leads and forecast deal win probability objectively from historical CRM outcomes.
3. **User**: Admin (model registry & retraining), Sales/Presales/Manager (score badges).
4. **Frontend**: `pages/PredictiveAdminPage.tsx` (`/admin/predictive`), `hooks/usePredictiveScore.ts`.
5. **Backend**: `apps/api/src/routes/{predictive,predictive-scoring}.ts`, `apps/api/src/services/scoring/trainer.ts`, `apps/worker/src/queues/predictive-retrain.ts`, `apps/worker/src/services/scoring/trainer*.ts`.
6. **Database**: `PredictiveModel`, `PredictiveScore`.
7. **APIs**: `GET /api/v1/leads/:id/score`, `GET /api/v1/opportunities/:id/score`, `GET/POST /api/v1/predictive/scores`, `POST /api/v1/admin/predictive/retrain`, `GET /api/v1/admin/predictive/models`.
8. **Integrations**: Optional Python XGBoost sidecar; defaults to pure-JS logistic regression (`simple-statistics`) when Python sidecar is unavailable.
9. **Permissions**: `settings:read`/`write` (admin models/retrain), `reports:write` (`predictive.ts`).
10. **Behavior**: Trains org-isolated model weights from historical won/lost records; stores versioned model artifacts in `PredictiveModel`.
11. **Dependencies**: `simple-statistics`, `python3` (optional), BullMQ.
12. **Criticality**: **Medium**.
13. **Tests**: `apps/api/src/routes/predictive-scoring.test.ts`. Gap: `PredictiveAdminPage.tsx` and worker `predictive-retrain` lack comprehensive tests.

### F44 — SERUM AI Governance Control Plane & Mission Control (`Feature-Flagged`)
1. **Feature**: Enterprise AI runtime governance control plane (`/serum` + Settings → SERUM Control Plane tab) with versioned draft/approval/publish/rollback policies (`SerumConfigVersion`) governing 9 runtime planes: Agents, Tools, Loops, Connectors, Model Router, Dust/MCP Gateway, Retrieval, Prompt Library, and Evals/Quality Gates, plus connector probe evidence (`SerumConnectorConnectionTest`).
2. **Purpose**: Enforce strict enterprise governance, kill-switches, approval workflows, and connector testing before AI agents execute in production.
3. **User**: Admin / AI Governance Officer (`/serum`, Settings tab).
4. **Frontend**: `pages/SerumMissionControlPage.tsx` (`/serum`), `components/settings/SerumControlPlaneSection.tsx` (2,271 LOC), `components/serum/*`, `hooks/{useSerumConfig,useSerumStatus}.ts`. Nav gated by `SERUM_ENABLED` / `OrgSettings.appModules.serumEnabled`.
5. **Backend**: `apps/api/src/routes/serum.ts` (2,260 LOC), `packages/db/src/serum-runtime-policy.ts` (1,577 LOC), `apps/mcp-server/src/serum-policy.ts`.
6. **Database**: `SerumConfigVersion`, `SerumConnectorConnectionTest`, `AiInvocation`.
7. **APIs**: `GET /api/v1/serum/{status,runtime-policy}`, 9 `POST /api/v1/serum/runtime-policy/{agents,tools,loops,connectors,model-router,dust-mcp-gateway,retrieval,prompt-library,evals-quality-gates}/:configKey/check`, `GET/POST /api/v1/serum/configs/:configType/:configKey{,/test,/draft}`, `POST /api/v1/serum/configs/:id/{request-approval,approve,publish,rollback}`.
8. **Integrations**: Enforced inside `erp-integration.ts`, `apps/mcp-server`, and AI/worker pipelines.
9. **Permissions**: `settings:read`/`write` + `admin` role.
10. **Behavior**: Environment-partitioned (`SERUM_CONFIG_ENVIRONMENT`: `dev`|`staging`|`production`). Note: `MISTAKES.md` recorded earlier bugs where default-off SERUM blocked Dust workflows and snapshot lookups hit DB too broadly.
11. **Dependencies**: `@bidstack/db/serum-runtime-policy`, `@bidstack/shared`.
12. **Criticality**: **High** (for AI governance).
13. **Tests**: `packages/db/src/serum-runtime-policy.test.ts`, `apps/mcp-server/src/serum-policy.test.ts`, `apps/api/src/routes/serum.test.ts`. Gap: `SerumMissionControlPage.tsx` and 2,271-LOC `SerumControlPlaneSection.tsx` lack unit tests.

---

## Domain 7: Communications, Calendar, Calls, Messaging & Notifications

### F45 — Calendar Two-Way Sync, Bid Deadlines & Public Booking (`Partial`)
1. **Feature**: Unified calendar (`/calendar`) showing CRM events and bid submission deadlines (`DeadlinesRow`), Google Calendar & Microsoft Graph 2-way incremental sync (`calendar-sync` worker), and Calendly-style public booking pages (`/book/:slug`).
2. **Purpose**: Keep client meetings and tender deadlines synced with rep calendars and eliminate scheduling friction.
3. **User**: All authenticated reps; External prospects (`/book/:slug`).
4. **Frontend**: `pages/CalendarPage.tsx` (`/calendar`), `pages/calendarPage/{CreateEventModal,DeadlinesRow}.tsx`, `pages/PublicBookingPage.tsx` (`/book/:slug`).
5. **Backend**: `apps/api/src/routes/{calendar,calendar-deadlines,bookings,bookings-pages,bookings-public}.ts`, `apps/worker/src/queues/calendar-sync.ts`.
6. **Database**: `CalendarEvent` (`attendees` plaintext outside `PII_MAP`), `BookingPage`, `Booking`, `IntegrationToken`.
7. **APIs**: `GET/POST/PATCH/DELETE /api/v1/calendar/events*`, `GET /api/v1/calendar/deadlines`, `GET/POST/DELETE /api/v1/booking-pages*`, `GET /api/v1/booking-pages/:slug/availability` (public), `POST /api/v1/booking-pages/:slug/book` (public).
8. **Integrations**: Google Calendar API, Microsoft Graph Calendar API + Watch/Webhook renewal.
9. **Permissions**: `opportunities:read` (deadlines); public booking endpoints `config: { public: true }`.
10. **Behavior**: **Verified bugs**: (1) `App.tsx:40` renders `/book/:slug` INSIDE `AppShell` (showing sidebar/topbar to anonymous external visitors!). (2) `GAP_AUDIT` §4 notes calendar events cannot be edited/deleted from the UI.
11. **Dependencies**: `@bidstack/shared` (`calendar/`), BullMQ, AES-256-GCM `token-cipher`.
12. **Criticality**: **Medium**.
13. **Tests**: `apps/worker/src/queues/calendar-sync-{cron,microsoft,push-idempotency}.test.ts`, `apps/web/e2e/flows/calendar-booking.spec.ts`. Gap: `CalendarPage`, `PublicBookingPage`, and `bookings*.ts` lack unit tests.

### F46 — Voice/Video Calls, Recording, Transcription & AI Analysis (`Shipped`)
1. **Feature**: Call logging & intelligence hub (`/calls` + Opportunity Calls tab) capturing Zoom, Microsoft Teams, and Twilio Voice calls via webhooks and processing them through a 4-stage BullMQ pipeline: `call-fetch-recording` → `call-transcribe` → `call-analyze` → `call-update-deal`.
2. **Purpose**: Automatically transcribe discovery/bid calls, extract action items/objections, and update opportunity context.
3. **User**: Sales, Presales, Manager.
4. **Frontend**: `pages/CallsPage.tsx` (`/calls`), `components/calls/*`, Opportunity detail Calls tab.
5. **Backend**: `apps/api/src/routes/{calls,calls.read.routes,calls.write.routes}.ts`, `routes/integrations/calls-webhooks.ts`, `apps/worker/src/queues/calls.ts`, `apps/worker/src/services/calls/*`. *(Note: `apps/api/src/services/calls/analysis.service.ts` is an orphaned duplicate.)*
6. **Database**: `CallSession`, `CallSummary`.
7. **APIs**: `GET/POST/PATCH/DELETE /api/v1/calls*`, `POST /api/v1/calls/:id/reanalyze`, `POST /api/v1/integrations/{zoom/webhook,teams/webhook,twilio-voice/webhook,twilio-voice/twiml/:callSessionId}`.
8. **Integrations**: Zoom Webhooks/API, Microsoft Teams/Graph, Twilio Voice (`TWILIO_VOICE_PHONE_NUMBER`), Whisper/LLM transcription & analysis.
9. **Permissions**: `activities:read`, `activities:write`; provider webhooks public with signature verification.
10. **Behavior**: Signature-verified webhooks enqueue recording fetch and async AI summary generation.
11. **Dependencies**: BullMQ, Redis, S3/local storage.
12. **Criticality**: **Medium**.
13. **Tests**: Gap: Zero unit tests on `calls.{read,write}.routes.ts`, `calls-webhooks.ts`, `CallsPage.tsx`, or `worker/src/queues/calls.ts`.

### F47 — Email OAuth (Gmail / MS Graph), Email Send & Email Templates (`Shipped`)
1. **Feature**: Per-user Gmail and Microsoft Graph Mail OAuth 2.0 connections, provider-agnostic outbound email sending with daily org/user rate caps, Outlook incremental/historical sync + Graph webhook renewal worker, and Mustache-style `EmailTemplate` library (`PLACEHOLDER_CATALOG`).
2. **Purpose**: Send templated client emails from the CRM and sync correspondence automatically.
3. **User**: Sales, Presales, SDR, Admin.
4. **Frontend**: `components/settings/EmailTemplatesSection.tsx`, `hooks/useEmailTemplates.ts`, Integrations OAuth buttons.
5. **Backend**: `apps/api/src/routes/integrations/{gmail,microsoft-mail,microsoft-webhook,email}.ts`, `routes/email-templates.ts`, `routes/microsoft.ts` (**duplicate placeholder!**), `services/microsoft-graph-{auth,subscription}.service.ts`, `lib/email-template-render.ts`, `apps/worker/src/queues/email-sync.ts`. *(Note: `services/microsoft-graph.service.ts` is orphaned dead code.)*
6. **Database**: `IntegrationToken`, `GraphSubscription`, `EmailMessage`, `EmailTemplate`.
7. **APIs**: `GET/DELETE /api/v1/integrations/{gmail,microsoft/mail}/oauth/*`, `GET/POST /api/v1/integrations/microsoft/webhook`, `POST /api/v1/email/send`, `GET /api/v1/email/messages`, `GET /api/v1/integrations/status`, `GET/POST/PATCH/DELETE /api/v1/email-templates*`, `POST /api/v1/email-templates/{render,:id/track-use}`.
8. **Integrations**: Google Gmail API, Microsoft Graph Mail API.
9. **Permissions**: `integrations:write` (send); `settings:read`/`write` (`email-templates.ts` plugin hook).
10. **Behavior**: Redis single-flight OAuth token refresh locking prevents concurrent refresh races across replicas; enforces `OUTBOUND_EMAIL_DAILY_{ORG,USER}_LIMIT`. **Debt**: Legacy `routes/microsoft.ts` placeholder remains mounted alongside real `microsoft-mail.ts`.
11. **Dependencies**: AES-256-GCM token cipher, `fetchWithTimeout`, BullMQ, Redis.
12. **Criticality**: **High**.
13. **Tests**: `apps/web/e2e/flows/gmail-integration.spec.ts`. Gap: `gmail.ts`, `microsoft-mail.ts`, `microsoft-webhook.ts`, `email-templates.ts`, and `microsoft.ts` lack dedicated API unit tests.

### F48 — Email Open Pixel & Click Tracking (`Dead / Unregistered`)
1. **Feature**: Unauthenticated 1×1 transparent GIF open tracker and validated 302 click-redirect proxy (`EmailTrackingPixel`).
2. **Purpose**: Track prospect email opens and link clicks on outbound CRM emails.
3. **User**: External email recipients (trigger), Sales/Presales (view open/click timestamps).
4. **Frontend**: None wired to working endpoints.
5. **Backend**: `apps/api/src/routes/track.ts` (`createTrackRoutes`) — **NEVER IMPORTED OR REGISTERED in `server.ts` or `server.routes.ts`!**
6. **Database**: `EmailTrackingPixel`, `EmailMessage` (`openedAt`, `clickedAt`).
7. **APIs**: Intended `GET /track/email/open/:token` and `GET /track/email/click/:token?url=...` — **currently 404 in runtime**.
8. **Integrations**: External mail clients.
9. **Permissions**: Public (`config: { public: true }`, 24-byte unguessable token; open-redirect check validates token exists in DB before redirecting).
10. **Behavior**: **Completely dead** until `createTrackRoutes` is registered in `server.routes.ts` and an `email-track` worker consumer is wired (no worker consumes `track-open` jobs either).
11. **Dependencies**: `@bidstack/db`, optional BullMQ queue.
12. **Criticality**: **Low**.
13. **Tests**: Gap: Zero tests (`track.ts` untested and unmounted).

### F49 — Twilio SMS Messaging, Opt-In Consent & Spend Caps (`Shipped`)
1. **Feature**: Outbound single/bulk SMS via Twilio, inbound SMS + delivery-status webhooks, per-phone-number opt-in/opt-out consent tracking (`SmsConsent`), and daily org/user volume + micro spend caps.
2. **Purpose**: Engage contacts via SMS with TCPA/GDPR opt-out compliance and cost protection.
3. **User**: Sales, SDR, Admin.
4. **Frontend**: `components/sms/*` (embedded drawer/widget; 2 API call sites in `apps/web/src`).
5. **Backend**: `apps/api/src/routes/integrations/twilio.ts`, `apps/worker/src/queues/sms.ts`.
6. **Database**: `SmsMessage`, `SmsConsent` (both currently store plaintext numbers/bodies outside `PII_MAP`).
7. **APIs**: `POST /api/v1/sms/send`, `GET /api/v1/sms/messages`, `GET /api/v1/sms/consent/:phoneNumber`, `POST /api/v1/integrations/twilio/{webhook/status,webhook/inbound,test}`.
8. **Integrations**: Twilio Programmable Messaging (`TWILIO_ACCOUNT_SID`, etc.).
9. **Permissions**: `integrations:read`, `integrations:write`; webhooks public with Twilio HMAC verification + retry idempotency.
10. **Behavior**: Enforces `OUTBOUND_SMS_DAILY_{ORG,USER}_LIMIT` and `OUTBOUND_SMS_DAILY_ORG_COST_CAP_MICROS`. Handles STOP/START consent keywords.
11. **Dependencies**: BullMQ, Redis, `fetchWithTimeout`.
12. **Criticality**: **Low**.
13. **Tests**: `apps/api/src/routes/integrations/twilio.test.ts` (or SMS cap/idempotency tests per `GAP_AUDIT`). Gap: No E2E coverage.

### F50 — Slack Integration (OAuth, Slash Commands & Events API) (`Shipped`)
1. **Feature**: Workspace Slack App OAuth v2 connection, channel listing, user mapping, Slack Events API receiver, and interactive slash commands (`/integrations/slack/commands`).
2. **Purpose**: Push deal/bid alerts into Slack channels and query/update CRM records from Slack.
3. **User**: Sales, Presales, Admin.
4. **Frontend**: Slack connect/disconnect controls in `components/settings/IntegrationsSection.tsx`.
5. **Backend**: `apps/api/src/routes/integrations/{slack,slack.helpers,slack-commands}.ts`, `integrations/slack-app/manifest.yml`. *(Note: `apps/api/src/services/slack.service.ts` is orphaned dead code.)*
6. **Database**: `SlackWorkspace`, `SlackChannel`, `SlackUserMapping`.
7. **APIs**: `GET /api/v1/integrations/slack/oauth/{start,callback}`, `GET /api/v1/integrations/slack/{channels,workspace}`, `DELETE /api/v1/integrations/slack/disconnect`, `POST /api/v1/integrations/slack/{events,commands}`.
8. **Integrations**: Slack Web API, Events API, Slash Commands.
9. **Permissions**: Authenticated user for OAuth/disconnect; public with Slack signing-secret verification for events/commands.
10. **Behavior**: Verifies Slack request signature timestamps; uses `fetchWithTimeout` (504 on timeout).
11. **Dependencies**: `@bidstack/db`, `fetchWithTimeout`.
12. **Criticality**: **Medium**.
13. **Tests**: Gap: `slack.ts` and `slack-commands.ts` lack dedicated unit tests.

### F51 — Notifications Center, Email Alerts & Push Subscriptions (`Partial`)
1. **Feature**: In-app notification bell & unread management (`Notification`), per-user channel preferences (`NotificationPref`), Resend email alerts, and repeatable BullMQ alert workers for bid deadlines (7/3/1 days), overdue tasks, and stale KAM initiatives.
2. **Purpose**: Keep teams notified of `@mentions`, approaching RFP deadlines, and overdue follow-ups.
3. **User**: All authenticated users.
4. **Frontend**: `components/layout/topbar/TopbarNotifications.tsx`, `components/settings/NotificationPrefsSection.tsx`, `hooks/{useNotifications,useNotificationPrefs}.ts`.
5. **Backend**: `apps/api/src/routes/notifications.ts`, `apps/worker/src/queues/{bid-deadline-alerts,task-kam-alerts}.ts`.
6. **Database**: `Notification`, `NotificationPref`, `NativePushToken` (**schema-only, unused**).
7. **APIs**: `GET /api/v1/notifications`, `PATCH /api/v1/notifications/:id/read`, `POST /api/v1/notifications/read-all`, `GET/PUT /api/v1/notifications/prefs`.
8. **Integrations**: Resend (`RESEND_API_KEY`).
9. **Permissions**: Authenticated user (scoped to own `userId` + `orgId`).
10. **Behavior**: **Partial**: Despite `docs/ARCHITECTURE.md`, `.env.example` (`VAPID_*`), and `apps/worker/package.json` (`expo-server-sdk`), **neither Web Push (`web-push` not installed) nor Expo Native Push (`0` imports of `expo-server-sdk`, `0` routes for `NativePushToken`) is implemented**.
11. **Dependencies**: BullMQ, Resend SDK.
12. **Criticality**: **High**.
13. **Tests**: `apps/worker/src/queues/bid-deadline-alerts.helpers.test.ts`, `apps/web/e2e/flows/notification.spec.ts`. Gap: `notifications.ts` lacks API unit tests.

---

## Domain 8: Document Generation, E-Signatures, Files, Automation & Collaboration

### F52 — Document Templates & Headless Chromium PDF Generation (`Shipped`)
1. **Feature**: Versioned HTML/merge-field document templates (`DocumentTemplate`, `DocumentTemplateVersion`) rendered server-side into PDFs via Puppeteer + bundled Alpine Chromium inside `apps/api`.
2. **Purpose**: Generate consistent NDA, SOW, order-form, and proposal PDFs from CRM record fields.
3. **User**: Presales, Sales, Legal, Admin.
4. **Frontend**: Template management & render hooks inside `components/signatures/*` (8 API refs in `apps/web/src`).
5. **Backend**: `apps/api/src/routes/document-templates.ts`, `services/documents/*`.
6. **Database**: `DocumentTemplate`, `DocumentTemplateVersion`.
7. **APIs**: `GET/POST/PATCH/DELETE /api/v1/document-templates*`, `GET /api/v1/document-templates/:id/versions`, `POST /api/v1/document-templates/:id/render`.
8. **Integrations**: Headless Chromium binary (`/usr/bin/chromium-browser` in `Dockerfile:98-99`).
9. **Permissions**: Plugin `preHandler`: `documents:read` / `documents:write`.
10. **Behavior**: Increments immutable version snapshots on edit; **perf/ops risk**: launching Chromium inside the 512 MB Fastify API container risks memory spikes and latency degradation under concurrent renders.
11. **Dependencies**: Puppeteer, Chromium, `@bidstack/db`.
12. **Criticality**: **Medium**.
13. **Tests**: Gap: `apps/api/src/routes/document-templates.ts` lacks a unit test file.

### F53 — E-Signatures (Internal Public Signing & DocuSign) (`Shipped`)
1. **Feature**: Send attached documents for electronic signature directly from Opportunity Documents, track recipient signing events (`SignatureEvent`), void requests, receive HMAC-verified DocuSign webhooks, and provide a shell-less public signing page (`/sign/:token`) with signature pad and audit trail, plus BullMQ polling & reminder queues.
2. **Purpose**: Close agreements and NDAs without leaving the bid workspace.
3. **User**: Sales, Presales, Legal (senders); External clients (`/sign/:token`).
4. **Frontend**: `pages/PublicSignPage.tsx` (760 LOC, `/sign/:token`), `components/signatures/*` (`SendForSignatureModal`), `hooks/useSignatureRequests.ts`.
5. **Backend**: `apps/api/src/routes/{signatures,public-sign}.ts`, `services/documents/signature.service.ts` (650 LOC), `apps/worker/src/queues/signatures.ts` (`signature-poll`, `signature-reminder`).
6. **Database**: `SignatureRequest`, `SignatureEvent`.
7. **APIs**: `GET/POST /api/v1/signatures/requests`, `GET /api/v1/signatures/requests/:id`, `POST /api/v1/signatures/requests/:id/void`, `POST /api/v1/signatures/webhook/docusign`, `GET/POST /api/v1/sign/:token` (public).
8. **Integrations**: DocuSign eSignature API + Connect HMAC webhook.
9. **Permissions**: `documents:write` for request management; `/sign/:token` and DocuSign webhook public (token / HMAC verified).
10. **Behavior**: Verified 8/8 Chromium E2E pass on public signing flow (2026-06-29); signed PDFs rendered via Chromium and archived to object storage.
11. **Dependencies**: `@bidstack/db`, BullMQ, Puppeteer/Chromium, S3 storage.
12. **Criticality**: **High**.
13. **Tests**: `hooks/useSignatureRequests.test.tsx`, `apps/web/e2e/flows/esignature.spec.ts`. Gap: `signatures.ts`, `public-sign.ts`, and `PublicSignPage.tsx` lack unit tests.

### F54 — File Storage & Presigned Upload Pipeline (`Shipped`)
1. **Feature**: Two-step upload flow (`upload-url` → PUT binary → `finalize`), file listing, signed downloads, and soft deletion abstracted over local disk (dev) or S3-compatible object storage (prod, enforced at boot via `STORAGE_DRIVER=s3`) with size cap (`STORAGE_UPLOAD_MAX_BYTES=50MB`) and optional malware scan gate (`STORAGE_SCAN_REQUIRED`).
2. **Purpose**: Durably store RFP PDFs, proposals, MSAs, call recordings, and GDPR export archives.
3. **User**: All authenticated roles.
4. **Frontend**: `components/files/*`, `hooks/useFiles.ts`.
5. **Backend**: `apps/api/src/routes/files.ts`, `apps/api/src/storage/*`.
6. **Database**: `FileAttachment` (`accountId` free-text string), `Document`.
7. **APIs**: `POST /api/v1/files/upload-url`, `POST /api/v1/files/finalize`, `GET /api/v1/files`, `GET /api/v1/files/:id/download`, `DELETE /api/v1/files/:id`.
8. **Integrations**: AWS S3 / S3-compatible object store (Azure Blob adapter not yet implemented).
9. **Permissions**: Plugin `preHandler`: `files:read`, `files:write`.
10. **Behavior**: Production boot fails closed if `STORAGE_DRIVER !== 's3'` or `STORAGE_SCAN_REQUIRED` is omitted. `sw.js` bypasses `/download`.
11. **Dependencies**: `@aws-sdk/client-s3`, `@aws-sdk/s3-request-presigner`.
12. **Criticality**: **Critical**.
13. **Tests**: `apps/api/src/routes/files.test.ts`.

### F55 — Workflow Automation Engine (`Shipped`)
1. **Feature**: Event-driven and cron-scheduled workflow automation (`/workflows`) supporting triggers (`record_created`, `stage_changed`, cron schedule) and multi-step `WorkflowAction`s (including `call_webhook`, notifications, field updates) executed asynchronously via BullMQ.
2. **Purpose**: Automate repetitive operational playbooks (alerts, stage notifications, webhook calls) without custom code.
3. **User**: Manager, Sales Manager, Operations, Admin.
4. **Frontend**: `pages/WorkflowsPage.tsx` (`/workflows`), `pages/workflowsPage/NewWorkflowDialog.tsx`, `hooks/useWorkflows.ts`. (**Doc drift**: NOT a visual `@xyflow/react` node canvas as `docs/ARCHITECTURE.md` claims — standard list + form modal.)
5. **Backend**: `apps/api/src/routes/workflows.ts`, `services/workflows/*`, `packages/shared/src/workflow-engine.ts`, `apps/worker/src/queues/{workflow-dispatch,workflow-schedule}.ts`.
6. **Database**: `Workflow`, `WorkflowAction`, `WorkflowRun`.
7. **APIs**: `GET/POST/PATCH/DELETE /api/v1/workflows*`, `POST /api/v1/workflows/:id/run`, `GET /api/v1/workflows/:id/runs`.
8. **Integrations**: Reuses `webhook-delivery` queue for outbound HTTP actions.
9. **Permissions**: Plugin `preHandler`: `workflows:read`, `workflows:write`.
10. **Behavior**: Supports active/pause toggle, manual test runs, and run execution history; shares single `webhookDeliveryQueue` instance in worker to avoid connection leaks.
11. **Dependencies**: `@bidstack/shared` (`workflow-engine.ts`), BullMQ.
12. **Criticality**: **High**.
13. **Tests**: `packages/shared/src/workflow-engine.test.ts`, `apps/web/e2e/flows/workflow-builder.spec.ts`. Gap: `apps/api/src/routes/workflows.ts` and `WorkflowsPage.tsx` lack unit tests.

### F56 — Real-Time Presence, Entity Locks & Yjs Collaborative Editing (`Partial`)
1. **Feature**: "Who's viewing this record" presence avatars, optimistic entity edit locks (`EntityEditLock`), and offline-capable CRDT collaborative rich-text editing (Yjs + TipTap + `y-indexeddb` + `/api/yjs-sync` WebSocket + periodic `yjs-compaction` worker).
2. **Purpose**: Enable concurrent multi-author proposal/compliance editing without lost updates.
3. **User**: Presales, Bid Managers, Sales, Admin (team online status).
4. **Frontend**: `hooks/usePresence.ts`, `hooks/useYjsField.ts`, `hooks/useUsers.ts` (`useOrgPresence`), `lib/yjs-client.ts`, `components/presence/*`, `components/editor/*`.
5. **Backend**: `apps/api/src/plugins/{realtime,yjs-collab}.ts`, `routes/{collaboration,realtime}.ts`, `services/yjs-persistence.service.ts`, `apps/worker/src/queues/yjs-compaction.ts`. *(Note: `apps/api/src/services/yjs-merge.service.ts` is orphaned dead code.)*
6. **Database**: `UserPresence`, `EntityEditLock`, `YjsDocument`, `YjsUpdate`.
7. **APIs**: `GET/POST /api/v1/presence` (DB-backed), `GET /api/v1/presence/{org,entity/:type/:id}` (Redis/WS), `POST/DELETE /api/v1/entities/:type/:id/lock`, WS `/api/realtime`, WS `/api/yjs-sync`.
8. **Integrations**: None (internal Redis pub/sub + WebSocket).
9. **Permissions**: Authenticated org member (WS cross-tenant leak patched 2026-06-14).
10. **Behavior**: **Multiple verified defects**: (1) **Dual Presence Stack**: `usePresence.ts` polls DB `/api/presence` every 15s because the Redis/WS stack (`plugins/realtime.ts:135`) writes `name: ''` AND has a wire response-schema mismatch stripping all fields except `userId`. (2) `yjs-client.ts:123` hardcodes `window.location.host` (breaks cross-origin deploys). (3) `apps/web/nginx.conf` lacks WebSocket `Upgrade` headers.
11. **Dependencies**: `@fastify/websocket`, `yjs`, `y-indexeddb`, `y-prosemirror`, `@tiptap/*`, Redis.
12. **Criticality**: **Medium**.
13. **Tests**: `hooks/usePresence.test.tsx`, `apps/web/e2e/flows/realtime-presence.spec.ts`.

### F57 — AppFlowy Collaborative Workspace Iframe Embed (`Feature-Flagged`)
1. **Feature**: Dedicated `/workspace` page embedding an external AppFlowy instance via iframe when enabled and configured with a URL in Settings → Modules.
2. **Purpose**: Offer a Notion-like shared wiki/docs space alongside CRM without building a full document suite.
3. **User**: Authenticated org members (admin configures toggle/URL).
4. **Frontend**: `pages/WorkspacePage.tsx` (`/workspace`), `components/settings/ModulesSection.tsx`, `hooks/useAppModules.ts`.
5. **Backend**: `apps/api/src/routes/org-settings.ts` (`/org-settings/app-modules`).
6. **Database**: `OrgSettings` (`appModules` JSON: `appflowyEnabled`, `appflowyUrl`).
7. **APIs**: `GET/PUT /api/v1/org-settings/app-modules`.
8. **Integrations**: External AppFlowy deployment (separate auth & data plane; AGPL/SSO caveats noted in `WorkspacePage.tsx:7`).
9. **Permissions**: `settings:write` / `admin` to enable; authenticated users to view.
10. **Behavior**: Nav item hidden until enabled; shows setup empty state if URL missing. Zero data synchronization between Polo and AppFlowy.
11. **Dependencies**: External AppFlowy server; CSP `frame-src` must permit host.
12. **Criticality**: **Low**.
13. **Tests**: Gap: No unit or E2E tests for `WorkspacePage.tsx`.

---

## Domain 9: Post-Sale (Customer Success & Service Desk)

### F58 — Customer Success Suite (Health, Churn, NPS, Renewals, Expansion) (`Backend-Only`)
1. **Feature**: Complete backend Customer Success engine: nightly account health scoring (`cs-health`), churn signal pattern detection (`cs-churn`), NPS survey dispatch (`cs-nps`) with unauthenticated server-rendered HTML response page (`/api/v1/public/nps/:token`), renewal tracking (`cs-renewal`), and expansion opportunity generation (`cs-expansion`).
2. **Purpose**: Track post-sale account retention, surface churn risk early, and capture NPS feedback.
3. **User**: Customer Success Manager, Account Executive; External customers (`/public/nps/:token`).
4. **Frontend**: **NONE** — **0 routes, 0 pages, 0 API calls in `apps/web/src/`** (verified via full repo grep). Only server-rendered HTML exists at `GET /api/v1/public/nps/:token`.
5. **Backend**: `apps/api/src/routes/{cs,public-nps}.ts`, `apps/worker/src/queues/cs.ts` (5 queues), `apps/worker/src/services/cs/*`. *(Note: `apps/api/src/services/cs/churn-detection.service.ts` is an orphaned duplicate.)*
6. **Database**: `Subscription`, `RenewalOpportunity`, `HealthScore`, `NpsSurvey`, `ChurnSignal`, `ExpansionOpportunity`.
7. **APIs**: `GET /api/v1/cs/dashboard`, `GET /api/v1/accounts/:id/{health,renewals,churn-signals,expansion-opportunities}`, `POST /api/v1/accounts/:id/churn-signals/:signalId/{acknowledge,resolve}`, `POST /api/v1/nps/surveys/:id/respond`, `GET /api/v1/public/nps/:token`.
8. **Integrations**: Resend email for NPS survey delivery.
9. **Permissions**: Authenticated org member; `/public/nps/:token` public HMAC/token-gated (`NPS_TOKEN_SECRET`).
10. **Behavior**: 5 BullMQ queues run in `apps/worker`, computing scores and signals into Postgres with no web dashboard consuming them.
11. **Dependencies**: BullMQ, `@bidstack/db`.
12. **Criticality**: **Medium** (currently unexposed to users).
13. **Tests**: `apps/api/src/routes/cs.test.ts`. Gap: `public-nps.ts` and `worker/src/queues/cs.ts` lack unit tests; zero E2E tests.

### F59 — Service Desk Case Management (`Shipped`)
1. **Feature**: Post-sale support ticket queue (`/service-desk`, `/service-desk/:id`) with status workflow, priority, SLA tracking, and account linkage.
2. **Purpose**: Manage post-delivery client incidents and support requests linked to customer accounts.
3. **User**: Service Desk role, Manager, Admin.
4. **Frontend**: `pages/ServiceDeskPage.tsx` (`/service-desk`), `pages/ServiceCaseDetailPage.tsx` (`/service-desk/:id`), `hooks/useServiceCases.ts`.
5. **Backend**: `apps/api/src/routes/service-desk.ts`.
6. **Database**: `ServiceCase`.
7. **APIs**: `GET/POST /api/v1/service-cases`, `GET/PATCH/DELETE /api/v1/service-cases/:id`.
8. **Integrations**: Legacy report `GET /api/v1/reports/service-desk`.
9. **Permissions**: `service-desk:read`, `service-desk:write`.
10. **Behavior**: Full CRUD with soft-delete and audit trail. Note: Removed from primary sidebar rail (`navConfig.ts`), still reachable via URL / Command Palette / Reports.
11. **Dependencies**: `@bidstack/db`.
12. **Criticality**: **Medium**.
13. **Tests**: `apps/api/src/routes/service-desk.test.ts`. Gap: Both `ServiceDeskPage.tsx` and `ServiceCaseDetailPage.tsx` lack unit tests.

---

## Domain 10: Platform Administration, Security, Data Governance & Operations

### F60 — Auth (Clerk/SSO/API Keys), RBAC, Access Groups & Audit Log (`Shipped`)
1. **Feature**: Multi-mode authentication (Clerk JWT + Google/Microsoft Entra SSO via Clerk callback, scoped Bearer API keys, passwordless Demo tokens, loopback-only Dev stub), fine-grained RBAC (**53 permissions** across **14 seeded roles** with bounded short-TTL decision cache and explicit invalidation, zero claim fallback per ADR-0001), M7 admin-managed `UserGroup` data-scoping, and forensic `AuditLog` viewer with cadence charts and diff expansion.
2. **Purpose**: Enforce strict multi-tenant security, least-privilege authorization, country/account data scoping, and compliance auditability.
3. **User**: Admin (Roles, Access Groups, Team, Audit Log), All users (Auth).
4. **Frontend**: `pages/{LoginPage,RolesPage,AuditLogPage}.tsx`, `pages/audit-log/*`, `components/settings/{RolesSection,UserRolesManager,AccessGroupsSection,TeamSection,ApiKeysSection,AuditLogSection,SecuritySection}.tsx`, `lib/auth.tsx`, `routes/AuthGuards.tsx`.
5. **Backend**: `apps/api/src/plugins/{auth,rbac,mutation-audit,demo-auth}.ts`, `routes/{users,roles,user-groups,audit-logs,webhooks-clerk}.ts`, `lib/{rbac-decision-cache,api-key-scopes,access-scope}.ts`, `packages/db/src/seed.rbac.ts`.
6. **Database**: `Org`, `User`, `Role`, `Permission`, `RolePermission`, `UserRole`, `UserGroup`, `UserGroupMember`, `ApiKey`, `AuditLog`.
7. **APIs**: `GET /api/v1/me/capabilities`, `GET /api/v1/users`, `PATCH /api/v1/users/:id/role`, `GET/POST/DELETE /api/v1/users/:id/roles*`, `GET/POST/PATCH/DELETE /api/v1/roles*`, `GET /api/v1/permissions`, `GET/POST/PATCH/DELETE /api/v1/user-groups*` (+ members), `GET /api/v1/audit-logs*`, `GET/POST/DELETE /api/v1/integrations/api-keys*`, `POST /webhooks/clerk`.
8. **Integrations**: Clerk (JWT verification + Svix webhook sync; **no `passport-saml`** despite `docs/ARCHITECTURE.md`).
9. **Permissions**: `users:read`/`write`, `settings:read`/`write`, `audit-log:read`, `integrations:write`, `admin` role.
10. **Behavior**: JIT Clerk org-admin provisioning grants seeded `Admin` role; **verified defects**: (1) `seed.rbac.ts` seeds duplicate role names `'Read-only'` and `'Read-Only'`. (2) Zero PostgreSQL RLS policies across 83 migrations (relies on app-level `orgId` + opt-in `BIDSTACK_TENANT_SCOPE_GUARD`). (3) `User.email` remains plaintext at rest.
11. **Dependencies**: `@clerk/backend`, `@clerk/clerk-react`, `svix`, Redis, Prisma.
12. **Criticality**: **Critical**.
13. **Tests**: `lib/auth.test.tsx`, `components/settings/ApiKeysSection.test.tsx`, `packages/db/src/seed.rbac.permission-sync.test.ts`, `apps/api/src/routes/{roles,user-groups,users,audit-logs}.test.ts`, `apps/web/e2e/{audit-log,flows/auth,flows/rbac,flows/idle-auth-recovery}.spec.ts`. Gap: `RolesPage`/`AuditLogPage`/`LoginPage` lack unit tests.

### F61 — Settings Hub (16 Tabs), Org Settings, Feature Flags & Multi-Currency FX (`Shipped`)
1. **Feature**: Centralized 16-tab `/settings` hub (`SettingsLayout.tsx`) covering Overview, SERUM, Appearance & Language, Notifications, Profile & Security, Workspace, Data Configuration (Custom Fields, Pipeline Stages, Email Templates, Tags, Lead Rot), Data Import, Top Accounts, Access Groups, Opportunity Filters, RFP Analytics, Modules, Integrations, Webhooks, Developer Access, and Audit Log; plus runtime feature flags (`GET /api/v1/config/features`) and live multi-currency FX conversion (`CurrencySelector`, `GET /api/v1/exchange-rates`).
2. **Purpose**: Consolidate personal preferences and tenant administration into one role-aware hub and support multi-currency EU/global deal reporting.
3. **User**: All users (Personal/Overview/Integrations); Admin (Workspace/Developer/Governance tabs).
4. **Frontend**: `pages/SettingsPage.tsx` (`/settings?tab=...`), 30+ components in `components/settings/`, `components/layout/CurrencySelector.tsx`, `stores/currency.ts`, `hooks/{useAppModules,useFeatureFlags,useFormatMoney,useOrgLocaleSettings}.ts`.
5. **Backend**: `apps/api/src/routes/{org-settings,config-features,exchange-rates}.ts`.
6. **Database**: `OrgSettings`.
7. **APIs**: `GET/PUT /api/v1/org-settings/{locale,opportunity-filters,app-modules}`, `GET /api/v1/config/features`, `GET /api/v1/exchange-rates` (public).
8. **Integrations**: External FX rate feed (note: `ECB_RATES_URL` in `.env.example` is unreferenced in code).
9. **Permissions**: `settings:read`/`write` + `admin` for org-level mutations; `/config/features` & `/exchange-rates` readable without admin.
10. **Behavior**: Flipping env flags (`WIN_LOSS_DATA_AVAILABLE`, `SHOW_REVENUE_BLOCK`, `INFOSEARCH_ENABLED`, `LMS_360L_ENABLED`, `SERUM_ENABLED`, `SERUM_DEMO_MODE_ENABLED`) takes effect on API restart without web rebuild. **Debt**: Standalone `/integrations`, `/webhooks`, `/audit-log`, `/roles`, `/admin/rfp` duplicate Settings tabs; `WorkspaceSection.original.tsx` dead backup file remains in repo.
11. **Dependencies**: `@bidstack/shared`, Zustand.
12. **Criticality**: **High**.
13. **Tests**: `pages/SettingsPage.test.tsx`, `components/settings/{SettingsLayout,SettingsOverviewSection,CurrencyLocaleSection}.test.tsx`, `components/layout/CurrencySelector.test.tsx`, `stores/currency.test.ts`. Gap: `config-features.ts` lacks unit test.

### F62 — Data Migration & Import (CSV, Salesforce CSV, HubSpot OAuth) (`Shipped`)
1. **Feature**: Guided bulk migration engine supporting generic CSV, Salesforce CSV exports, and live HubSpot OAuth API imports with reusable per-org field mappings (`MigrationMapping`), dry-run previews, async BullMQ execution (`migration` worker, 782 LOC), cancel, and rollback/undo.
2. **Purpose**: Onboard customers migrating legacy records from spreadsheets, Salesforce, or HubSpot.
3. **User**: Admin.
4. **Frontend**: `components/settings/DataImportSection.tsx`, `components/import/*`, `hooks/useMigrations.ts`.
5. **Backend**: `apps/api/src/routes/{migrations,migrations-hubspot.routes}.ts`, `apps/worker/src/queues/migration.ts`.
6. **Database**: `MigrationJob`, `MigrationMapping`, `IntegrationToken`.
7. **APIs**: `GET/POST /api/v1/migrations*`, `POST /api/v1/migrations/:id/{cancel,undo}`, `GET /api/v1/migrations/hubspot/oauth/{start,callback}`, `POST /api/v1/migrations/hubspot/import`.
8. **Integrations**: HubSpot CRM OAuth API.
9. **Permissions**: `settings:write` (plugin hook); HubSpot OAuth callback public (state-verified).
10. **Behavior**: Fixed historical bug where HubSpot tokens were passed raw on queue payloads (`MISTAKES.md` 2026-06-19); now reads encrypted tokens from `IntegrationToken`.
11. **Dependencies**: BullMQ, `@bidstack/db`.
12. **Criticality**: **High**.
13. **Tests**: `apps/api/src/routes/migrations.test.ts`, `apps/web/e2e/flows/migration.spec.ts`.

### F63 — GDPR Art. 20 Tenant Export & Art. 17 Subject Erasure (`Shipped` Art. 20 / `Backend-Only` Art. 17)
1. **Feature**: Full tenant data-portability export (`TenantExport` job streaming JSON/archive to object storage with signed download) plus per-data-subject right-to-erasure anonymization (`POST /api/v1/orgs/:orgId/erasure`).
2. **Purpose**: Meet EU GDPR Articles 17 & 20 legal obligations.
3. **User**: Tenant Admin / DPO.
4. **Frontend**: Export download trigger in Settings (`2` `/export` hits); **Art. 17 Erasure has ZERO frontend UI (`0` `/erasure` hits in `apps/web/src`)**.
5. **Backend**: `apps/api/src/routes/{tenant-export,erasure}.ts`, `apps/worker/src/queues/tenant-export.ts`, `apps/worker/src/queues/ai-audit-retention.ts`.
6. **Database**: `TenantExport`, plus anonymization across `Contact`, `Lead`, `KamConsultant`, `AuditLog` tombstones.
7. **APIs**: `POST/GET /api/v1/orgs/:orgId/export{,s,s/:id,s/:id/download}`, `POST /api/v1/orgs/:orgId/erasure`.
8. **Integrations**: S3 object storage.
9. **Permissions**: `settings:write` + org ownership match (`req.auth.orgId === params.orgId`).
10. **Behavior**: Erasure handles idempotent re-erasure over soft-deleted tombstones (`MISTAKES.md` 2026-06-20 fix).
11. **Dependencies**: `@bidstack/db`, BullMQ, S3.
12. **Criticality**: **Critical**.
13. **Tests**: `apps/api/src/routes/tenant-export.test.ts`, `apps/api/src/routes/erasure.test.ts`, `apps/worker/src/queues/ai-audit-retention.test.ts`.

### F64 — Outbound Webhooks, Custom Plugins, Operational Monitoring & Public Demo Mode (`Shipped`)
1. **Feature**: Four operational platform capabilities: (a) HMAC-SHA256 signed outbound `WebhookSubscription`s with delivery logs, test ping, and BullMQ exponential retry (`webhook-delivery`); (b) Custom `Plugin` registry with SSRF hostname guard; (c) Admin operational monitoring (`/admin/monitoring/{queues,alerts,embeddings}`, `/livez`, `/readyz`, `/health`, `/metrics`, `/ops/sentry-smoke/*`); and (d) Passwordless Public Demo Mode (`DEMO_MODE`) provisioning isolated seeded demo orgs per visitor email with resume-token anti-takeover (`409` if claimed).
2. **Purpose**: Integrate external systems reliably, monitor queue/embedding health, and let prospects self-demo safely.
3. **User**: Admin (Webhooks/Plugins/Monitoring); Anonymous prospects (Demo Mode).
4. **Frontend**: `pages/WebhooksPage.tsx`, `components/settings/WebhooksSection.tsx` (667 LOC), `components/webhooks/*`, `pages/LoginPage.tsx` (demo door), `hooks/useWebhookSubscriptions.ts`.
5. **Backend**: `apps/api/src/routes/{webhook-subscriptions,webhooks,plugins,monitoring,health,ops-sentry-smoke,demo}.ts`, `plugins/demo-auth.ts`, `apps/worker/src/queues/{webhook-delivery,webhook-processor,sentry-smoke}.ts`.
6. **Database**: `WebhookSubscription` (encrypted `secret` + `secret_hash`), `WebhookDelivery`, `SyncEvent`, `Plugin`, `ProviderHealth`, `QueueHealth`, `ReleaseScore`.
7. **APIs**: `GET/POST/PATCH/DELETE /api/v1/webhook-subscriptions*`, `GET/POST /api/v1/webhook-subscriptions/:id/{deliveries,test}`, `POST /webhooks/dust`, `GET/POST/DELETE /api/v1/plugins*`, `GET /api/v1/admin/monitoring/{queues,alerts,embeddings}`, `GET /{livez,readyz,health,metrics}`, `POST /api/v1/ops/sentry-smoke/{api,worker}`, `GET/POST /api/v1/demo/{status,session}`.
8. **Integrations**: Dust webhooks, Sentry, Prometheus, SSRF-checked customer endpoints.
9. **Permissions**: `webhooks:read`/`write`, `integrations:read`/`write`, `admin` (monitoring); `/demo/*` and `/health` public.
10. **Behavior**: `decryptWebhookSigningSecret` fails closed in production without encrypted rows (`scripts/encrypt-webhook-secrets.ts` backfill required). Demo provisioning uses `DEMO_PROVISION_TIMEOUT_MS`.
11. **Dependencies**: BullMQ, Redis, `prom-client`, `@sentry/node`.
12. **Criticality**: **High**.
13. **Tests**: `apps/api/src/routes/{webhook-subscriptions,demo,health}.test.ts`, `apps/worker/src/lib/metrics.test.ts`. Gap: `plugins.ts`, `monitoring.ts`, and `WebhooksPage.tsx` lack unit tests.

---

## Domain 11: Ecosystem, ERP/Odoo, SDKs & External Surfaces

### F65 — ERP / Odoo MCP Presales Kit (`Feature-Flagged`) & Sales Orders / Quotations / Invoicing (`Removed`)
1. **Feature**:
   - **Active (Opt-In)**: Read-only ERP/Odoo MCP proxy (`apps/api/src/routes/erp-integration.ts`, `@bidstack/odoo-mcp-client`) talking to an `ivnvxd/mcp-server-odoo` sidecar across 23 allowlisted Odoo models (`res.partner`, `crm.lead`, `sale.order`, `product.template`, `project.project`, `helpdesk.ticket`, etc.), powering Account Cockpit ERP Presales Kit and company autocomplete, gated by SERUM connector policy + `ERP_ENABLED=true`.
   - **Removed**: Native **Sales Orders, Quotations, Products, Invoices, AR Aging, and Stripe Billing** documented in `SPEC.md` §4, `docs/refactor/file-size-debt.md`, and `docs/qa/known-issues.md` were **completely removed** from the codebase (`walteur-kit/demo-feedback-status.md:24-25`, `seed.rbac.ts:206`). Zero Prisma models, routes, or pages remain.
2. **Purpose**: Bridge Polo PreSales read-only into an external Odoo ERP without duplicating quote-to-cash accounting inside Polo.
3. **User**: Sales, Presales, Admin (single-tenant deployments only).
4. **Frontend**: ERP Presales Kit / autocomplete hooks inside Account Cockpit (`3` `/erp/` references in `apps/web/src`).
5. **Backend**: `apps/api/src/routes/erp-integration.ts` (355 LOC), `services/crm/erp.service.ts`, `packages/odoo-mcp-client/src/index.ts`. (Legacy 307 redirects `/api/v1/integrations/odoo/*` → `/erp/*` when enabled.)
6. **Database**: `SerumConnectorConnectionTest` (no local SalesOrder/Invoice tables).
7. **APIs**: When `ERP_ENABLED=true`: `GET /api/v1/integrations/erp/{status,presales-kit,company-autocomplete,models,:model/:id}`, `POST /api/v1/integrations/erp/search`.
8. **Integrations**: External `ivnvxd/mcp-server-odoo` sidecar (`ERP_MCP_URL` / `ODOO_MCP_URL`, `ERP_MCP_BEARER_TOKEN`).
9. **Permissions**: `integrations:read` + SERUM `connectors` runtime policy (`connectorId: 'odoo'`).
10. **Behavior**: **Critical multi-tenant limitation**: `erp-integration.ts:6-12` uses **ONE global memoized `ErpMcpClient`** across all orgs; enabling `ERP_ENABLED=true` on a multi-tenant deployment would expose the same Odoo instance to every tenant!
11. **Dependencies**: `@bidstack/odoo-mcp-client`, `@bidstack/db/serum-runtime-policy`.
12. **Criticality**: **Medium** (strategic anchor for Odoo rebuild).
13. **Tests**: `packages/odoo-mcp-client/src/client.test.ts`, `apps/api/src/routes/erp-integration.test.ts`.

### F66 — MCP Server, Chrome Extension, Zapier App, Polyglot SDKs, Marketing & Docs (`Mixed Status`)
1. **Feature**: Six peripheral ecosystem surfaces:
   - **MCP Server (`Shipped`)**: Fastify Streamable-HTTP + SSE server exposing **34 tools** across `read`/`write`/`kam` scopes for Dust and external AI clients (`apps/mcp-server/`).
   - **Chrome Extension (`Shipped`, untested)**: MV3 "Polo PreSales CRM" (`apps/chrome-extension/`) injecting contact/lead quick-capture overlays into Gmail, Outlook Web, LinkedIn, and HubSpot.
   - **Zapier Integration (`Dead / Unregistered`)**: Complete Zapier CLI app (`integrations/zapier-app/`) + 4 Prisma models (`ZapierApp`, `ZapierTrigger`, `ZapierAction`, `ZapierSubscription`) + `apps/api/src/routes/integrations/zapier.ts` — **NEVER registered in `server.routes.ts`!**
   - **Go / Python / Ruby SDKs (`Drifted`)**: `packages/sdk-{go,python,ruby}` wrapping REST endpoints — all 3 hit nonexistent `/deals` endpoints and use broken `?page=&perPage=` + `{ data, meta }` contracts.
   - **Marketing Site (`Shipped`)**: Static React SPA (`apps/marketing/`, 6 routes + interactive `KanbanDemo`).
   - **API Docs (`Partial / Non-Buildable`)**: `apps/docs/` contains 7 Markdown guides + `build-api-reference.mjs`, with no `package.json` or static site generator.
2. **Purpose**: Extend Polo PreSales into AI agent platforms (Dust), browser workflows, third-party automation, developer integrations, and public acquisition.
3. **User**: Dust Agents, Sales Reps (Chrome), Developers (SDKs/Docs), Prospects (Marketing), Operations (Zapier).
4. **Frontend**: `apps/chrome-extension/src/{popup,options,content-scripts}/*`, `apps/marketing/src/pages/{HomePage,PricingPage,legal/*}.tsx`.
5. **Backend**: `apps/mcp-server/src/{main,server,auth,serum-policy,tools/*}.ts`, `apps/api/src/routes/integrations/zapier.ts` (unregistered).
6. **Database**: `ApiKey`, `AuditLog`, `ZapierApp`, `ZapierTrigger`, `ZapierAction`, `ZapierSubscription`, plus core CRM/KAM tables queried directly by `apps/mcp-server`.
7. **APIs**: MCP `POST/GET/DELETE /mcp`, `GET /mcp/sse`, `POST /mcp/messages`, `GET /.well-known/mcp`, `GET /health` (`:4001` / `:4003`); Unregistered Zapier `/zapier/{auth/test,subscribe,triggers/*}`.
8. **Integrations**: Dust, Gmail/Outlook/LinkedIn/HubSpot DOMs, Zapier Platform v16.4.1.
9. **Permissions**: MCP API key scopes (`read`, `write`, `kam`) + SERUM policy + minute/hourly Redis rate limit; Chrome extension uses user-configured Bearer API key; Zapier uses SHA-256 hashed `ZapierApp.apiKeyHash`.
10. **Behavior**: **MCP technical debt**: `apps/mcp-server/src/tools/crm-tools.ts` has stale comments claiming `CompanyEnrichment` and `AiInsight` models are pending (synthesizing insights in memory!) and hardcodes `domain === 'mantu.com' ? 9900 : 7200` confidence.
11. **Dependencies**: Fastify, Prisma, Redis (MCP); `zapier-platform-core` (Zapier); React/Vite (Marketing); Go/Python/Ruby runtimes (SDKs).
12. **Criticality**: **High** (MCP Server is core to Dust loop); **Low–Medium** (Extension, Marketing, SDKs, Zapier, Docs).
13. **Tests**: `apps/mcp-server/src/**.test.ts` (9 files), `apps/marketing/src/pages/HomePage.test.tsx` (1), `integrations/zapier-app/test/index.test.js` (1), `packages/sdk-python/tests/test_client.py` (1), `packages/sdk-ruby/spec/client_spec.rb` (1). **Zero tests** in `packages/sdk-go`, `apps/chrome-extension`, `apps/docs`, and `apps/api/src/routes/integrations/zapier.ts`.
