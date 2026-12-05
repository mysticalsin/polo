# BidStack 360° / Polo PreSales — Permissions, Auth & Security Architecture

> **Status:** Reverse-engineered directly from source code (ground truth).  
> **Primary Sources:** `apps/api/src/plugins/**`, `apps/api/src/lib/**`, `apps/api/src/routes/**`, `apps/api/src/env.ts`, `apps/mcp-server/src/**`, `apps/worker/src/**`, `packages/db/src/**`, `packages/shared/src/**`, `Dockerfile`, `docker-compose*.yml`, `infra/azure/main.bicep`, `.github/workflows/**`, `SECURITY.md`, `docs/security/**`.  
> **Rule:** Zero secret values are printed anywhere in this document — only environment variable names, config keys, and verified mechanisms. Contradictions between code and documentation are explicitly surfaced.

---

## 1. Security Architecture & Trust Boundaries

```mermaid
flowchart TD
    Browser["Browser / SPA (apps/web)"] -->|"HTTPS + Clerk JWT / Demo Bearer"| FD["Azure Front Door + WAF (Draft Bicep) / Reverse Proxy"]
    Agents["AI Agents / Dust / MCP Clients"] -->|"Bearer API Key (mcp + read/write/kam)"| MCP["apps/mcp-server (Fastify, 60/min & 600/hr Redis)"]
    ExtHooks["External Webhooks (Dust, Clerk, DocuSign, Zoom, Graph, Twilio, Slack)"] -->|"HMAC / Svix / clientState"| API["apps/api (Fastify 5 + Helmet + CSP + RateLimit)"]
    FD --> API
    API -->|"authPlugin -> rbacPlugin -> access-scope"| PG[("PostgreSQL 16 + pgvector")]
    API -->|"BullMQ + HMAC Apollo Jobs + PubSub + Locks"| Redis[("Redis 7")]
    API -->|"orgId/-prefixed Keys"| S3["S3 / Local Storage"]
    API -->|"SSRF-Guarded Fetch + SERUM Policy"| ExtAPI["External APIs (Dust, LLMs, Graph, Gmail, Slack, Twilio, Odoo MCP)"]
    MCP -->|"assertSerumAllowsMcpToolCall"| PG
    MCP --> Redis
    Worker["apps/worker (BullMQ + PDF Process / Worker-Thread Sandbox)"] -->|"NDA-D Gate + Prompt XML Envelope"| ExtAPI
    Worker --> PG
    Worker --> Redis
    Worker --> S3
```

---

## 2. Authentication Mechanisms (All 7 Runtime Paths)

`apps/api/src/plugins/auth.ts` (`authPlugin`, `onRequest` hook) enforces authentication globally unless a route sets `config: { public: true }`. Evaluation order on non-public REST & WebSocket upgrade requests:

1. **`X-API-Key` header** → `verifyApiKey(req)` (always attempted first, `auth.ts:653`).
2. **`CLERK_SECRET_KEY` set** → `verifyClerkAuth(req)` (production auth, `auth.ts:659`).
3. **`DEMO_MODE === 'true'`** → `resolveDemoAuth(req)` (public passwordless demo deployment, `auth.ts:661`).
4. **Otherwise (only when `NODE_ENV ∈ {development, test}`)** → `resolveStubAuth(req)` (localhost-only dev stub, `auth.ts:664`).
   - Boot-time guards (`auth.ts:620-634`, `env.ts:413-423`): `DEMO_MODE=true` and `CLERK_SECRET_KEY` are **mutually exclusive**; production refuses to boot without `CLERK_SECRET_KEY` unless `DEMO_MODE=true` + `DEMO_SESSION_SECRET` + `DEMO_PUBLIC_DEPLOYMENT_ACK=true`.

| # | Auth Mechanism | Code Location | Credential / Verification | Identity & Claims Produced | Caching / Revocation & Guardrails |
| :-: | :--- | :--- | :--- | :--- | :--- |
| 1 | **Clerk JWT (Production)** | `apps/api/src/plugins/auth.ts:482-569` | `Authorization: Bearer <jwt>` verified via `@clerk/backend` `verifyToken(token, { secretKey, authorizedParties: [PUBLIC_BASE_URL] })`. Requires `payload.org_id`. | `orgId` (DB `Org.id`), `userId` (DB `User.id`), `scopes: ['read','write']`, `role` (mapped Clerk role), `email`. | **60s in-process `authCache`** (cap 50,000 entries; clear-all on overflow) keyed by SHA-256 of `sub\|sid\|org_id\|org_role`. JWT signature + `SSO_ALLOWED_EMAIL_DOMAINS` run every request; DB JIT upsert & `auth.login` audit run on cache miss only. **No live Clerk session revocation API call.** |
| 2 | **Microsoft Entra ID SSO (SAML 2.0 / OIDC) + JIT** | `apps/api/src/plugins/auth.ts:329-480,533-543`, `routes/microsoft.ts` | **Delegated to Clerk Enterprise SSO** (no native SAML 2.0 ACS / XML parser exists in `apps/api`). Enforced at API layer via `SSO_ALLOWED_EMAIL_DOMAINS` CSV allowlist + JIT `prisma.user.upsert` on `clerkUser`. | Maps `org_role` via strict allowlist `mapClerkRole()` (`auth-helpers.ts:18-31`): `org:admin→admin`, `org:member→member`, `org:manager→manager`, `org:finance→finance`, `undefined→member`; **unrecognized roles throw 403** + `auth.login_failed` audit. | Blocks cross-org `clerkUser` and cross-org `email` collisions with 403 + `auth.login_failed` audit. Auto-grants seeded DB `Admin` `UserRole` for `org:admin` (`ensureAdminRoleGrant`). `Org.microsoftTenantId` / `microsoftSsoMethod` (`oauth\|saml`) are metadata only; `POST /settings/microsoft/connect` returns `503`. |
| 3 | **REST API Keys** | `apps/api/src/plugins/auth.ts:571-608`, `lib/api-key-scopes.ts` | `X-API-Key: bidstack_<56hex>` → SHA-256 hex digest lookup on `ApiKey.hashedKey` (`revokedAt: null`, `deletedAt: null`, `expiresAt > now`). | `orgId: apiKey.orgId`, `userId: "apikey:<id>"`, `scopes: apiKey.scopes`, `role: 'api'`. | Fire-and-forget `lastUsedAt` update. In production, REST routes require exact `PermissionKey` scopes unless `BIDSTACK_ALLOW_LEGACY_API_KEY_SCOPES=true` (`api-key-scopes.ts:17-21`). Bypasses `UserGroup` country scoping. |
| 4 | **MCP Server Bearer Keys** | `apps/mcp-server/src/auth.ts:75-123`, `apps/mcp-server/src/server.ts` | `Authorization: Bearer <apiKey>` → SHA-256 hex lookup on `ApiKey.hashedKey` (`revokedAt: null`, `deletedAt: null`, not expired). Must include `'mcp'` scope. | `McpAuthCtx { orgId, keyId, scopes }`. Each tool checks exact scope (`read` \| `write` \| `kam`; no hierarchy) + SERUM tool policy. | Pins Streamable HTTP & SSE session IDs to `ctx.keyId` (403 on cross-key hijack). Max 500 concurrent sessions, 2h TTL sweep. 1%-sampled (`crypto.randomInt`) `apikey.used` audit log. Bypasses `UserGroup` scoping. |
| 5 | **Demo Mode (Passwordless)** | `apps/api/src/plugins/demo-auth.ts`, `routes/demo.ts` | `POST /demo/session` (5 req/min/IP) issues HMAC-SHA256 `demo_<b64url({u,o,exp})>.<sig>` (2h TTL) using `DEMO_SESSION_SECRET`. Verified with `timingSafeEqual`. | Provisions an isolated freshly-seeded `demo_org_<12hex>` org per new email; user is org admin. | **SEC-1 Resume Proof:** Re-entering an existing demo email requires presenting a previously signed demo token (expiry tolerated) for that `(u, o)` or fails closed with 409 `DEMO_EMAIL_CLAIMED`. Lazy reaper deletes demo orgs > `DEMO_ORG_TTL_HOURS` (24h); capacity cap `DEMO_MAX_ORGS` (500). |
| 6 | **Dev/Test Stub Auth** | `apps/api/src/plugins/auth.ts:110-315` | Active only when `CLERK_SECRET_KEY` absent & `NODE_ENV ∈ {development,test}`. **Loopback-only** (`127.0.0.1`, `::1`, `::ffff:127.0.0.1` — 403 otherwise). | Resolves `org_seed_mantu` (or `BIDSTACK_STUB_ORG_CLERK` / `x-bidstack-e2e-org`) and earliest user (or `x-bidstack-e2e-role`). | Override headers double-gated behind `BIDSTACK_ALLOW_STUB_ROLE_HEADER=true` and `BIDSTACK_ALLOW_STUB_ORG_HEADER=true`. |
| 7 | **Zapier App Bearer Keys** | `apps/api/src/routes/integrations/zapier.ts:32-57` | `Authorization: Bearer <key>` → SHA-256 hex lookup on `ZapierApp.apiKeyHash` (`deletedAt: null`) on `/zapier/*` public routes. | `{ id, orgId, name, scopes }` (scoped to `zapierApp.orgId`). | Updates `lastUsedAt` fire-and-forget. Note: `zapier.ts:13` claims `timingSafeEqual` is used, but lookup is actually a DB indexed `WHERE apiKeyHash = $1` equality check. |

### 2.1 Automatic Tenant Bootstrapping (Clerk Webhook)

`POST /webhooks/clerk` (`apps/api/src/routes/webhooks-clerk.ts`) verifies Svix HMAC-SHA256 signatures (`svix-id`, `svix-timestamp`, `svix-signature`, ±5 min replay window, `CLERK_WEBHOOK_SECRET` with `whsec_` base64 decode, `timingSafeEqual`):
- `organization.created` / `organization.updated` (if org missing): atomically upserts `Org` and runs `seedRolesAndPermissions(tx, org.id, new Map())` so new production tenants have all 14 system roles immediately.
- `organization.deleted`: **intentionally log-only** (never deletes tenant data from a webhook).

### 2.2 WebSocket Authentication (`/api/realtime` & `/api/yjs-sync`)

- Both WebSocket endpoints (`plugins/realtime.ts:121`, `plugins/yjs-collab.ts:94`) set `config: { public: false }` so `authPlugin`'s `onRequest` hook authenticates the HTTP Upgrade handshake (`maxPayload: 4 MiB`).
- **`/api/realtime` (`validateChannel`, `realtime.ts:83-104`):** Strictly validates subscriptions:
  - `presence:org:<orgId>` → must equal `auth.orgId`
  - `entity:<orgId>:<type>:<uuid>:edits` → must equal `auth.orgId`
  - `notification:user:<userId>` → must equal `auth.userId`
- **`/api/yjs-sync` (`yjs-collab.ts:150-160`):** `yjs:init` verifies target entity belongs to `auth.orgId` (`resolveEntityOrg`), then pins `ydocId → { orgId, unsub }` in a per-connection `docSessions` map so subsequent `yjs:update`/`yjs:sync`/`yjs:cursor` messages cannot hijack another tenant's document.

---

## 3. RBAC Architecture: Permissions, System Roles & Critical Drift

### 3.1 Permission Catalog Drift (3 Conflicting Definitions!)

| Source File | Count | Discrepancy vs Ground Truth (`seed.rbac.ts`) |
| :--- | :-: | :--- |
| **`packages/db/src/seed.rbac.ts`** *(AUTHORITATIVE RUNTIME DB)* | **53** | Authoritative manifest upserted into `permissions` table at seed/bootstrap. Excludes removed Q2C keys (`invoices:*`, `products:*`, `sales-orders:*`). Includes `bid-scores:write`, `customFields:{read,write}`, `customObjects:{read,write}`, `tags:{read,write}`. |
| **`packages/shared/src/types/permissions.ts`** (`PERMISSION_KEYS`) | **59** | Contains all 53 active keys **PLUS 6 dead Quote-to-Cash keys** (`invoices:read/write`, `products:read/write`, `sales-orders:read/write`). Used by TypeScript `PermissionKey` type & `validateApiKeyScopes`. |
| **`packages/shared/src/types/rbac-matrix.ts`** (`RBAC_MATRIX`) | **53** *(wrong 53!)* | Contains the 6 dead Q2C keys AND **omits 7 active permissions** (`bid-scores:write`, `customFields:read/write`, `customObjects:read/write`, `tags:read/write`), **omits 8 of 14 seeded system roles**, omits `integrations:write` for `Sales Manager`/`AE`/`SDR`/`CS`, and wrongly grants `Customer Success` `kam:write` (while omitting `kam:read` for `AE` & `CS`)! |

**Canonical 53 Seeded Permissions (`packages/db/src/seed.rbac.ts:40-134`):**  
`accounts:{read,write}`, `activities:{read,write}`, `agents:{read,write}`, `audit-log:read`, `bid-scores:{read,write}`, `comments:{read,write}`, `companies:{read,write}`, `contacts:{read,write}`, `customFields:{read,write}`, `customObjects:{read,write}`, `documents:{read,write}`, `files:{read,write}`, `integrations:{read,write}`, `kam:{read,write}`, `leads:{read,write}`, `mcp:{read,write}`, `opportunities:{read,write}`, `proposals:{read,write}`, `reports:{read,write}`, `service-desk:{read,write}`, `settings:{read,write}`, `tags:{read,write}`, `tasks:{read,write}`, `territories:{read,write}`, `users:{read,write}`, `webhooks:{read,write}`, `workflows:{read,write}`. *(27 `:read`, 26 `:write` — `audit-log` is read-only.)*

### 3.2 Complete 14 Seeded System Roles Matrix (`packages/db/src/seed.rbac.ts:143-359`)

> **CRITICAL NAMING COLLISION:** `seed.rbac.ts` seeds **TWO** distinct system roles differing only by capitalization: **`Read-only`** (line 247, **includes `audit-log:read`**) and **`Read-Only`** (line 355, **excludes `audit-log:read`**). Because `userHasAnyRole()` (`apps/api/src/lib/rbac-decision-cache.ts:40`) matches role names with `mode: 'insensitive'`, `requireRole('Read-Only')` matches **both** roles, and `LEGACY_ROLE_ASSIGNMENTS` assigns `viewer`/`member` to `'Read-only'` (giving viewers `audit-log:read`!), whereas `STUB_ROLE_OVERRIDES` assigns `read-only`/`viewer` to `'Read-Only'`!

| # | System Role Name | Origin | Read Grants | Write Grants | Notable Anomalies / Risks |
| :-: | :--- | :--- | :--- | :--- | :--- |
| 1 | **`Admin`** | Core + Wave 4 | All 27 `:read` | All 26 `:write` | Auto-granted to Clerk `org:admin` via `ensureAdminRoleGrant` |
| 2 | **`Sales`** | Core | `accounts`, `activities`, `comments`, `companies`, `contacts`, `kam`, `leads`, `opportunities`, `proposals`, `reports`, `tags`, `tasks` | `accounts`, `activities`, `comments`, `contacts`, **`integrations`**, `kam`, `leads`, `opportunities`, `tags`, `tasks` | **Has `integrations:write` → can mint admin-scope API keys!** (See §3.4) |
| 3 | **`Presales`** | Core | `accounts`, `activities`, `bid-scores`, `comments`, `companies`, `contacts`, `documents`, `files`, `kam`, `opportunities`, `proposals`, `reports`, `tags`, `tasks` | `activities`, `bid-scores`, `comments`, `documents`, `files`, `kam`, `proposals`, `tags`, `tasks` | Core RFP & proposal persona |
| 4 | **`Finance`** | Core | `accounts`, `companies`, `contacts`, `reports`, `tags` | *(none)* | Read-only after Q2C removal |
| 5 | **`Manager`** | Core | All 27 `:read` | `activities`, `bid-scores`, `comments`, `kam`, `leads`, `opportunities`, `reports`, `tags`, `tasks`, `territories`, `workflows` | Has `audit-log:read` & `mcp:read` |
| 6 | **`Executive`** | Core | All 27 `:read` | *(none)* | Includes `audit-log:read` & `mcp:read` |
| 7 | **`Service Desk`** | Core | `accounts`, `activities`, `comments`, `companies`, `contacts`, `reports`, `service-desk`, `tags`, `tasks` | `activities`, `comments`, `service-desk`, `tags`, `tasks` | Post-sale support persona |
| 8 | **`Read-only`** *(lowercase `o`)* | Core | All `:read` except `mcp:read` (**26 keys, INCLUDES `audit-log:read`!**) | *(none)* | Collides case-insensitively with `#14 Read-Only`; leaks audit logs to default `member`/`viewer`! |
| 9 | **`External Partner`** | Core | `documents`, `proposals`, `tasks` | *(none)* | Restricted partner collaboration |
| 10 | **`Sales Manager`** | Wave 4 Spec | All 27 `:read` | `accounts`, `activities`, `comments`, `contacts`, **`integrations`**, `kam`, `leads`, `opportunities`, `reports`, `tags`, `tasks`, `territories`, `workflows` | **Has `integrations:write`** (can mint API keys) |
| 11 | **`Account Executive`** | Wave 4 Spec | `accounts`, `activities`, `comments`, `companies`, `contacts`, `kam`, `leads`, `opportunities`, `proposals`, `reports`, `tags`, `tasks` | `accounts`, `activities`, `comments`, `contacts`, **`integrations`**, `kam`, `leads`, `opportunities`, `proposals`, `tags`, `tasks` | **Has `integrations:write`** (can mint API keys) |
| 12 | **`SDR`** | Wave 4 Spec | `accounts`, `activities`, `comments`, `companies`, `contacts`, `leads`, `tags`, `tasks` | `activities`, `comments`, `contacts`, **`integrations`**, `leads`, `tags`, `tasks` | **Has `integrations:write` → Critical privilege escalation!** |
| 13 | **`Customer Success`** | Wave 4 Spec | `accounts`, `activities`, `comments`, `companies`, `contacts`, `kam`, `opportunities`, `reports`, `service-desk`, `tags`, `tasks` | `accounts`, `activities`, `comments`, `contacts`, **`integrations`**, `service-desk`, `tags`, `tasks` | **Has `integrations:write`**; note `rbac-matrix.ts` claims `kam:write`, `seed.rbac.ts` does NOT grant `kam:write` |
| 14 | **`Read-Only`** *(uppercase `O`)* | Wave 4 Spec | All `:read` except `mcp:read` & `audit-log:read` (25 keys) | *(none)* | Duplicates `#8 Read-only` with different `audit-log:read` grant |

### 3.3 Runtime Enforcement & Decision Caching

- **Helpers (`apps/api/src/plugins/rbac.ts`):**
  - `server.requirePermission(key)` — for `role === 'api'` checks `apiKeyScopeSatisfiesPermission(scopes, key)`; for human users calls `userHasPermission(orgId, userId, key)` against `UserRole → Role → RolePermission → Permission`. **Strictly NO `req.auth.role === 'admin'` fallback** (ADR-0001).
  - `server.requireRole(...allowed)` — rejects API keys unconditionally; checks `userHasAnyRole(orgId, userId, allowed)` (case-insensitive DB `Role.name`).
  - `server.requireHumanActor()` — rejects `role === 'api'` or `userId.startsWith('apikey:')`.
  - `server.hasPermission(req, key)` — non-throwing boolean check for conditional response field gating.
- **Decision Cache (`apps/api/src/lib/rbac-decision-cache.ts`):**
  - 30-second TTL, 20,000-entry true LRU (evicts oldest single key on overflow to prevent stampedes).
  - Race protection: bumps `invalidationEpoch` on every local or cross-replica Redis Pub/Sub invalidation (`rbac-decision:invalidate`); in-flight DB loads started before an epoch bump return their result to the caller without writing back to cache.
  - Invalidated on `POST/PATCH/DELETE /api/v1/roles`, user role assignment changes, and `ensureAdminRoleGrant`.
- **Exception to ADR-0001:** `apps/api/src/lib/rfp-visibility.ts:21-23` (`canViewAllRfps`) checks `req.auth.role === 'admin'` (legacy Clerk-derived claim) instead of DB `UserRole` — a user promoted solely via DB `/api/v1/roles` will NOT see org-wide RFPs.

### 3.4 Verified RBAC Vulnerabilities & Gaps

1. **CRITICAL — Horizontal/Vertical Privilege Escalation via API Key Minting (`apps/api/src/routes/dust-integration.ts:231-295`):**
   - `POST /api/v1/integrations/api-keys` ONLY gates on `preHandler: server.requirePermission('integrations:write')` — **no `requireRole('admin')`, no `requireHumanActor()`, and no check that requested `scopes` are a subset of the caller's own permissions!**
   - Because `seed.rbac.ts` grants `integrations:write` to **`Sales`, `Sales Manager`, `Account Executive`, `SDR`, and `Customer Success`** (presumably to allow personal Gmail/Outlook/SMS actions), **any SDR can mint an API key with `scopes: ["settings:write", "users:write", "audit-log:read", "webhooks:write", "mcp", "write"]`** and immediately invoke every permission-gated admin endpoint (e.g., `/orgs/:orgId/erasure`, `/orgs/:orgId/export`, `/audit-logs/export.xlsx`)!
2. **HIGH — Unprotected Authenticated Read Routes (Missing `requirePermission`):**
   - `GET /api/v1/governance-meetings` (`apps/api/src/routes/governance.ts:105-122`) has **no `preHandler` RBAC check** and no `canReadAccount` access-scope check — any authenticated user (including `External Partner` or API key with minimal scopes) can read any account's governance meetings.
   - `GET /api/v1/integrations/webhooks` (`apps/api/src/routes/dust-integration.ts:331-368`) has **no `preHandler` RBAC check** — any authenticated user can read `SyncEvent` logs.
   - `GET/POST /api/v1/settings/microsoft*` (`apps/api/src/routes/microsoft.ts`) and `GET /api/v1/integrations/{gmail,microsoft/mail}/oauth/*` carry no `preHandler` permission check (though scoped to `req.auth.userId`).
3. **MEDIUM — Unmintable `'kam'` MCP Scope via REST API (`apps/api/src/lib/api-key-scopes.ts:23-25`):**
   - `apps/mcp-server/src/tools/index.ts:103` requires exact scope `'kam'` for 4 KAM staging tools (`kam_ingest_transcript`, `kam_propose_session_draft`, `kam_update_task_status`, `kam_log_prospection`), yet `isApiKeyScope()` only accepts `'mcp'`, `'read'`, `'write'`, and `PermissionKey`s (`'kam:read'`/`'kam:write'`, NOT `'kam'`). Keys with `'kam'` scope cannot be created through `POST /api/v1/integrations/api-keys`.

---

## 4. Multi-Tenancy Isolation & Row-Level Visibility Scoping

### 4.1 Defense-in-Depth Tenant Isolation Layers

| Layer | Implementation | Enforcement Status & Known Limitations |
| :--- | :--- | :--- |
| **1. App Query Scoping** | Every route extracts `orgId` exclusively from `req.auth.orgId` (never request body/headers) and filters Prisma queries by `orgId`. IDOR lookups throw `404 Not Found` (not `403`) to avoid existence oracle (`THREAT-MODEL.md` IDOR-1). | Convention-based. Cross-tenant FK grafting defended via `tenantEntityBelongsToOrg` (`lib/tenant-ownership.ts`, covers 13 entity types) and `assertCompanyVisible`/`assertUserInOrg` (`routes/kam-access.ts`). |
| **2. Prisma Tenant-Scope Guard** | `packages/db/src/middleware/tenant-scope-guard.ts` inspects `where` for `orgId !== undefined` on all 151 org-scoped models. | **Defaults to `'off'`** (`env.ts:129`); production boot requires `'warn'` or `'enforce'` (`env.ts:406`). **Limitations:** `findUnique`/`findUniqueOrThrow`/`update`/`delete`/`upsert` are **REPORT-ONLY even in `enforce` mode**; raw SQL (`$queryRaw`/`$executeRaw`) bypasses it completely; `webhook-subscriptions.ts:308` omits `orgId` on `webhookDelivery.findMany` (would trip `enforce`). |
| **3. PostgreSQL Row-Level Security (RLS)** | **NOT IMPLEMENTED.** | No `ENABLE ROW LEVEL SECURITY` or `CREATE POLICY` exists in any of the 83 migrations. A compromised worker, raw SQL bug, or direct DB credential has cross-tenant visibility. |
| **4. Storage Key Isolation** | `keyBelongsToOrg(key, orgId)` (`files.ts`); `storageKey.startsWith('orgs/' + orgId + '/')` (`tenant-export.ts:148`); `path.resolve` traversal guard (`tenant-export.ts:212`). | Enforced on upload, finalize, download, and tenant export. |
| **5. Cache & Pub/Sub Isolation** | `redisCachePlugin` prefixes keys with `orgId:` (+ `scopeCacheTag` for scoped users); rate-limit keys use `u:<orgId>:<userId>`; WebSocket channels embed & verify `orgId`. | Prevents cross-tenant cache poisoning and realtime eavesdropping. |
| **6. Shared-Backend Exceptions** | `ERP_ENABLED=true` (`routes/erp-integration.ts`) proxies to **ONE global Odoo MCP sidecar** shared across all orgs (opt-in, default `false`). Similarly, `SILLAGE_*`, `APOLLO_*`, `ZOOM_*`, `DOCUSIGN_*`, and env-level `DUST_*` are deployment-wide, not per-org. | Multi-tenant SaaS deployments MUST keep `ERP_ENABLED=false` unless single-tenant or isolated per tenant. |

### 4.2 Access-Based Data Scoping (`UserGroup` — M7 / ADR-7)

Implemented in `apps/api/src/lib/access-scope.ts`, `apps/api/src/lib/account-access.ts`, `apps/api/src/routes/kam-access.ts`, and `apps/api/src/routes/user-groups.ts`:
- **Rule:** A user's visible country set is the union of `scopeCountries` (ISO-2) across all non-deleted `UserGroup` memberships. **Zero memberships OR membership in any `scopeAll: true` group = UNRESTRICTED** (back-compat default).
- **Empty `scopeCountries` + `scopeAll: false`** = **"own records only"**.
- **Opportunity Visibility (`applyOpportunityScope`):** Visible if `opportunity.country ∈ countries` OR `opportunity.territory.countryCodes` overlaps `countries` OR `opportunity.ownerId === userId`.
- **Account / Company Visibility (`applyCompanyScope` / `canReadAccount`):** Visible if `company.countryCode ∈ countries` OR `company.keyAccountOwnerId === userId` OR the company has at least one visible opportunity (also resolves legacy slug-based `accountId`/`customer` via parameterized `$queryRaw`).
- **Cache:** 60s in-process TTL (`MAX_CACHE_ENTRIES = 5,000`) with cross-replica invalidation via Redis Pub/Sub `access-scope:invalidate`.
- **Documented & Undocumented Scope Gaps:**
  - Enforced on Opportunity list/count/detail, Account Cockpit (`canReadAccount`), and KAM endpoints (`assertCompanyVisible`, `accessibleCompanyIds`).
  - **NOT enforced on:** `Lead`, `Contact`, `Task`, `GovernanceMeeting`, `ApiKey` REST callers (`userId = "apikey:<id>"` → explicitly unrestricted), and **all MCP server tools** (org-level key).

---

## 5. Encryption at Rest, Key Management & Data Privacy

### 5.1 Cryptographic Primitives Inventory

| # | Target Data | Code Module | Env Key(s) | Algorithm & Envelope Format | Rotation / Failure Mode |
| :-: | :--- | :--- | :--- | :--- | :--- |
| 1 | **CRM/KAM PII Fields** (`Contact.{email,phone}`, `Lead.{email,phone}`, `KamConsultant.email`) | `packages/shared/src/crypto/pii-field-cipher.ts` + `packages/db/src/middleware/pii-encryption.ts` | `PII_FIELD_ENCRYPTION=true` (required in prod) + `PII_ENCRYPTION_MASTER_KEY` (64 hex chars = 32 bytes) | **AES-256-GCM** with **per-org HKDF-SHA256** key (`salt=orgId`, `info='pii-field-v1'`), 12B random IV, 16B tag. Format: `enc:v1:<b64url-iv>:<b64url-tag>:<b64url-ct>`. Companion `emailHash`: `HMAC-SHA256(trim(lower(email)), orgKey)`. | Decrypt failure returns static mask (`***@***.***`, `***-***-****`) — never throws. Write without resolvable `orgId` throws loud. Migration/rollback scripts: `scripts/encrypt-existing-pii.ts`, `scripts/decrypt-pii-rollback.ts`. |
| 2 | **Per-User OAuth Tokens** (`IntegrationToken.{accessTokenEncrypted, refreshTokenEncrypted}`) | `packages/shared/src/crypto/token-cipher.ts` (`@bidstack/shared/token-crypto`) | `INTEGRATION_TOKEN_KEY` (64 hex chars = 32 bytes, required in prod) | **AES-256-GCM** (shared key, NO HKDF, NO version byte), 12B IV, 16B tag. Format: `base64url(iv \|\| tag \|\| ct)`. | Throws loud on missing key or GCM auth-tag failure. |
| 3 | **Org Secrets, Webhook Secrets & HubSpot OAuth State** (`IntegrationConfig.credentials.encrypted`, `WebhookSubscription.secret`, HubSpot `state`) | `packages/shared/src/utils/crypto.ts` (`@bidstack/shared/server-crypto`) | `INTEGRATION_TOKEN_KEY` (same 64-hex key!) | **AES-256-GCM** with version byte `0x01`, 12B IV, 16B tag. Format: `base64url(0x01 \|\| iv \|\| tag \|\| ct)`. Webhook lookup hash (`secretHash`): `HMAC-SHA256(key, "webhook-signing-secret-lookup-v1\0" \|\| secret)`. | `decryptWebhookSigningSecret` fails closed in prod (rejects plaintext `whsec_` unless `BIDSTACK_WEBHOOK_SECRET_PLAINTEXT_FALLBACK=true`). |
| 4 | **Y.js CRDT Binary Snapshots & Updates** (`YjsDocument.ydocBinary`, `YjsUpdate.update`) | `apps/api/src/services/yjs-persistence.service.ts:28-57` | `PII_FIELD_ENCRYPTION=true` + **`APP_SECRET`** *(UNVALIDATED!)* | **AES-256-GCM**, 12B IV, 16B tag. Layout: `Buffer.concat([iv, tag, ct])`. | **CRITICAL BUG:** Defaults to `'0'.repeat(64)` (all-zero key!) if `APP_SECRET` is unset, and `APP_SECRET` is missing from `env.ts`, `docker-compose.prod.yml`, and `infra/azure/main.bicep`! |
| 5 | **API Keys & Zapier Keys** (`ApiKey.hashedKey`, `ZapierApp.apiKeyHash`) | `apps/api/src/plugins/auth.ts:575`, `routes/dust-integration.ts:259`, `mcp-server/src/auth.ts:83`, `routes/integrations/zapier.ts:38` | None (one-way hash) | **Unsalted SHA-256** hex digest of 224-bit random `bidstack_<56hex>` token. | Shown once at creation; lookup by indexed hash. *(Contradicts `THREAT-MODEL.md:98` which falsely claims Argon2/bcrypt.)* |
| 6 | **BullMQ Apollo Job Signatures** | `apps/api/src/queues/company-enrich-apollo.ts`, `apps/worker/src/queues/company-enrich-apollo.ts` | `BIDSTACK_JOB_SIGNING_SECRET` (fallback `JOB_SIGNING_SECRET`; required in prod) | **HMAC-SHA256** hex over canonical JSON `{ orgId, companyName, domain }`. | Worker rejects unsigned/invalid jobs; API & worker fail boot in prod if missing. |
| 7 | **Demo Session Tokens** | `apps/api/src/plugins/demo-auth.ts:53-92` | `DEMO_SESSION_SECRET` | **HMAC-SHA256** base64url over base64url JSON `{ u, o, exp }` (2h TTL), verified with `timingSafeEqual`. | Only active in `DEMO_MODE=true`. |

### 5.2 Plaintext-at-Field-Level PII Inventory (Storage-Encryption-Only Scope)

Per `docs/security/pii-field-encryption.md` and direct schema audit, the following PII columns are **NOT field-encrypted** (protected only by DB storage encryption + access control):
- **`User.email`** (explicitly excluded — lacks `User.emailHash` migration; auth/assignment queries assume plaintext `citext`)
- **Explicitly accepted release-evidence scope (`docs/security/pii-field-encryption.md:126`):** `SmsMessage.{fromNumber, toNumber, body}`, `SmsConsent.phoneNumber`, `ActivityAttendee.email`, `CalendarEvent.attendees`, `KamSession.{transcriptText, attendees}`
- **Additional plaintext PII columns NOT listed in the release-evidence scope above:** `Booking.{attendeeName, attendeeEmail, attendeePhone}`, `EmailMessage.{fromEmail, toEmails, ccEmails, bodyText, bodyHtml}`, `CallSession.{participantEmails, transcriptText}`, `Reference.{contactName, contactEmail}`, `SignatureRequest.recipients` (JSON), `SignatureEvent.{recipientEmail, ipAddress, userAgent}`, `CalendarEvent.organizerEmail`, `Company.billingEmail`, `AiAssistantSession.{prompt, response}`, `Lead.intel` (JSON), `AuditLog.diff` (may include customer names/emails/IPs).

---

## 6. Public Endpoints & Inbound Webhook Security Catalog

Every route carrying `config: { public: true }` bypasses `authPlugin`:

| Route | File | Purpose | Auth / Anti-Abuse Mechanism | Verified Gaps / Issues |
| :--- | :--- | :--- | :--- | :--- |
| `GET /livez`, `/readyz`, `/health` | `routes/health.ts:276-321` | Liveness & readiness probes | Public; release commit/branch gated behind `METRICS_BEARER_TOKEN` | Clean |
| `GET /metrics` | `routes/health.ts:325-340` | Prometheus metrics | Returns **404** if `METRICS_BEARER_TOKEN` unset, **401** if wrong Bearer token | Clean |
| `GET /demo/status`, `POST /demo/session` | `routes/demo.ts:35-75` | Public demo sign-in (only registered when `DEMO_MODE=true`) | 5 req/min/IP rate limit; `SEC-1` resume-proof check; 500-org cap | Clean (strictly isolated from Clerk prod) |
| `POST /webhooks/dust` | `routes/webhooks.ts:124-276` | Dust AI inbound events | 100/min rate limit; custom raw-body JSON parser; requires `x-dust-event-id` + `x-dust-timestamp` (±5 min); HMAC `verifyDustSignature` (`DUST_WEBHOOK_SECRET`); Redis 7-day `SET NX` dedup (10k Map fallback); org derived from `WebhookSubscription.secretHash` + payload org cross-check | Single global `DUST_WEBHOOK_SECRET` matched to subscription `secretHash` |
| `POST /webhooks/clerk` | `routes/webhooks-clerk.ts:97-165` | Clerk org bootstrap | 60/min; custom raw-body JSON parser; Svix HMAC-SHA256 (`CLERK_WEBHOOK_SECRET`, ±5 min, `timingSafeEqual`) | Clean |
| `POST /signatures/webhook/docusign` | `routes/signatures.ts:285-304`, `signature.service.ts:263-340` | DocuSign Connect events | Custom raw-body parser; fail-closed HMAC-SHA256 (`DOCUSIGN_WEBHOOK_HMAC_KEY`, `X-DocuSign-Signature-1`, `timingSafeEqual`); atomic DB idempotency claim | **DocuSign OAuth hardcodes sandbox `account-d.docusign.com` (`signature.service.ts:78,92`)!** |
| `POST /integrations/zoom/webhook` | `routes/integrations/calls-webhooks.ts:48-147`, `zoom.service.ts:182-222` | Zoom call/recording events | `x-zm-signature` + `x-zm-request-timestamp` (±5 min) HMAC-SHA256 (`ZOOM_SECRET_TOKEN`); URL validation rejects `:` to block signing oracle | **BUG:** Sets `config: { rawBody: true }` without `@fastify/raw-body` registered → falls back to `JSON.stringify(req.body)`! Also `url_validation` has no signature check. |
| `POST /integrations/teams/webhook` | `routes/integrations/calls-webhooks.ts:160-234` | MS Graph Teams call notifications | Looks up `GraphSubscription` by `subscriptionId`, verifies `clientState` with `timingSafeEqual`, derives `orgId` from stored row | Validation handshake echoes `req.query.validationToken` as `text/plain` |
| `POST /integrations/twilio-voice/webhook` | `routes/integrations/calls-webhooks.ts:246-337` | Twilio Voice status/recording | `X-Twilio-Signature` verified via `validateTwilioVoiceSignature` | Clean |
| `POST /integrations/twilio-voice/twiml/:callSessionId` | `routes/integrations/calls-webhooks.ts:344-389` | TwiML XML generator | Validates `X-Twilio-Signature` **only if header is present** | **BUG (`L366`):** `if (signature && !validate...)` — **omitting `X-Twilio-Signature` bypasses validation!** (Low impact today: returns static XML.) |
| `POST /integrations/twilio/webhook/{status,inbound}` | `routes/integrations/twilio.ts:43-174` | Twilio SMS status & STOP opt-out | Requires `X-Twilio-Signature`; resolves org by Twilio number / `MessageSid`; per-org auth token validation | Clean |
| `POST /integrations/slack/commands` | `routes/integrations/slack-commands.ts:70-117` | `/bidstack` slash commands | Scoped raw urlencoded parser; `X-Slack-Signature` + timestamp (±5 min) HMAC-SHA256 (`SLACK_SIGNING_SECRET`, `timingSafeEqual`) | Clean |
| `POST /integrations/slack/events` | `routes/integrations/slack.ts:389-425` | Slack Events API | `X-Slack-Signature` + timestamp HMAC-SHA256 | **BUG (`L404`):** Signs `JSON.stringify(req.body)` instead of raw request body (no raw-body parser registered here). |
| `GET/POST /integrations/microsoft/webhook` | `routes/integrations/microsoft-webhook.ts:54-155` | MS Graph mail notifications | GET handshake echoes `validationToken`; POST looks up `GraphSubscription` and verifies `clientState` via `timingSafeEqual` | Clean |
| `POST/DELETE/GET /zapier/*` (5 routes) | `routes/integrations/zapier.ts:64-263` | Zapier REST-hooks & polling | Bearer SHA-256 lookup against `ZapierApp.apiKeyHash`; `isPublicHostname` on `targetUrl` | **Gap (`L114`):** Allows `http://` (not HTTPS-only) and skips DNS resolution check at registration. |
| `GET /migrations/hubspot/callback` | `routes/migrations-hubspot.routes.ts:133-175` | HubSpot OAuth callback | AES-256-GCM encrypted `state` (`decryptSecret`) containing `{ orgId, userId, ts }` with 10-min TTL | *(Compare: Gmail & MS Mail callbacks in `gmail.ts:111`, `microsoft-mail.ts:113` omit `config: { public: true }` — browser redirects from Google/MS will 401!)* |
| `GET/POST /sign/:token` | `routes/public-sign.ts:27-111` | INTERNAL e-signature page | 256-bit random hex `providerRequestId` token; captures IP + UA | **Doc-vs-Code Gap:** Header comment claims `10/IP/hour` rate limit, but **no route-level `rateLimit` is configured**. |
| `GET/POST /public/nps/:token`, `POST /nps/surveys/:id/respond` | `routes/public-nps.ts`, `routes/cs.ts:215-246` | Public NPS survey form & JSON API | HMAC-signed token matched via `NpsSurvey.tokenHash`; server HTML escaped (`escapeHtml`), zero inline JS | Clean |
| `GET /booking-pages/:slug/availability`, `POST .../bookings`, `GET /bookings/:id/cancel` | `routes/bookings-public.ts` | Public meeting scheduler | Availability 60/min/IP; create 5/hr/IP (`PUBLIC_BOOKING_RATE_LIMIT_MAX`); UUID `cancelToken` | `BookingPage.slug` is unique per-org, not globally — public lookup by bare `slug` can collide across orgs! |
| `GET /track/email/open/:token`, `/click/:token` | `routes/track.ts:41-154` | Email open pixel & click redirect | 24-byte random `EmailTrackingPixel.token` verified in DB before redirect; http/https protocol check | **Doc-vs-Code Gap:** Comment claims redirect allowlist, but **no allowlist exists** (leaked token = open redirect). Parses raw `x-forwarded-for` (`L49`) instead of Fastify `req.ip`. |
| `GET /logo`, `GET /exchange-rates` | `routes/company-logo.ts`, `routes/exchange-rates.ts` | Logo proxy & FX rates | `/logo` allows only fixed CDN URLs + regex slug `[a-z0-9-]+`; `/exchange-rates` 300/min/IP + 1h cache | Clean |

---

## 7. AI Security, SERUM Control Plane, SSRF & Sandboxing

### 7.1 SERUM AI & Connector Runtime Control Plane

Implemented in `packages/db/src/serum-runtime-policy.ts` (1,578 lines), `apps/api/src/routes/serum.ts` (2,261 lines), `apps/api/src/lib/serum-connector-policy.ts`, and `apps/mcp-server/src/serum-policy.ts`:
- **9 Governed Policy Domains:** `agents`, `loops`, `tools`, `connectors`, `model_router`, `dust_mcp_gateway`, `retrieval`, `prompt_library`, `evals_quality_gates` (each stored versioned per `(orgId, configType, configKey, environment, version)` in `SerumConfigVersion`).
- **Fail-Closed Default:** Every `checkSerum*RuntimePolicy()` returns `allowed: false` (`not_configured` or `disabled`) if no active published policy exists for the org/environment (`SERUM_CONFIG_ENVIRONMENT`, default `'dev'`).
- **Secret-Reference Hygiene (`routes/serum.ts:142-233`):** `assertNoRawSecretMaterial()` recursively rejects keys matching `/(api[_-]?key|password|private[_-]?key|credential|secret)$/i` in `configJson` unless in `ALLOWED_SECRET_REFERENCE_KEYS` (`secretRef`, `secretRefs`, etc.).
- **High-Risk Approval Gate:** 8 of 9 config types require explicit approval (`approvalStatus = 'required'`) + audit reference before activation (`routes/serum.ts:151-160`).
- **Connector Connection-Test Gate:** Requires a fresh `SerumConnectorConnectionTest` row (< 30 days old) before enabling connector calls (`erp-integration.ts`, `webhook-subscriptions.ts`, Gmail/Graph/Twilio connectors).
- **Verified SERUM Bugs:**
  1. **MCP Dry-Run Bypass (`apps/mcp-server/src/serum-policy.ts:24`):** `assertSerumAllowsMcpToolCall` hardcodes `dryRun: true`, permanently bypassing SERUM's `requireDryRunForWriteTools` gate!
  2. **Tool Scope Drift (`packages/db/src/serum-runtime-policy.ts:87-121,951`):** `MCP_TOOL_SCOPES` omits `sales_toolkits_list`, so the fallback `?? 'write'` misclassifies this read-only tool as `'write'`. Conversely, the 4 `'kam'` tools (`kam_ingest_transcript`, `kam_propose_session_draft`, `kam_update_task_status`, `kam_log_prospection`) have scope `'kam'`, so `scope === 'write' && !tools.allowWriteTools` does NOT block them when write tools are disabled (they remain subject to `allowedTools` allowlist).

### 7.2 Prompt Injection Defense, NDA Confidentiality Gate & Dead PII Detector

- **Prompt Injection XML Envelope (ACTIVE):** `apps/api/src/lib/prompt-safety.ts` and mirror `apps/worker/src/lib/prompt-safety.ts` (`escapeXml` + `buildAgentUserMessage`) wrap untrusted RFP/web/user text in `<untrusted_document>` / `<untrusted_user_input>` with explicit `<system_directive>` data-only instructions. Actively wired into `dust-agent.service.ts` and 6 worker queues (`rfp-requirement-extract`, `rfp-section-draft`, `rfp-compliance-fill`, `rfp-legal-scan`, `rfp-qa-review`, `competitor-research`).
- **NDA Tier-D Confidentiality Gate (ACTIVE, FAIL-CLOSED):** `isDocumentAiSafe(documentVersionId, orgId)` (`apps/worker/src/queues/rfp-requirement-extract.helpers.ts:256-280`, re-checked in `rfp-legal-scan.ts:281` against TOCTOU) blocks any document whose parent `BidDocument.metadata.ndaTier === 'D'` (or whose parent cannot be loaded) from being sent to any LLM/Dust processor. Deliberately omits `documentVersionId` from false-path logs to avoid leaking existence of Tier-D files.
- **Pre-LLM Regex PII Detector (DEAD CODE!):** `apps/api/src/lib/pii-detector.ts` (`detectPii`, `assertNoPii` checking phone, passport, creditCard, email, French NIR, IBAN) has **ZERO non-test call sites** anywhere in `apps/` or `packages/`.

### 7.3 Document Parser Sandbox (`apps/worker/src/lib/extract-text-sandbox.ts`)

Defends worker processes against decompression bombs, parser CVEs (`pdf-parse@2.4.5`, `mammoth`, `node-pptx-parser`), and infinite loops:
- **PDFs:** Isolated child process (`spawn(process.execPath, ['--max-old-space-size=256', ...])`), 90s wall-clock kill timeout (`EXTRACT_TIMEOUT_MS = 90_000`), max stdout cap (`max(inputBytes * 4, 20 MiB)`).
- **DOCX/PPTX/Other:** `worker_threads.Worker` with zero-copy `ArrayBuffer` transfer, `resourceLimits.maxOldGenerationSizeMb: 256`, and 90s `worker.terminate()`.

### 7.4 SSRF Defenses & Outbound Communication Caps

- **SSRF Controls:**
  - String & IP-range validator (`packages/shared/src/utils/webhook-url.ts`): blocks `localhost`, `*.local`, `0/8`, `10/8`, `127/8`, `169.254/16`, `172.16/12`, `192.168/16`, `100.64/10` (CGNAT), IPv6 `::1`, `::`, `fc00::/7`, `fe80::/10`, and dotted + hex IPv4-mapped IPv6 (`::ffff:127.0.0.1`, `::ffff:7f00:1`). `assertSafeWebhookUrl` also enforces `https:`.
  - DNS-resolution gate (`packages/shared/src/server/safe-outbound-fetch.ts`): `assertUrlResolvesPublic` resolves all A/AAAA records via `node:dns/promises` and rejects if any IP is non-public. `createSafeFetch` throws synchronously if `redirect` is omitted or `'follow'` (forcing `'manual'` or `'error'`). Wired in `dust-credentials.routes.ts:128`, `webhook-subscriptions.ts:427` (`redirect: 'error'`), and worker `safe-research-fetch.ts`.
  - **Residual SSRF Gaps:** (1) No socket connect-time IP pinning via custom undici dispatcher (theoretical sub-ms DNS rebind window, documented in `safe-outbound-fetch.ts:10-13`); (2) `routes/integrations/zapier.ts:114` only runs `isPublicHostname()` (allows `http://`, no DNS check); (3) `agent-provider-credentials.routes.ts:168` allows `localhost` for `gemma` in non-prod and checks string hostname on PUT without DNS check at save time.
- **Outbound Email/SMS Abuse & Spend Caps (`apps/api/src/lib/outbound-communication-guard.ts`):**
  - Atomic Redis Lua script reserves daily UTC quotas before Gmail/Graph/Twilio egress (with rollback on send failure):
    - Email defaults: `500/user/day`, `50,000/org/day`.
    - SMS defaults: `100/user/day`, `10,000/org/day`, org cost cap `$500/day` (`500_000_000n` micros at `8_000n` micros/segment).
  - Fails closed (`503`) in production when Redis is down (`OUTBOUND_COMM_REDIS_REQUIRED=true`).

---

## 8. HTTP Hardening, Logging, Audit Trails & GDPR / EU AI Act Compliance

### 8.1 HTTP & Application Middleware Stack (`apps/api/src/server.ts`)

| Control | Implementation & Verified Values |
| :--- | :--- |
| **Security Headers** | `@fastify/helmet` (`contentSecurityPolicy: false`, HSTS 1y `includeSubDomains; preload`, `COEP: true`, `COOP: true`, `CORP: cross-origin`, `X-Frame-Options: DENY`, `nosniff`, `dnsPrefetchControl: false`, `referrerPolicy: strict-origin-when-cross-origin`) + `plugins/security-headers.ts` owning CSP (`default-src 'self'`, prod `script-src 'self' 'sha256-zMrO0O5IHYc57MwPohPXPYLWREEfnFUG550rxUn/8RA='`, `style-src 'self' 'unsafe-inline' fonts.googleapis.com`, `img-src 'self' data: https:`, explicit `connect-src` allowlist, `object-src 'none'`, `frame-ancestors 'none'`, `base-uri 'self'`, `form-action 'self'`, `upgrade-insecure-requests`) & `Permissions-Policy` (camera/mic/geo/payment/usb/sensors disabled). |
| **CORS** | `server.ts:155-166`: Exact origin allowlist built from `PUBLIC_BASE_URL` (`lib/cors-origins.ts`); explicitly rejects loopback origins in production; `credentials: true`. |
| **Rate Limiting** | API (`server.ts:223-268`): 120 req/min prod (`API_RATE_LIMIT_MAX`), 10,000/min dev/test; partitioned per-user `u:<orgId>:<userId>` (IP fallback for public routes); **Redis mandatory in prod** (`RATE_LIMIT_REDIS_REQUIRED=true`, fails boot if disconnected); optional per-org cap `API_RATE_LIMIT_PER_ORG_MAX` (default `0` = off). MCP (`apps/mcp-server/src/server.ts` + `hourly-rate-limit.ts`): 60/min + 600/hr Redis sliding window per API key hash, **fail-closed in prod** (`MCP_RATE_LIMIT_FAIL_CLOSED`). |
| **Timeouts & Body Limits** | `bodyLimit: 10 MiB` (file upload route cap `50 MiB`), `REQUEST_TIMEOUT_MS = 30s`, `KEEPALIVE_TIMEOUT_MS = 65s`, per-provider outbound HTTP timeouts (`10s–45s`). |
| **Idempotency** | `plugins/idempotency.ts`: 24h Redis cache + 30s NX lock scoped by `idempotency:<userId>:<key>`, SHA-256 fingerprint of `METHOD PATH canonicalBody` (409 on payload mismatch), **fail-closed (503) in prod** when Redis unreachable. |
| **Query DoS Guard** | `plugins/query-guard.ts`: AsyncLocalStorage per-request Prisma tracker; rejects unbounded `findMany` with `400` by default (`QUERY_GUARD_REJECT=true`), logs slow queries `>500ms`, flags N+1 `>10` identical calls. |
| **Error Sanitization** | `plugins/error-handler.ts`: Maps Zod → 400, Prisma `P2002` → 409, `P2025` → 404, `P2003` → 400, timeouts → 504, OAuth lock → 503; returns generic `{ statusCode: 500, message: 'Something went wrong' }` for all 5xx (no stack traces/internals leaked). |
| **Log & Telemetry Privacy** | Pino `redact` (`server.ts:81-99`, `remove: true`) strips `authorization`, `cookie`, `x-api-key`, `x-clerk-session`, `x-bidstack-sentry-smoke-token`, `set-cookie`, `*.bearerToken`, `*.apiKey`, `*.password`, `*.secret` + `privacyLogSerializers`/`privacyLogHooks`. Sentry (`lib/sentry-privacy.ts`) recursively redacts 68 PII/secret field names + regex scrubs emails, phones, Bearer/API tokens, and URL query params. |

### 8.2 Audit Trails, GDPR & EU AI Act Controls

- **General Audit Log (`AuditLog` / `audit_log`):**
  - Written transactionally on core CRM/RBAC/credential/webhook/erasure mutations, auth events (`auth-audit.ts`: `auth.login`, `auth.login_failed`, `auth.role_change`), 1%-sampled MCP calls (`apikey.used`), and automatically by `plugins/mutation-audit.ts` (`onResponse` safety-net across 65 `/api/v1/*` route prefixes logging `http.mutation.success` on 2xx and `http.mutation.denied` on 403).
  - App-layer insert-only via `packages/db/src/middleware/audit-immutability.ts` (disabled in tests; **no DB trigger / `REVOKE UPDATE, DELETE` yet**).
  - Exportable as Excel workbook (`GET /api/v1/audit-logs/export.xlsx`, gated by `audit-log:read`, 10/min, self-audits `audit_log.export.xlsx`, scans up to 10,000 rows).
- **EU AI Act Art. 50 / GDPR Art. 22 AI Audit (`AiInvocation` / `ai_invocations`):**
  - `apps/api/src/lib/ai-audit.ts`: SHA-256 hashes full prompt & response; stores only 200-char snippets stripped of email/phone regexes. Non-fatal on write failure.
  - **Retention Enforcement (GDPR Art. 5(1)(e)):** `apps/worker/src/queues/ai-audit-retention.ts` runs daily at 03:30 UTC (`AI_AUDIT_RETENTION_CRON`), deleting rows older than `AI_AUDIT_RETENTION_DAYS` (default 90) via raw SQL `DELETE ... ctid IN (... LIMIT 5000)` (up to 1,000 batches/run).
- **GDPR Art. 17 Right to Erasure (`POST /api/v1/orgs/:orgId/erasure`, `routes/erasure.ts`):**
  - Gated by `settings:write` + same-org check (20 req/min). Idempotently anonymizes `Contact` or `Lead` (including already soft-deleted rows via `deletedAt: { not: undefined }` bypass) to deterministic tombstones (`Erased subject`, `erased+<16hex>@erased.invalid`, `phone: null`, `Lead.intel: JsonNull`), scrubs `ActivityAttendee.email = null`, soft-deletes, and writes `gdpr.erasure` audit row.
  - **Verified Gaps:** (1) Missing `requireHumanActor` — an API key with `settings:write` causes `auditLog.userId` UUID `P2023` failure; (2) when `PII_FIELD_ENCRYPTION=false`, `emailHash` is NOT cleared; (3) uses `.invalid` tombstone email instead of `NULL` (contradicting `docs/security/pii-field-encryption.md:174-179`); (4) does not erase `KamConsultant`, `Booking`, `SmsMessage`, `CallSession`, `EmailMessage`, or `User`.
- **GDPR Art. 20 Data Portability (`POST/GET /api/v1/orgs/:orgId/export(s)`, `routes/tenant-export.ts`):**
  - Gated by `settings:write` + same-org check (5 req/min on POST). Single-flight per org (`pending|running` returns existing 200); worker streams gzipped NDJSON to `orgs/<orgId>/...` storage key; serves time-limited S3 signed GET or authenticated local stream.
  - **Verified Gap:** Missing `requireHumanActor` — an API key passes `requestedById: "apikey:<id>"` into a `User` UUID FK column (`tenant-export.ts:60`), failing with FK/UUID error.

---

## 9. Infrastructure, Container, Boot Validation & CI/CD Security Posture

### 9.1 Production Boot-Time Fail-Fast Guards (`apps/api/src/env.ts:338-445` & `apps/worker/src/lib/production-env.ts`)

When `NODE_ENV=production`, `apps/api` refuses to boot unless ALL hold:
- `PUBLIC_BASE_URL` uses `https:` and is not loopback (`localhost`, `127.*`, `0.*`, `::1`).
- `REDIS_URL` uses `redis:`/`rediss:` and is not loopback.
- `STORAGE_DRIVER=s3` + `S3_BUCKET` set (exempt only in `DEMO_MODE=true`).
- `INTEGRATION_TOKEN_KEY` is 64 hex chars (32 bytes).
- `PII_FIELD_ENCRYPTION=true` AND `PII_ENCRYPTION_MASTER_KEY` is 64 hex chars.
- `BIDSTACK_JOB_SIGNING_SECRET` (or `JOB_SIGNING_SECRET`) is set.
- `BIDSTACK_TENANT_SCOPE_GUARD` is `'warn'` or `'enforce'` (cannot be `'off'`).
- `SERUM_DEMO_MODE_ENABLED !== 'true'`.
- Enabled integration flags (`INFOSEARCH_ENABLED`, `LMS_360L_ENABLED`, `ERP_ENABLED`) fail closed if their required URL/API keys are absent.

### 9.2 Container & Deployment Hardening

- **`Dockerfile`:** Multi-stage Node 24 Alpine builds; strips `npm`, `npx`, `corepack`, `pnpm`, `yarn` binaries & caches from runtime layers (`migrate`, `api`, `worker`, `mcp-server`) to reduce post-exploitation tooling; runs as non-root `bidstack` user (`nginxinc/nginx-unprivileged:alpine` for `web`). Dedicated one-shot `migrate` image runs `scripts/run-safe-migrate-deploy.mjs`, requiring a fresh pre-migrate backup proof JSON (`BIDSTACK_MIGRATE_BACKUP_PROOF`) in production.
- **`docker-compose.prod.yml`:** Requires `REDIS_PASSWORD` (`--requirepass`), `pgvector/pgvector:pg16`, mandatory encryption & S3 vars, memory limits. **Config Drift Bugs:** `api` service omits `BIDSTACK_TENANT_SCOPE_GUARD`, `BIDSTACK_JOB_SIGNING_SECRET`, and `APP_SECRET` (would fail `env.ts` boot validation or trigger Y.js zero-key fallback!).
- **`infra/azure/main.bicep` (Review-Only Draft — NOT Deployed/Validated):** Enterprise VNet-injected ACA + Private Postgres Flexible (Entra admin + PgBouncer + 35d geo-redundant backup) + Redis Premium Private Endpoint (TLS 1.2+, `noeviction`, AOF) + Key Vault (RBAC, soft-delete, purge protection, public access disabled, private endpoint) + Front Door Premium WAF (`Prevention`, DRS 2.1 + BotManager 1.0) + internal-only MCP ingress. **Config Drift Bugs:** (1) `sharedEnv` omits `BIDSTACK_TENANT_SCOPE_GUARD` and `APP_SECRET`; (2) `apiApp` ingress has `ipSecurityRestrictions: []` (direct ACA origin bypasses Front Door WAF); (3) ACA DB connection strings (`L397-401`) still embed static `pgAdminLogin:pgAdminPassword` instead of Managed Identity Entra tokens despite comments claiming otherwise!

### 9.3 CI/CD Security Gates (`.github/workflows/`)

| Workflow | Tool & Scope | Enforcement |
| :--- | :--- | :--- |
| `gitleaks.yml` | Full-history secret scan (`fetch-depth: 0`, `.gitleaks.toml`) on push & PR | **Blocking** |
| `semgrep.yml` | SAST (`p/typescript`, `p/owasp-top-ten`, `p/secrets`, `p/javascript`, `p/dockerfile`) | **Blocking on ERROR** (WARNING/INFO to SARIF) |
| `dependency-review.yml` | PR dependency CVE check (`fail-on-severity: high`) | **Blocking** |
| `ci.yml` | `pnpm audit --audit-level high` + `scripts/check-secrets.sh --full` + security/penetration tests | **Blocking** |
| `supply-chain.yml` | Checkov (Dockerfile/Compose/Bicep) + Trivy fs (`vuln,secret,misconfig`, CRITICAL/HIGH) | **Advisory only** (`soft_fail: true`, `exit-code: '0'`) |

---

## 10. Documentation vs Code Contradictions Register

| Document Claim | Verified Ground Truth in Source Code |
| :--- | :--- |
| `docs/security/THREAT-MODEL.md:98`: *"API keys store an Argon2/bcrypt hash"* | Plain unsalted **SHA-256** (`auth.ts:575`, `dust-integration.ts:259`, `mcp-server/src/auth.ts:83`). |
| `docs/security/THREAT-MODEL.md:110`: *"Clerk session check (live revocation propagation)"* | Stateless JWT verification + **60s in-memory `authCache`** (`auth.ts:73,558-568`); zero live Clerk session API checks. |
| `docs/security/THREAT-MODEL.md:44,52`: Lists `Quote`, `Invoice`, `SalesOrder`, `Stripe` | Quote/Invoice/SalesOrder dropped in migration `20260612001000`; Stripe is not integrated. |
| `docs/security/THREAT-MODEL.md:201`: Helmet CSP at `server.ts:137` | `server.ts:136` sets `contentSecurityPolicy: false`; CSP lives in `plugins/security-headers.ts`. |
| `docs/security/THREAT-MODEL.md:226`: *"Per-tenant encryption-at-rest keys — Planned"* | Implemented via HKDF-SHA256 in `pii-field-cipher.ts` (for 3 models). |
| `packages/db/src/index.ts:41` & `infra/azure/main.bicep:61`: *"auto-encrypt Contact/Lead/User PII"* | `User.email` is **explicitly excluded** (`pii-encryption.ts:19-20`). |
| `apps/api/src/routes/public-sign.ts:10`: *"Rate-limited aggressively: 10 attempts per IP per hour"* | **No route-level `rateLimit` configured** (`public-sign.ts:30,81`). |
| `apps/api/src/routes/track.ts:14`: *"Redirect targets validated against an allowlist"* | **No allowlist** — redirects to any `http:`/`https:` URL for any valid token (`track.ts:141-152`). |
| `packages/shared/src/types/rbac-matrix.ts`: 6 roles, 53 permissions (with Q2C, `Customer Success` has `kam:write`) | `packages/db/src/seed.rbac.ts` seeds **14 roles** and a **different 53 permissions** (no Q2C; `Customer Success` has no `kam:write`; non-admins have `integrations:write`). |
| `apps/api/src/routes/erasure.ts:119` vs `docs/security/pii-field-encryption.md:174-179` | Runbook mandates `NULL` for erased emails; code writes deterministic `erased+<hash>@erased.invalid` tombstones. |

---

## 11. Prioritized Security Findings & Hardening Recommendations (incl. Odoo Rebuild Guidance)

| Severity | Finding | Evidence | Remediation / Odoo Rebuild Rule |
| :-: | :--- | :--- | :--- |
| **CRITICAL** | **RBAC Privilege Escalation via API Key Creation:** Any role with `integrations:write` (`SDR`, `Sales`, `AE`, `CS`, `Sales Manager`) can mint an API key holding `settings:write`, `users:write`, `audit-log:read`, or `mcp`+`write`. | `routes/dust-integration.ts:231-295`, `seed.rbac.ts:165,267,302,323,347` | Gate `POST/DELETE /api-keys` with `requireRole('admin')` + `requireHumanActor()`, enforce scope-subset validation, and split personal OAuth/SMS scopes from org-admin integration management. |
| **CRITICAL** | **Y.js Silent All-Zero Encryption Key Fallback (3 Copies):** When `PII_FIELD_ENCRYPTION=true` (mandatory in prod), unset `APP_SECRET` silently encrypts/decrypts CRDT docs with 32 zero bytes (`0x00...00`) across API persistence, merge, and worker compaction. | `services/yjs-persistence.service.ts:28-31`, `services/yjs-merge.service.ts:32`, `apps/worker/src/queues/yjs-compaction.ts:40`, `env.ts`, `docker-compose.prod.yml`, `main.bicep` | Reuse `PII_ENCRYPTION_MASTER_KEY` with HKDF per-org derivation (or validate `APP_SECRET` as 64-hex in `env.ts` & `worker/production-env.ts` and inject via Key Vault/compose). Fail loud if missing. |
| **HIGH** | **No Database-Level Tenant RLS or Audit Immutability:** `tenant-scope-guard` is app-layer only (`findUnique`/`update`/`delete`/`upsert` report-only, raw SQL exempt); `AuditLog` immutability is app-layer only. | `tenant-scope-guard.ts`, `audit-immutability.ts`, `migrations/` | In Odoo/Postgres rebuild, enforce **PostgreSQL RLS / Odoo `ir.rule` multi-company record rules** on every model + DB trigger / `REVOKE UPDATE, DELETE` on `audit_log`. |
| **HIGH** | **SERUM MCP Dry-Run Gate Bypassed & Tool Scope Drift:** `dryRun: true` hardcoded on all MCP tool calls; `sales_toolkits_list` omitted from `MCP_TOOL_SCOPES`; `'kam'` scope unmintable via REST. | `apps/mcp-server/src/serum-policy.ts:24`, `serum-runtime-policy.ts:87-121,951`, `api-key-scopes.ts:24` | Unify MCP tool registry & SERUM scope table from a single shared source; implement real dry-run or remove false-sense-of-security flag; allow admin minting of `'kam'` scope. |
| **HIGH** | **Role Naming Collision (`Read-only` vs `Read-Only`) + Stale `rbac-matrix.ts`:** Default `member`/`viewer` receives `Read-only` which grants `audit-log:read`! | `seed.rbac.ts:247,355,371-372`, `rbac-decision-cache.ts:40`, `rbac-matrix.ts` | Collapse to one canonical RBAC manifest driving seed, API, and UI; remove `audit-log:read` from default viewer role. |
| **HIGH** | **Webhook Raw-Body & Signature Bugs:** Zoom (`/zoom/webhook`) & Slack Events (`/slack/events`) hash `JSON.stringify(req.body)` instead of raw bytes; Twilio TwiML skips validation if header omitted; DocuSign hardcodes sandbox host `account-d.docusign.com`. | `calls-webhooks.ts:52,74,366`, `slack.ts:404`, `signature.service.ts:78,92` | Register scoped raw-body parsers on Zoom & Slack Events; require `X-Twilio-Signature` unconditionally on TwiML; make DocuSign OAuth host configurable (`DOCUSIGN_AUTH_HOST`). |
| **MEDIUM** | **Missing Route Gates & Broken OAuth Callbacks:** `GET /governance-meetings` and `GET /integrations/webhooks` lack RBAC `preHandler`; Gmail & MS Mail OAuth callbacks lack `public: true` (browser redirect 401); `erasure.ts` & `tenant-export.ts` lack `requireHumanActor`. | `governance.ts:105`, `dust-integration.ts:331`, `gmail.ts:111`, `microsoft-mail.ts:113`, `erasure.ts:136`, `tenant-export.ts:60` | Enforce explicit RBAC + `canReadAccount` on governance; migrate Gmail/MS Mail callbacks to encrypted `state` + `public: true` like HubSpot; enforce `requireHumanActor` on erasure/export. |
| **MEDIUM** | **Dead Pre-LLM PII Gate & Unencrypted Additional PII:** `pii-detector.ts` is dead code; 10+ tables store plaintext PII beyond the documented release-evidence scope; `erasure.ts` skips `KamConsultant`/`Booking`/`SmsMessage` and leaves `emailHash` when encryption is off. | `lib/pii-detector.ts`, `schema.prisma`, `erasure.ts` | Wire PII scrubbing/blocking before LLM calls; expand DSAR/erasure scope; align release evidence with full plaintext PII catalog. |
| **MEDIUM** | **Deployment Config Drift (ACA / Compose):** `BIDSTACK_TENANT_SCOPE_GUARD` missing in `docker-compose.prod.yml` and `main.bicep`; `main.bicep` leaves `ipSecurityRestrictions: []` and uses static PG admin passwords instead of Entra tokens. | `docker-compose.prod.yml`, `infra/azure/main.bicep:397-401,591` | Lock ACA ingress to Front Door Private Link / `AzureFrontDoor.Backend` + `X-Azure-FDID`; set `BIDSTACK_TENANT_SCOPE_GUARD=enforce` in both manifests; wire Managed Identity PG token auth. |
| **LOW** | **Public Route Hardening:** Add explicit `rateLimit` to `/sign/:token`, HMAC-sign `/track/email/click/:token?url=...`, use `req.ip` on `/track/email/open`, enforce HTTPS+DNS SSRF checks on Zapier `targetUrl`, and make `BookingPage.slug` globally unique (or org-prefixed in public URLs). | `public-sign.ts`, `track.ts`, `zapier.ts`, `bookings-public.ts` | Address directly before public multi-tenant launch. |

---

## 12. Verified Facts vs Assumptions / Unknowns

- **Verified Facts:** Every auth flow, RBAC role/permission discrepancy, middleware behavior, crypto envelope, SERUM policy rule, webhook signature check, boot guard, and CI workflow above was verified directly from source code.
- **Assumptions / Unknowns:**
  - Clerk Dashboard settings (MFA enforcement, SAML 2.0 Entra ID connection configuration, JWT template TTL, custom `org_role` definitions) live outside this repository and must be verified in the live Clerk tenant.
  - Cloud infrastructure controls (AWS S3 bucket policies / ClamAV Lambda scanning, Azure Key Vault RBAC role assignments, PgBouncer pool sizing, KMS backup encryption, and whether `infra/azure/main.bicep` has been superseded by external Terraform/ClickOps) cannot be verified from source alone.
