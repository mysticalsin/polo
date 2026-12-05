# Polo PreSales on Odoo 18.0 Community — Data Migration, Verification & Cutover Plan

> **Status:** Phase Two Authoritative Architecture Specification  
> **Target Tooling Path:** `odoo-platform/migration/` (`polo-migrate` idempotent ETL & verification CLI)  
> **Ground-Truth Basis:** Reconciled 100% against all **156 Prisma models** (`149` active + `7` confirmed dead), **72 enums**, **13 monetary `*_micros` (`BigInt`) columns**, **2 `pgvector(1024)` embedding tables**, **5 encrypted PII scalar columns + 3 HMAC hashes + 4 encrypted secret/binary subsystems**, and **34 integration surfaces** verified in `docs/reverse-engineering/`.  
> **Production Safety Gate:** **NO production traffic, DNS, webhook, or credential cutover may occur without explicit written authorization from the Product Owner, Security Lead, and Platform SRE** (see [Section 8](#section-8--production-authorization-gate)).

---

## Table of Contents

1. [Section 1 — ETL Architecture (`odoo-platform/migration/`)](#section-1--etl-architecture-odoo-platformmigration)
2. [Section 2 — Exact Dependency-Ordered Extraction & Load Graph (All 149 Active Models + 7 Dead Models)](#section-2--exact-dependency-ordered-extraction--load-graph-all-149-active-models--7-dead-models)
3. [Section 3 — Deduplication Strategy & Legacy Account-Key Consolidation](#section-3--deduplication-strategy--legacy-account-key-consolidation)
4. [Section 4 — PII Decryption, Key Rotation, Secret Re-Encryption & Yjs Recovery](#section-4--pii-decryption-key-rotation-secret-re-encryption--yjs-recovery)
5. [Section 5 — Binary Attachment & S3 Object Storage Migration](#section-5--binary-attachment--s3-object-storage-migration)
6. [Section 6 — Referential Integrity & Machine-Readable Reconciliation Report](#section-6--referential-integrity--machine-readable-reconciliation-report)
7. [Section 7 — Cutover Runbook, Credential/Webhook Matrix & Automated Rollback](#section-7--cutover-runbook-credentialwebhook-matrix--automated-rollback)
8. [Section 8 — Production Authorization Gate](#section-8--production-authorization-gate)

---

## Section 1 — ETL Architecture (`odoo-platform/migration/`)

### 1.1 CLI Architecture, Execution Modes & Idempotency Model

`odoo-platform/migration/` ships a standalone, deterministic, resumable Python 3.12 CLI (`polo-migrate`, using `psycopg3` async read pools, `httpx` HTTP/1.1 keep-alive Odoo S2S batch loader, `boto3` S3 transfer engine, and calling Rust `polo-engine` gRPC [or sharing its exact verified HKDF-SHA256 / AES-256-GCM implementation] for cryptographic envelope translation):

```text
odoo-platform/migration/
├── pyproject.toml                  # Python 3.12, typer, psycopg[binary], httpx, pydantic, boto3, cryptography
├── polo_migrate/
│   ├── cli.py                      # Commands: --dry-run | --apply | --verify | --rollback-plan | --resume
│   ├── config.py                   # Fail-closed env validator (source PG RO, target PG/Odoo, S3, keys)
│   ├── crypto.py                   # Legacy enc:v1 / token-cipher / server-crypto / Yjs-0x00 recovery -> Target HKDF
│   ├── state.py                    # Idempotent checkpoint store (polo_migration_checkpoint + legacy_uuid map)
│   ├── dedup.py                    # Normalized company name + domain + emailHash union-find & slug resolver
│   ├── s3_transfer.py              # Zero-copy CopyObject / streaming transfer + SHA-256 verification
│   ├── extractors/                 # Streaming server-side cursor extractors (chunk_size=1000) across Waves 0-14
│   ├── loaders/
│   │   ├── odoo_batch.py           # Calls Odoo /polo/internal/v1/etl/batch-upsert (ORM-safe, tracking disabled)
│   │   └── pg_bulk.py              # PostgreSQL COPY / ON CONFLICT upsert for immutable logs, vectors & Yjs binary
│   ├── waves/                      # wave_00_preflight.py ... wave_14_ops_audit.py (strict topological DAG)
│   ├── verify.py                   # Counts, 13 BigInt micros sums, orphans, field diffs, pgvector, S3, ir.rule/RLS
│   └── rollback.py                 # Generates deterministic rollback manifest + safe cleanup/reversion runbook
└── tests/                          # End-to-end migration parity tests against seeded Polo PostgreSQL DB (MIG-01)
```

| CLI Flag / Subcommand | Behavior & Safety Guarantees | Target DB / S3 Side Effects |
| :--- | :--- | :--- |
| **`polo-migrate --dry-run`** | Connects read-only to legacy PostgreSQL (`default_transaction_read_only = on`) and source S3; runs full Wave 0–14 extraction, schema/enum validation, PII decryption verification, duplicate cluster detection, account-slug resolution, FK graph closure, and S3 `HeadObject` existence checks; writes a JSON+Markdown simulation report. | **ZERO writes** to target Odoo DB or target S3. |
| **`polo-migrate --apply`** | Executes Waves 0–14 in strict dependency order inside resumable 500-row batches. Every target record stores `legacy_uuid` (unique per `company_id`) AND an `ir.model.data` external ID (`module='polo_migration'`, `name='<model>_<legacy_uuid>'`). Re-running `--apply` performs deterministic **idempotent upserts** keyed by `(company_id, legacy_uuid)` — safe after crashes (`--resume`). | Idempotent staged load; records per-wave checksums in `polo_migration_checkpoint`. |
| **`polo-migrate --verify`** | Executes all 7 automated reconciliation gates (row counts active+archived, exact `BigInt` sums of all 13 `*_micros` fields, zero-orphan FK audit, 5%/min-50 stratified field diff, `pgvector` top-5 cosine sanity, S3 object SHA-256 spot check, multi-company `ir.rule` + PostgreSQL RLS cross-tenant leak probe). Exits non-zero (`exit 2`) on ANY discrepancy. | **Read-only** verification; emits `reconciliation-report-<run_id>.{json,md}`. |
| **`polo-migrate --rollback-plan`** | Emits a signed, timestamped rollback manifest (`rollback-plan-<run_id>.json`) enumerating exact created Odoo `ir.model.data` external IDs, target S3 keys, sequence watermarks, and executable reverse-wave cleanup or legacy-cutback commands. Requires explicit `--confirm-execute-rollback` flag to ever mutate state. | **Read-only plan generation** unless explicitly armed. |

### 1.2 Dual Load Strategy (ORM Consistency vs High-Volume Bulk Speed)

| Load Path | Models Loaded | Exact Mechanism & Odoo 18 Context Flags | Why This Path |
| :--- | :--- | :--- | :--- |
| **Path A: Odoo S2S Batch Upsert (`POST /polo/internal/v1/etl/batch-upsert`)** | Core relational Odoo & custom addon models (`res.company`, `res.users`, `res.partner`, `crm.lead`, `crm.stage`, `project.task`, `calendar.event`, `ir.attachment`, `mail.message`, `polo.bid.*`, `polo.rfp.*`, `polo.kam.*`, `polo.account.*`, `polo.serum.*`, `polo.comms.*`, `polo.esign.*`, `polo.cs.*`) | Calls custom `polo_core` `@http.route` controller in 250–500 record batches with Odoo context: `{'tracking_disable': True, 'mail_notrack': True, 'mail_create_nolog': True, 'mail_create_nosubscribe': True, 'no_reset_password': True, 'polo_etl_mode': True, 'allowed_company_ids': [cid]}`. Preserves original `create_date` & `write_date` via post-batch `UPDATE ... SET create_date=..., write_date=...` SQL patch inside the same transaction. | Guarantees Odoo `parent_path` hierarchy indexing (`res.partner`), computed `expected_revenue` (`value_micros / 1e6`), `ir.sequence` high-water marks (`OPP-xxxx`), `ir.model.data` XMLIDs, and `@api.constrains` invariants remain 100% valid while suppressing email/chatter notification storms! |
| **Path B: Direct PostgreSQL `COPY` / Bulk `INSERT ... ON CONFLICT`** | High-volume immutable, binary & vector tables: `polo_vector_embeddings` (`ReferenceEmbedding`, `RequirementEmbedding`), `polo_yjs_documents`, `polo_yjs_updates`, `polo_source_chunk`, `polo_audit_log`, `polo_ai_invocation`, `polo_memos_trace`, `polo_webhook_delivery`, `polo_analytics_report_run` | Uses `psycopg3` `COPY` into staging temp tables followed by transactional `INSERT ... ON CONFLICT (company_id, legacy_uuid) DO UPDATE` (or `DO NOTHING` for append-only logs). Followed by `SELECT setval(pg_get_serial_sequence(...))` and `ANALYZE`. | Transfers `vector(1024)` binary arrays, `bytea` Yjs CRDT frames, and 100k+ audit rows at >20,000 rows/sec without ORM JSON serialization overhead; `polo_audit_log` immutability trigger is enabled **after** Wave 14 finishes! |

### 1.3 Soft-Delete (`deletedAt`) & GDPR Tombstone Preservation Rule

- **122 of 156** Prisma models carry `deletedAt DateTime?`. The extractor reads **ALL rows** (bypassing Prisma soft-delete middleware by querying PostgreSQL directly as read-only SQL):
  - `deletedAt IS NULL` → loaded with `active = True`, `deleted_at = NULL`.
  - `deletedAt IS NOT NULL` → loaded with `active = False`, `deleted_at = <original UTC timestamp>` (via `polo.soft.delete.mixin`).
- **GDPR Art. 17 Tombstones:** Erased `Contact` / `Lead` rows (identifiable by `email LIKE 'erased+%@erased.invalid'` or `notes = '[erased]'`) are migrated with `active = False`, `email = NULL` (upgrading `.invalid` tombstones to clean `NULL` per `docs/security/pii-field-encryption.md:174-179` while recording `gdpr_erased = True`), `email_hash = NULL`, `phone = NULL`, and are **never** reactivated or merged during deduplication!

---

## Section 2 — Exact Dependency-Ordered Extraction & Load Graph (All 149 Active Models + 7 Dead Models)

### 2.1 Topological Wave Dependency DAG

```mermaid
flowchart TD
    W0["Wave 0: Pre-Flight, Extensions & 7 Dead Models Quarantine"] --> W1["Wave 1: Tenants / Orgs & Settings (2)"]
    W1 --> W2["Wave 2: Permissions, Roles, Users, Access Groups & API Keys (9)"]
    W2 --> W3["Wave 3: Companies (2-Pass Hierarchy), Enrichment & Overrides (3)"]
    W3 --> W4["Wave 4: Contacts w/ PII Cipher (1)"]
    W2 --> W5["Wave 5: Pipelines, Stages, Territories, Routing, Tags & Custom Schemas (10)"]
    W4 --> W6["Wave 6: Leads, Opportunities (value_micros) & BidOpportunities (3)"]
    W5 --> W6
    W6 --> W7["Wave 7: Decision Units, BidScores, MemOS, Competitors, WinLoss & ML (12)"]
    W3 --> W8["Wave 8: Account Intel, Contracts, Governance, CrossSell, Toolkits & Insights (8)"]
    W6 --> W8
    W4 --> W9["Wave 9: KAM Consultants, Sessions, Initiatives, Drafts, Handoffs & Prospections (6)"]
    W6 --> W9
    W3 --> W10["Wave 10: Files, Attachments (S3), Docs, Templates & E-Signatures (7)"]
    W6 --> W10
    W10 --> W11["Wave 11: Bid Workspaces, RFP Docs/Chunks/Reqs/Compliance, BidFacts, Proposals, Refs & pgvector (20)"]
    W9 --> W12["Wave 12: Tasks, Notes, Activities, Collab, Yjs CRDT, Calendar, Bookings, Mail, SMS & Calls (21)"]
    W10 --> W12
    W5 --> W13["Wave 13: Custom Values/Records, Forecasts, Dashboards, Reports & Saved Views (9)"]
    W6 --> W13
    W11 --> W14["Wave 14: Integrations, Workflows, Webhooks, SERUM, Crews, CS, ServiceDesk, Ops & AuditLog (38)"]
    W12 --> W14
    W13 --> W14
    W14 --> VERIFY["Post-Load: Enable Audit Trigger + Rebuild HNSW + setval() + --verify Gate"]
```

### 2.2 Complete 156-Model Wave-by-Wave Mapping Table (149 Active + 7 Dead = 156 Exact)

| Wave | Prisma Models Extracted (Exact Count) | Target Odoo 18 Model(s) / Table(s) | Load Path | Critical Transformations, Invariants & Ordering Rules |
| :---: | :--- | :--- | :---: | :--- |
| **0** | **7 Dead Models** *(Quarantined, 0 runtime refs)*: `DustRun`, `AiPromptTemplate`, `VoiceCommandLog`, `ZapierTrigger`, `ZapierAction`, `SubscriptionEvent`, `NativePushToken` (**7**) | **Archived to read-only S3 NDJSON (`migration-archive/<run_id>/dead-models/`) — NOT loaded into Odoo** | Pre-flight Archive | Verifies `pgvector`, `pg_trgm`, `citext`, `pgcrypto` extensions; verifies all 9 `polo_*` addons installed; checks non-zero row counts on the 7 dead tables and archives any unexpected historical rows to S3 before excluding them from target schema. |
| **1** | **Tenants / Orgs & Settings (2)**: `Org`, `OrgSettings` | `res.company` (`polo_core` ext: `legacy_uuid`, `clerk_org_id`, `microsoft_tenant_id`, `microsoft_sso_method`), `polo.org.settings` (`ai_cost_cap_daily_micros`, `app_modules`, `opportunity_filter_rules`, `default_currency`, `timezone`) | Path A | Loads `Org` first, mapping `Org.id` → `res.company.id` + `legacy_uuid`. Excludes legacy Q2C stub defaults unless opt-in `sale_management`/`account` enabled (`OQ-01`). Ensures all 13 FX currencies active in `res.currency`. |
| **2** | **Users, Roles, RBAC, Access Groups & Keys (9)**: `Permission`, `Role`, `RolePermission`, `User`, `UserRole`, `UserGroup`, `UserGroupMember`, `ApiKey`, `NotificationPref` | `polo.permission` (53 global keys), `res.groups` + `polo.role` (collapsing case-duplicate `'Read-only'`/`'Read-Only'` into one `Read-Only` WITHOUT `audit-log:read`!), `res.users` + `res.partner` (multi-company enabled), `polo.access.group` (`scope_countries`, `scope_all`), `polo.api.key`, `polo.notification.pref` | Path A | **Fixes RBAC collision:** migrates users holding legacy `'Read-only'` (lowercase `o`) to clean `Read-Only` (explicitly logging any user who lost unintended `audit-log:read` in reconciliation report!). Preserves `ApiKey.hashedKey` SHA-256 digests verbatim (zero client key breakage!) while flagging non-admin-minted over-scoped keys for security review. Maps `User.email` + `clerkUser` without global single-tenant lock-in. |
| **3** | **Companies, Enrichment & Field Overrides (3)**: `Company`, `CompanyEnrichment`, `CompanyFieldOverride` | `res.partner (is_company=True)` (with `account_tier`, `top_account_rank`, `key_account_owner_id`, `kam_status`, `kam_owner_model`, `director_sponsor_id`, `legacy_uuid`), `polo.account.enrichment` (`annual_revenue_micros`), `polo.company.field.override` | Path A | **Two-pass `Company` load:** Pass 1 creates all companies (`parent_id=NULL`), Pass 2 links `parentId → parent_id` with cycle detection (`MAX_ANCESTOR_DEPTH=1000`). Builds deterministic `legacy_account_key_map` linking `(orgId, normalizedName/slug/domain) → res.partner.id` so `CompanyEnrichment` and `CompanyFieldOverride` acquire real `partner_id` FKs! |
| **4** | **Contacts (1)**: `Contact` | `res.partner (is_company=False, parent_id=company_partner_id)` (`role`, `influence`, `sentiment`, `ai_opt_out`, `email_hash`, encrypted `email`/`phone`, `legacy_uuid`) | Path A | Decrypts `enc:v1:` PII with source key, verifies `emailHash`, re-encrypts via target HKDF-SHA256 (`Section 4`). Resolves missing `companyId` from `Contact.customer` via `legacy_account_key_map` (creates placeholder archived company only if unresolvable and logs warning). |
| **5** | **Pipelines, Stages, Territories, Routing, Tags & Custom Schemas (10)**: `Pipeline`, `PipelineStage`, `Territory`, `LeadRoutingRule`, `LeadStageRotConfig`, `Tag`, `EntityTag`, `CustomObjectDef`, `CustomObjectRelation`, `CustomFieldDefinition` | `polo.pipeline`, `crm.stage` (7 canonical `stage_key`s + custom stages + `probability`, `forecast_category`, `is_won`, `is_lost`), `polo.territory`, `polo.lead.routing`, `polo.lead.rot.config`, `crm.tag` + `res.partner.category`, `polo.custom.object`, `polo.custom.object.relation`, `polo.custom.field` | Path A | Aligns `PipelineStage` with Odoo `crm.stage`; resolves `LeadRoutingRule.assignToUserId`/`assignToTerritoryId` FKs (repairing un-FK'd legacy UUIDs); defers `EntityTag` linking for entities created in Waves 6–12 via a lightweight post-Wave-12 tag-attachment pass. |
| **6** | **Leads, Opportunities & Tender Notices (3)**: `Lead`, `Opportunity`, `BidOpportunity` | `crm.lead (type='lead')` (BANT, `score`, `priority`, `lead_status`, `status_changed_at`, PII encrypted), `crm.lead (type='opportunity')` (`opp_code`, exact `BigInt` `value_micros`, computed `expected_revenue`, `stage_id`, `stage_key`, `intel_json`, `dust_doc_id`, `country_id`, `territory_id`), `polo.bid.opportunity` (`estimated_value_micros`) | Path A | Preserves exact `Opportunity.code` (`OPP-xxxx`) and advances Odoo `ir.sequence` to `MAX(code_num) + 1`. Links `convertedToOpportunityId` on converted `Lead`s in Pass 2. Resolves `Opportunity.companyId` from `Opportunity.customer` where null. |
| **7** | **Decision Units, Bid Scores, MemOS, Competitors, Win/Loss & Predictive ML (12)**: `OpportunityContact`, `BidScore`, `MemosTrace`, `MemosPolicy`, `MemosWorldModel`, `CompetitorProfile`, `CompetitorInsight`, `WinLossRecord`, `RiskRegisterItem`, `ComplianceCheck`, `PredictiveModel`, `PredictiveScore` | `polo.decision.unit`, `polo.bid.score`, `polo.memos.trace`, `polo.memos.policy`, `polo.memos.world.model`, `polo.competitor`, `polo.competitor.insight`, `polo.win.loss` (+ `crm.lost.reason`), `polo.review.issue` *(legacy `RiskRegisterItem` migrated w/ `category='legacy_risk'`)*, `polo.compliance.row` *(legacy `ComplianceCheck` migrated w/ `source='legacy_check'`)*, `polo.predictive.model`, `polo.predictive.score` | Path A + Path B (`MemosTrace`) | Preserves exact `BidScore` version sequence, `weighted_sum`, `total_weight`, and `override_justification`; maps non-UUID `MemosTrace` sentinel actors cleanly into `metadata.actor`; verifies `PredictiveModel.modelArtifactS3Key` in S3 (Wave 10). |
| **8** | **Account Intel, Contracts, Governance, Cross-Sell, Toolkits & Insights (8)**: `AccountSolution`, `AccountProduct`, `ContractAgreement`, `CrossSellAction`, `GovernanceMeeting`, `GovernanceAction`, `SalesToolkit`, `AiInsight` | `polo.account.solution`, `polo.account.product` (`price_range_micros`), `polo.contract.agreement` (`global_rebate_bps`, `rate_card_json`), `polo.cross.sell`, `polo.governance.meeting`, `polo.governance.action`, `polo.sales.toolkit`, `polo.ai.insight` | Path A | **Eliminates string slug joins:** resolves `accountKey`/`accountId` on `ContractAgreement`, `CrossSellAction`, `GovernanceMeeting`, `AccountSolution`, `AccountProduct` onto canonical `partner_id` FK (while retaining `legacy_account_key` column for 100% backward-compatible REST filtering!). Defers `ContractAgreement.sourceFileId` link until Wave 10. |
| **9** | **KAM Suite (6)**: `KamConsultant`, `KamSession`, `KamInitiative`, `KamSessionDraft`, `KamHandoff`, `KamProspection` | `polo.kam.consultant` (PII decrypted/re-encrypted, `ai_opt_out`), `polo.kam.session`, `polo.kam.initiative` (`estimated_value_micros`, 4-stage `stage`, `converted_opportunity_id`), `polo.kam.session.draft`, `polo.kam.handoff` (1:1 `initiative_id`), `polo.kam.prospection` | Path A | Loads strictly in order: `KamConsultant` → `KamSession` → `KamInitiative` → `KamSessionDraft` → `KamHandoff` → `KamProspection`. Preserves exact `PENDING` draft status (never auto-approves!) and links `KamProspection.linkedTaskId` after Wave 12. |
| **10** | **Files, Documents, Extractions, Templates & E-Signatures (7)**: `FileAttachment`, `Document`, `DocumentExtraction`, `DocumentTemplate`, `DocumentTemplateVersion`, `SignatureRequest`, `SignatureEvent` | `ir.attachment` (with `polo_storage_key`, `sha256`, `legacy_uuid`, `res_model`/`res_id`), `polo.document.extraction`, `polo.document.template`, `polo.document.template.version`, `polo.signature.request` + normalized `polo.signature.signer`, `polo.signature.event` | Path A + S3 Sync | Syncs underlying binary blobs first (`Section 5`) before writing metadata rows; unifies `FileAttachment` and `Document` onto `ir.attachment` preserving both `legacy_uuid`s; normalizes `SignatureRequest.recipients` JSON into `polo.signature.signer` while preserving raw JSON for exact response parity; back-links `ContractAgreement.source_attachment_id`. |
| **11** | **Bid Workspaces, RFP Pipeline, BidFacts, Proposals, References & `pgvector` (20)**: `BidDocument`, `DocumentVersion`, `SourceChunk`, `Requirement`, `ComplianceMatrixRow`, `Proposal`, `ProposalSection`, `ReviewIssue`, `BidFact`, `BidFactCitation`, `BidFactDecision`, `ApprovalGate`, `SubmissionPackage`, `Reference`, `ProjectReference`, `RfpOrchestration`, `RfpCrewLayout`, `RequirementReferenceMatch`, `ReferenceEmbedding`, `RequirementEmbedding` | `polo.bid.document` (**promotes `metadata.ndaTier` → first-class `nda_tier` column!**), `polo.document.version`, `polo.source.chunk`, `polo.rfp.requirement`, `polo.compliance.row`, `polo.proposal`, `polo.proposal.section`, `polo.review.issue`, `polo.bid.fact` (**backfills `evidence_kinds` where derivable!**), `polo.bid.fact.citation`, `polo.bid.fact.decision`, `polo.approval.gate`, `polo.submission.package`, `polo.reference` *(merges `Reference` [`value_micros`] + `ProjectReference` w/ `reference_origin`)*, `polo.rfp.orchestration`, `polo.rfp.crew.layout`, `polo.requirement.reference.match`, `polo_vector_embeddings` (`vector(1024)` HNSW!) | Path A + Path B (`SourceChunk`, `polo_vector_embeddings`) | Strict sub-order: `BidDocument` → `DocumentVersion` → `SourceChunk` → `Requirement` → `ComplianceMatrixRow` → `Proposal` → `ProposalSection` → `ReviewIssue` → `BidFact` (Pass 1 without `supersededById`, Pass 2 links `supersededById`) → `BidFactCitation` → `BidFactDecision` → `ApprovalGate`/`SubmissionPackage` → `Reference`/`ProjectReference` → `RfpOrchestration`/`RfpCrewLayout`/`RequirementReferenceMatch` → `ReferenceEmbedding`/`RequirementEmbedding`. **Zero re-embedding cost** — copies exact 1024-dim vectors & `content_hash` directly via binary `COPY` then builds HNSW indexes (`m=16, ef_construction=64`)! |
| **12** | **Tasks, Notes, Activities, Collab, Yjs CRDT, Calendar, Bookings, Mail, SMS & Calls (21)**: `Task`, `Note`, `Comment`, `Mention`, `Activity`, `ActivityAttendee`, `UserPresence`, `EntityEditLock`, `YjsDocument`, `YjsUpdate`, `CalendarEvent`, `BookingPage`, `Booking`, `EmailTemplate`, `EmailMessage`, `EmailTrackingPixel`, `SmsConsent`, `SmsMessage`, `CallSession`, `CallSummary`, `Notification` | `project.task` (`opp_id`, `initiative_id`, `account_id`), `mail.message` + `polo.comment` + `polo.mention`, `mail.activity` + `polo.activity.attendee`, `polo_yjs_documents` + `polo_yjs_updates` (**re-encrypted w/ validated `APP_SECRET`!**), `calendar.event` (sync fields), `polo.booking.page` (collision-checked slugs!), `polo.booking`, `mail.template`, `polo.email.message`, `polo.email.tracking`, `polo.sms.consent`, `polo.sms.message` (`cost_micros`), `polo.call.session`, `polo.call.summary`, `mail.notification` | Path A + Path B (`YjsDocument`, `YjsUpdate`) | **Skips ephemeral expired `UserPresence` & expired `EntityEditLock` rows** (still reconciles count of active vs expired in report). **Detects & resolves any cross-org `BookingPage.slug` collisions** before creating global unique index (appends `-<org_short>` on secondary collision & reports loudly!). Re-encrypts `YjsDocument`/`YjsUpdate` from potential legacy all-zero key (`Section 4.3`). Completes `EntityTag` & `KamProspection.linkedTaskId` back-links! |
| **13** | **Custom Values/Records, Forecasts, Analytics & Saved Views (9)**: `CustomFieldValue`, `CustomObjectRecord`, `Forecast`, `DashboardWidget`, `AnalyticsReport`, `AnalyticsReportRun`, `AnalyticsDashboard`, `AnalyticsDashboardWidget`, `SavedView` | `polo.custom.field.value`, `polo.custom.object.record`, `polo.forecast` (`amount_micros`), `polo.dashboard.widget`, `polo.analytics.report`, `polo.analytics.report.run`, `polo.analytics.dashboard`, `polo.analytics.dashboard.widget`, `polo.saved.view` / `ir.filters` | Path A + Path B (`AnalyticsReportRun`) | Remaps polymorphic `(entityType, entityId)` UUIDs on `CustomFieldValue` to preserve exact `legacy_uuid` references AND target Odoo record IDs. Reconciles `SUM(Forecast.amountMicros)` to 0-micro delta. |
| **14** | **Integrations, Workflows, Webhooks, SERUM, Crews, CS, Service Desk, Ops & AuditLog (38)**: `IntegrationConfig`, `IntegrationToken`, `GraphSubscription`, `SlackWorkspace`, `SlackChannel`, `SlackUserMapping`, `ZapierApp`, `ZapierSubscription`, `WebhookSubscription`, `WebhookDelivery`, `SyncEvent`, `Workflow`, `WorkflowAction`, `WorkflowRun`, `Plugin`, `SerumConfigVersion`, `SerumConnectorConnectionTest`, `CrewAgent`, `Crew`, `CrewTask`, `CrewRun`, `AiAssistantSession`, `AiAssistantFeedback`, `AiInvocation`, `ServiceCase`, `Subscription`, `RenewalOpportunity`, `HealthScore`, `NpsSurvey`, `ChurnSignal`, `ExpansionOpportunity`, `MigrationJob`, `MigrationMapping`, `TenantExport`, `ProviderHealth`, `QueueHealth`, `ReleaseScore`, `AuditLog` | `polo.integration.config`, `polo.integration.token`, `polo.graph.subscription`, `polo.slack.{workspace,channel,user.mapping}`, `polo.zapier.{app,subscription}`, `polo.webhook.{subscription,delivery}`, `polo.sync.event`, `polo.workflow{,.action,.run}`, `polo.plugin`, `polo.serum.{config.version,connector.test}`, `polo.crew{,.agent,.task,.run}` (**restoring missing FKs!**), `polo.ai.assistant.{session,feedback}` (`cost_micros`), `polo.ai.invocation`, `polo.service.case`, `polo.cs.{subscription,renewal,health.score,nps.survey,churn.signal,expansion}` (`arr_amount_micros`, `value_micros`), `polo.migration.{job,mapping}`, `polo.gdpr.export`, `polo.provider.health`, `polo.queue.health`, `polo.release.score`, **`polo_audit_log`** | Path A + Path B (`WebhookDelivery`, `AiInvocation`, `AuditLog`) | Re-encrypts `IntegrationConfig.credentials`, `IntegrationToken`, and `WebhookSubscription.secret` (`Section 4.2`). Repairs missing `orgId` FKs on `WebhookDelivery`, `CrewAgent`, `Crew`, `CrewTask`, `CrewRun` (validating every `orgId` exists in `res.company`). Drops orphaned `Subscription.productId` UUID cleanly into `legacy_product_uuid` metadata. Loads **`AuditLog` LAST**, then activates PostgreSQL `BEFORE UPDATE OR DELETE` immutability trigger + `REVOKE UPDATE, DELETE`! |
| **TOTAL** | **149 Active Models + 7 Dead Models = 156 Exact Prisma Models** (`2+9+3+1+10+3+12+8+6+7+20+21+9+38 = 149` active; `+ 7` dead = `156`) | **9 Custom Odoo 18 Community Addons + 14 Core Community Modules + 3 Specialized PG Tables** | — | **100% schema coverage — zero silent drops or orphaned models.** |

---

## Section 3 — Deduplication Strategy & Legacy Account-Key Consolidation

### 3.1 Deterministic Deduplication Rules (Zero False-Positive Destructive Merges)

Legacy Polo exhibits a **4-way Account/Company split-brain** (`companies`, `company_enrichments`, `company_field_overrides`, plus free-text `accountId`/`accountKey`/`customer` slugs across 12 satellite tables — `TECHNICAL_DEBT.md` §3.1). `polo-migrate` resolves this deterministically using the exact non-fuzzy rules from `routes/duplicates.helpers.ts`:

1. **Company Normalization Key (`company_canonical_key`):**
   - `norm_name`: Unicode NFKC → lowercase → trim → strip legal suffixes (`inc`, `llc`, `ltd`, `sas`, `sa`, `gmbh`, `sarl`, `corp`, `plc`, `bv`, `ag`) → collapse non-alphanumeric to single space.
   - `norm_domain`: lowercase → strip `http(s)://`, leading `www.`, path, port, and query string; exclude public webmail domains (`gmail.com`, `outlook.com`, `yahoo.com`, `hotmail.com`, `icloud.com`).
2. **Contact / Lead Deduplication Key:**
   - Primary match: Per-company keyed **HMAC-SHA256 `email_hash`** over `trim(lower(plaintext_email))` (decrypted first if `enc:v1:`).
   - Secondary candidate match (report-only): exact `(company_id, norm_full_name, norm_customer)` where `email` is NULL.
3. **Two Explicit CLI Policies (`--dedup-policy`):**
   - **`--dedup-policy=link-and-report` (DEFAULT & RECOMMENDED for cutover):**
     - Preserves **exact 1:1 row parity** for every legacy `Company`, `Contact`, and `Lead` (guaranteeing exact row-count reconciliation!).
     - Builds `legacy_account_key_map(company_id, slug_or_name) → canonical_partner_id` picking the oldest non-deleted `Company` (with `kamStatus != 'identified'` or `tier != 'standard'` preferred as tie-breaker) so every un-FK'd satellite record (`ContractAgreement`, `CrossSellAction`, `GovernanceMeeting`, `ProjectReference`, `CompanyFieldOverride`, `CompanyEnrichment`, `Note`, `FileAttachment`, `Opportunity.customer`) gets a real `res.partner` FK!
     - Emits all detected duplicate Company/Contact clusters into `reconciliation-report.json` (`duplicate_clusters[]`) for safe post-cutover human merge via Odoo `POST /api/v1/duplicates/merge`.
   - **`--dedup-policy=merge` (Optional clean-room consolidation mode):**
     - Runs deterministic union-find over exact `(orgId, norm_name)` or `(orgId, norm_domain)` for Companies and `(orgId, email_hash)` for Contacts; selects oldest active row as survivor; maps merged UUIDs into `polo_legacy_uuid_alias(alias_uuid → survivor_odoo_id)` so historical bookmarks/API calls referencing merged UUIDs still resolve cleanly (`301`/transparent alias); records exact merge counts in reconciliation report so `source_rows == target_rows + merged_rows`.
   - **Hard Safety Guard:** GDPR-erased tombstones (`gdpr_erased=True`) and cross-tenant records are **NEVER** merged under any policy.

---

## Section 4 — PII Decryption, Key Rotation, Secret Re-Encryption & Yjs Recovery

### 4.1 Complete Cryptographic Migration Matrix

| # | Legacy Encrypted Surface | Legacy Algorithm & Key | Migration Transformation (`polo-migrate/crypto.py`) | Target Algorithm & Verification |
| :-: | :--- | :--- | :--- | :--- |
| **1** | **CRM / KAM PII** (`Contact.{email,phone,emailHash}`, `Lead.{email,phone,emailHash}`, `KamConsultant.{email,emailHash}`) | `enc:v1:<iv>:<tag>:<ct>` AES-256-GCM w/ per-org HKDF-SHA256 (`salt=orgId`, `info='pii-field-v1'`, `SOURCE_PII_ENCRYPTION_MASTER_KEY`); `emailHash` = HMAC-SHA256 | 1. Detects `enc:v1:` prefix vs plaintext (handles partially-backfilled DBs where `encrypt-existing-pii.ts` was never run! — `TECHNICAL_DEBT.md` §9.2).<br>2. Decrypts with source key; verifies tag integrity (fails fast on corrupt ciphertext — never silently masks to `***@***.***` during ETL!).<br>3. Recomputes & verifies `email_hash` over `trim(lower(email))`.<br>4. Re-encrypts with target `TARGET_PII_ENCRYPTION_MASTER_KEY` + HKDF (`salt=company.legacy_uuid`, `info='pii-field-v1'`). | `enc:v1:` wire-compatible envelope decrypted transparently by Rust `polo-engine`. Random 1% round-trip decrypt check during `--verify`. |
| **2** | **Previously Plaintext PII Tables** (`Booking`, `SmsMessage`, `SmsConsent`, `CallSession`, `EmailMessage`, `SignatureEvent`) | Plaintext in legacy DB (`PERMISSIONS_AND_SECURITY.md` §5.2) | Optionally encrypts regulated columns (`phone_number`, `attendee_email`, `attendee_phone`, `transcript_text`) via target HKDF-SHA256 when `TARGET_EXTENDED_PII_ENCRYPTION=true`, preserving plaintext search hashes where indexed. | Zero silent plaintext regression; full GDPR Art. 17 erasure index populated across all PII models (`OQ-09`). |
| **3** | **Per-User OAuth Tokens** (`IntegrationToken.{accessTokenEncrypted, refreshTokenEncrypted}`) | `token-cipher.ts`: AES-256-GCM `base64url(iv \|\| tag \|\| ct)` using `SOURCE_INTEGRATION_TOKEN_KEY` (no HKDF, no version byte) | Decrypts using `SOURCE_INTEGRATION_TOKEN_KEY`, upgrades envelope to versioned per-company HKDF-SHA256 (`0x02 \|\| iv \|\| tag \|\| ct`) using `TARGET_INTEGRATION_TOKEN_KEY` via Rust `polo-engine`. | Upgrades weak shared-key format to versioned per-company derived key while preserving live OAuth refresh tokens seamlessly! |
| **4** | **Org Credentials & Webhook Secrets** (`IntegrationConfig.credentials.encrypted`, `WebhookSubscription.secret` + `secretHash`) | `server-crypto`: `base64url(0x01 \|\| iv \|\| tag \|\| ct)` using `SOURCE_INTEGRATION_TOKEN_KEY`; `secretHash` = HMAC-SHA256(`"webhook-signing-secret-lookup-v1\0" \|\| secret`) | Decrypts (rejecting legacy plaintext `whsec_` unless `--allow-legacy-plaintext-webhooks` explicitly passed for un-backfilled DBs — `TECHNICAL_DEBT.md` §9.2!), re-encrypts with `TARGET_INTEGRATION_TOKEN_KEY`, and **recomputes `secret_hash`** with target key so inbound Dust webhook org lookup stays 100% intact! | Zero webhook delivery disruption; fails closed if any secret fails authentication tag check. |
| **5** | **Yjs CRDT Binary Blobs (`YjsDocument.ydocBinary`, `YjsUpdate.update`) — CRITICAL ZERO-KEY RECOVERY!** | `yjs-persistence.service.ts`: AES-256-GCM (`iv \|\| tag \|\| ct`) using `SOURCE_APP_SECRET` — **OR silently `'0'.repeat(64)` (all-zero key!) if `APP_SECRET` was unset in legacy prod!** (`PERMISSIONS_AND_SECURITY.md` §5.1 #4) | 1. Attempts AES-256-GCM decrypt with `SOURCE_APP_SECRET` (if provided).<br>2. If GCM tag fails AND `--recover-legacy-zero-app-secret` is enabled, attempts decrypt with `bytes(32)` (`0x00*32`) and increments `yjs_zero_key_recovered_count` telemetry.<br>3. If raw unencrypted Yjs binary (from `PII_FIELD_ENCRYPTION=false`), validates via Rust `yrs::Doc::transact` decode.<br>4. Re-encrypts EVERY blob using mandatory validated 64-hex `TARGET_APP_SECRET` + per-company HKDF-SHA256 (`info='yjs-crdt-v2'`)! | Closes `SEC-02` permanently without losing a single collaborative Proposal/Opportunity document! |
| **6** | **One-Way Hashes** (`ApiKey.hashedKey`, `ZapierApp.apiKeyHash`, `NpsSurvey.tokenHash`) | Unsalted SHA-256 hex digest | Copied verbatim (`ApiKey` & `ZapierApp` keys continue authenticating without rotating customer API keys on day 0). Active unexpired `NpsSurvey` tokens remain valid if `NPS_TOKEN_SECRET` is carried over cleanly (if legacy used `'change-me-in-production'`, rotate `TARGET_NPS_TOKEN_SECRET` and allow a 30-day read-only dual-verify fallback on `OLD_NPS_TOKEN_SECRET` strictly for pre-cutover `sent_at < cutover_ts` surveys!). | Zero customer breakage + clean retirement of insecure `'change-me-in-production'` default (`SEC-02`). |

### 4.2 Strict Zero-Secret-Logging Discipline During ETL

- `polo-migrate` NEVER writes decrypted PII, OAuth tokens, webhook secrets, or `APP_SECRET` to stdout, stderr, log files, or reconciliation reports — only SHA-256 truncated fingerprints (`sha256[:12]`), row counts, and status codes.
- Source and target secrets are injected exclusively via environment variables from Azure Key Vault / Secrets Manager (never CLI arguments visible in `ps aux`).

---

## Section 5 — Binary Attachment & S3 Object Storage Migration

### 5.1 Complete Inventory of All 7 Binary / Object Storage Surfaces

| # | Legacy Model & Column | Legacy Storage Prefix / Bucket | Target Odoo / S3 Destination | Transfer & Integrity Protocol |
| :-: | :--- | :--- | :--- | :--- |
| **1** | `FileAttachment.storageKey` | `S3_BUCKET` (or `LOCAL_STORAGE_ROOT`) key `{orgId}/...` | `TARGET_S3_BUCKET` key `orgs/{company_uuid}/attachments/{legacy_uuid}/{safe_name}` + `ir.attachment` | Server-side S3 `CopyObject` (if same cloud/region) or streamed upload with `SHA-256` & `Content-Length` match; writes `checksum` onto `ir.attachment`. |
| **2** | `Document.storageUrl` | `S3_BUCKET` / Local FS | `orgs/{company_uuid}/documents/{legacy_uuid}/...` + `ir.attachment` | Resolves relative keys vs `s3://` URIs; preserves `bytes` (`BigInt`). |
| **3** | `DocumentVersion.storageKey` | `S3_BUCKET` / Local FS | `orgs/{company_uuid}/rfp-versions/{legacy_uuid}/...` + `polo.document.version` + `ir.attachment` | Copies binary, validates `checksum` / `sourceHash`, enforces `nda_tier='D'` S3 object tag (`confidentiality=nda-tier-d`)! |
| **4** | `SignatureRequest.completedDocumentS3Key` | `signed-docs/{orgId}/{requestId}/signed.pdf` | `orgs/{company_uuid}/signed-docs/{legacy_uuid}/signed.pdf` + `polo.signature.request` | Preserves immutable signed PDF bytes bit-for-bit (`SHA-256` locked for non-repudiation). |
| **5** | `CallSession.recordingUrl` | `CALL_RECORDINGS_S3_BUCKET` (`recordings/...`, `AES256`) | `TARGET_CALL_RECORDINGS_S3_BUCKET` (`orgs/{company_uuid}/recordings/{legacy_uuid}.mp3`, `SSE-S3/KMS`) | Copies audio recordings with mandatory server-side encryption; flags any legacy bare Zoom URLs (not archived to S3!) in reconciliation report. |
| **6** | `PredictiveModel.modelArtifactS3Key` | `BACKUP_S3_BUCKET` (`models/...`) | `TARGET_ML_MODELS_S3_BUCKET` (`orgs/{company_uuid}/ml-models/...`) | Copies JSON/XGBoost artifacts; also triggers optional post-cutover `predictive.retrain` to validate native Python scikit-learn/XGBoost compatibility. |
| **7** | `TenantExport.storageKey` | `orgs/{orgId}/exports/...` (`ready` & unexpired only) | `orgs/{company_uuid}/exports/...` + `polo.gdpr.export` | Copies only unexpired `ready` archives (`expiresAt > now()`); marks already-expired rows `status='expired'` without copying dead blobs. |

- **Concurrency & Resumability:** Parallel async worker pool (`--s3-concurrency=16`), skips objects where target `HeadObject` already matches source `ContentLength` + `Metadata.source-sha256`, retries transient 5xx/SlowDown with exponential backoff (max 5 attempts).

---

## Section 6 — Referential Integrity & Machine-Readable Reconciliation Report

### 6.1 Referential Integrity Validation & Legacy Defect Repairs

During `--dry-run`, `--apply`, and `--verify`, `polo-migrate` validates **100% of relational edges** and repairs the exact schema gaps audited in `DATA_DICTIONARY.md` §6.4:
1. **6 Bare-`orgId` Tables Repaired:** Verifies every `orgId` in `WebhookDelivery`, `ActivityAttendee`, `CrewAgent`, `Crew`, `CrewTask`, and `CrewRun` maps to an existing `res.company` before loading with real PostgreSQL `NOT NULL REFERENCES res_company(id)` FKs!
2. **Orphan & Dangling-Pointer Quarantine:** Any legacy row referencing a deleted/missing parent (`CrewTask.crewId`, `RequirementReferenceMatch.requirementId`, `WorkflowRun.workflowId`, `LeadRoutingRule.assignToUserId`, `Comment.parentId`, `Mention.commentId`) is NEVER silently dropped: either resolved against archived (`active=False`) parents or quarantined into `migration_orphans_report.json` with a hard exit failure unless `--quarantine-orphans` is explicitly approved.
3. **Zero-Micro Monetary Exactness:** Compares exact PostgreSQL `SUM(col)::numeric(38,0)` across all **12 active monetary `BigInt` micros columns** (`Opportunity.valueMicros`, `CompanyEnrichment.annualRevenueMicros`, `BidOpportunity.estimatedValueMicros`, `AccountProduct.priceRangeMicros`, `Reference.valueMicros`, `OrgSettings.aiCostCapDailyMicros`, `Forecast.amountMicros`, `AiAssistantSession.costMicros`, `SmsMessage.costMicros`, `Subscription.arrAmountMicros`, `ExpansionOpportunity.valueMicros`, `KamInitiative.estimatedValueMicros`; the 13th schema micros column, `DustRun.costMicros`, is verified in the Wave 0 dead-model S3 archive) — tolerance = **`0` micros**!
4. **Multi-Tenant Isolation Probe (`SEC-03`):** During `--verify`, authenticates as synthetic low-privilege test users across Company A and Company B (plus a country-scoped `polo.access.group` user restricted to `['FR']`) via Odoo JSON-RPC, Go `polo-gateway`, and `polo_ro` PostgreSQL RLS session, asserting **zero** cross-company or out-of-country rows are returned across `res.partner`, `crm.lead`, `polo.bid.fact`, `polo.kam.session`, `polo.governance.meeting`, and `polo_vector_embeddings`!

### 6.2 Canonical Reconciliation Report Format (`reconciliation-report-<run_id>.json`)

```json
{
  "run_id": "mig_20261204_193500_staging",
  "mode": "verify",
  "status": "PASS",
  "source_snapshot_lsn": "0/4A8F1C20",
  "executed_at_utc": "2026-12-04T19:42:11Z",
  "dedup_policy": "link-and-report",
  "summary": {
    "active_models_expected": 149,
    "active_models_verified": 149,
    "dead_models_archived": 7,
    "total_source_rows": 184920,
    "total_target_rows": 184920,
    "row_count_mismatches": 0,
    "monetary_micros_mismatches": 0,
    "orphan_fk_violations": 0,
    "field_diff_failures": 0,
    "attachment_sha256_failures": 0,
    "pgvector_cosine_failures": 0,
    "tenant_isolation_leaks": 0
  },
  "entity_counts": [
    {
      "prisma_model": "Opportunity",
      "odoo_model": "crm.lead (type='opportunity')",
      "source_active": 1240,
      "source_soft_deleted": 83,
      "target_active": 1240,
      "target_archived": 83,
      "delta": 0,
      "status": "PASS"
    }
  ],
  "monetary_micros_reconciliation": [
    {
      "field": "Opportunity.valueMicros -> crm_lead.value_micros",
      "source_sum_micros": "482910500000000",
      "target_sum_micros": "482910500000000",
      "delta_micros": "0",
      "status": "PASS"
    }
  ],
  "crypto_and_privacy_audit": {
    "pii_records_reencrypted": 14210,
    "gdpr_tombstones_preserved_null": 19,
    "yjs_blobs_recovered_from_zero_key": 0,
    "yjs_blobs_reencrypted_v2": 312,
    "legacy_read_only_role_users_cleaned": 27
  },
  "pgvector_sanity": {
    "reference_embeddings_copied": 418,
    "requirement_embeddings_copied": 9820,
    "top5_cosine_rank_parity_pct": 100.0
  },
  "attachments_s3": {
    "objects_expected": 2104,
    "objects_transferred": 2104,
    "total_bytes_source": 4812940112,
    "total_bytes_target": 4812940112,
    "spot_check_sha256_passed": "100/100"
  },
  "sample_field_diffs": {
    "strategy": "stratified_5pct_min50_per_model",
    "rows_compared": 11420,
    "mismatches": []
  },
  "tenant_isolation_probe": {
    "companies_tested": 2,
    "country_scope_tested": ["FR"],
    "odoo_ir_rule_leaks": 0,
    "postgres_rls_leaks": 0,
    "mcp_cross_org_leaks": 0
  },
  "duplicate_clusters_detected": {
    "company_clusters": 4,
    "contact_clusters": 11,
    "booking_slug_collisions_resolved": 0
  }
}
```

---

## Section 7 — Cutover Runbook, Credential/Webhook Matrix & Automated Rollback

### 7.1 Pre-Cutover Checklist (T-14 Days to T-1 Hour)

| Window | Gate / Action | Owner | Verification Evidence |
| :---: | :--- | :--- | :--- |
| **T-14d** | **Full Staging Rehearsal #1** against anonymized production PG snapshot + S3 staging bucket. Run `polo-migrate --dry-run` → `--apply` → `--verify`. | Platform SRE + Data Eng | `reconciliation-report.json` (`status: PASS`, `0` mismatches, measured runtime & RTO). |
| **T-7d** | **Security & Parity Sign-off (`SEC-01..06`, `MIG-01`, `PERF-01`, `OPS-01`)**: Independent QA executes privilege-escalation tests, raw-body webhook HMAC tests, 34-tool MCP suite, ADR-0003/0004 BidFact tests, and Playwright E2E against staged Odoo 18 stack. | Security Lead + QA | 100% green CI & QA report; zero P0/P1 defects. |
| **T-5d** | **External Vendor Readiness (`OQ-12`–`OQ-17`)**: Pre-register canonical OAuth redirect URIs (`/api/v1/integrations/{gmail,microsoft/mail,slack}/oauth/callback`, `/api/v1/migrations/hubspot/callback`) in Google Cloud Console, Entra ID App Registration, Slack App, and HubSpot (additive — does NOT break legacy redirects prior to cutover!). Provision production `DOCUSIGN_AUTH_HOST=account.docusign.com` keys & SMTP/Resend credentials. | Platform SRE | Verified OAuth app configs + Vault secret checksums. |
| **T-3d** | **Full Staging Rehearsal #2 + Rollback Drill**: Rehearse exact maintenance-window cutover AND execute simulated rollback back to legacy stack in staging, verifying RTO `< 15 min`. | Platform SRE | Timed runbook log + rollback drill proof. |
| **T-24h** | **Schema & Feature Freeze** on legacy Prisma repo; communicate maintenance window to tenant admins; verify target Key Vault secrets (`PII_ENCRYPTION_MASTER_KEY`, `INTEGRATION_TOKEN_KEY`, `APP_SECRET`, `NPS_TOKEN_SECRET`, `POLO_INTERNAL_S2S_SECRET`, `BIDSTACK_JOB_SIGNING_SECRET`) pass fail-closed boot check on all 4 target services. | Release Manager | Frozen git SHA + target `/readyz` green on standby cluster. |
| **T-1h** | **Verified Fresh Backup Proof**: Capture full legacy `pg_dump -Fc` + WAL archive checkpoint + S3 bucket versioning snapshot; run automated restore test into ephemeral scratch Postgres to verify backup readability. Obtain **written Go/No-Go authorization (`Section 8`)**. | Platform SRE + PO | Backup SHA-256 + restore proof JSON + signed Go ticket. |

### 7.2 Cutover Strategy Comparison & Recommended Execution Path

| Strategy | Downtime | Complexity & Risk | Data Consistency Guarantee | Recommendation |
| :--- | :---: | :---: | :--- | :--- |
| **Option A: Controlled Maintenance-Window Snapshot Cutover** *(Recommended)* | **30–45 min** (planned weekend/off-hours window) | **Low** — linear, deterministic, zero dual-write split-brain | **100% exact** (`0`-row / `0`-micro delta; single authoritative LSN snapshot) | **PRIMARY RECOMMENDATION** for Polo PreSales (B2B Pre-Sales CRM with clear off-hours windows; eliminates CDC conflict edge cases on Yjs/RFP/Odoo sequences). |
| **Option B: Zero-Downtime Dual-Write / Shadow-Read CDC Cutover** | **~2 min** brief write freeze | **High** — requires Debezium/logical-replication CDC into Odoo S2S + shadow traffic comparator + conflict resolver for Yjs/RFP state machines | Eventual until final 2m write-freeze catch-up | Use **ONLY** if enterprise SLA contractually forbids a 45-minute weekend maintenance window. Requires 2+ weeks of dark-launch shadow-read validation before flip. |

#### Step-by-Step Option A Execution Sequence (Target RTO: 35–45 Minutes)

1. **`T+00m` — Pre-Sync Warmup (Zero Downtime):** Run `polo-migrate --apply` against a read-replica snapshot 2 hours before the window to pre-populate 99% of historical rows, `pgvector` embeddings, and all S3 attachments (slashing cutover-window runtime to delta-only!).
2. **`T+00m` — Enter Maintenance Mode:** Enable Maintenance Banner (`503 Retry-After: 2700` on legacy `/api/v1/*` and `/mcp*`; keep inbound webhooks queued/paused or returning `503` so external emitters retry automatically!).
3. **`T+02m` — Drain Legacy BullMQ Queues:** Pause all repeatable schedulers on legacy `apps/worker`; wait up to 5 min for active in-flight RFP/email/webhook jobs to finish cleanly; stop legacy `apps/api`, `apps/worker`, and `apps/mcp-server` pods (zero writes to legacy DB).
4. **`T+07m` — Final Immutable Legacy Snapshot:** Record PostgreSQL `pg_current_wal_lsn()` and take final `pg_dump -Fc` backup of frozen legacy DB.
5. **`T+10m` — Final Incremental Delta ETL (`polo-migrate --apply --since-lsn ...`):** Syncs final 2 hours of mutations + any new S3 objects + locks `polo_audit_log` immutability trigger + refreshes `ir.sequence` high-water marks + `ANALYZE`.
6. **`T+18m` — Mandatory Automated Verification Gate (`polo-migrate --verify`):** Must exit `0` (`status: PASS`, `0` row/micros/orphan/isolation errors). **Automatic Abort Rule:** Any non-zero exit halts cutover immediately and restores legacy pods (zero production impact!).
7. **`T+23m` — External Webhook & Ingress Switch:** Switch Azure Front Door / Reverse Proxy origin pool from legacy `apps/api` + `apps/web` to target `polo-gateway` + `odoo-18` + `web` SPA; update external webhook endpoints per [Section 7.3](#73-credential-rotation--external-webhook-url-cutover-matrix); start Odoo `ir.cron`, Go Asynq, Rust `polo-engine`, and Python `polo-ai` workers.
8. **`T+28m` — Post-Cutover Smoke Verification ([Section 7.4](#74-post-cutover-smoke-verification-checklist)):** Run automated synthetic smoke suite on live production origin behind internal canary header before lifting public maintenance page.
9. **`T+35m` — Open Public Traffic & Hypercare:** Lift maintenance page; monitor Prometheus dashboards (`5xx`, p95 latency, Odoo worker pool, Redis rate-limit, DLQ depth = 0, Sentry error rate) continuously for 72h hypercare while keeping legacy PostgreSQL database **read-only online** for instant audit reference.

### 7.3 Credential Rotation & External Webhook URL Cutover Matrix

| External System | Pre-Cutover Action (Additive) | Cutover Switch Action | Target Canonical Endpoint / Config | Rotation & Safety Rule |
| :--- | :--- | :--- | :--- | :--- |
| **Clerk Auth & Webhooks** | Verify `CLERK_SECRET_KEY` & JWKS reachability in `polo-gateway`. | Update Clerk Dashboard webhook target (or switch DNS so same hostname hits `polo-gateway`); verify Svix `CLERK_WEBHOOK_SECRET`. | `POST https://<host>/webhooks/clerk` | Keep `SSO_ALLOWED_EMAIL_DOMAINS` identical; zero user re-login required! |
| **Dust AI Workspace** | Pre-configure target `DUST_WEBHOOK_SECRET` (or per-company secret in `polo.webhook.subscription`) & test MCP connection to new `/mcp`. | Switch Dust webhook destination & Dust MCP server URL (same hostname post-DNS flip). | `POST https://<host>/webhooks/dust` · `POST https://<host>/mcp` | Re-enable `dust-poll` 5m cron after smoke test passes; check `X-Dust-Signature` raw-body pass. |
| **Microsoft Entra / Graph (Mail, Calendar, Teams)** | Add canonical redirect URI & expanded scopes (`Mail.ReadWrite Mail.Send Calendars.ReadWrite OnlineMeetings.ReadWrite CallRecords.Read.All`) in Entra App Registration. | Trigger `email.outlook.subscription-renew` to migrate active Graph subscriptions from buggy `/integrations/integrations/microsoft/webhook` to canonical path. Keep `POLO_LEGACY_DOUBLE_PREFIX_ALIAS=true` for 7 days during transition! | `POST https://<host>/api/v1/integrations/microsoft/webhook` · `POST https://<host>/api/v1/integrations/teams/webhook` | Test `POST ?validationToken=...` handshake immediately at cutover. |
| **Google Workspace (Gmail, Calendar, Meet)** | Add canonical redirect URIs + `calendar.events` scope in Google Cloud OAuth Consent. | Activate `email.gmail.pull` & `calendar-watch-renew` pointing Google watch channels to new webhook receiver. | `GET .../api/v1/integrations/gmail/oauth/callback` · `POST .../api/v1/integrations/google/calendar/webhook` | Existing Gmail tokens continue seamlessly; users opt-in once for newly fixed Calendar/Meet scopes. |
| **Slack App** | Update Slack App manifest (`Request URL` for Events & Slash Commands + canonical OAuth Redirect URL). | Save manifest in Slack API portal; verify `url_verification` raw-body HMAC challenge passes. | `POST .../api/v1/integrations/slack/events` · `POST .../api/v1/integrations/slack/commands` | Remove `POLO_LEGACY_DOUBLE_PREFIX_ALIAS` once Prometheus confirms 0 legacy hits for 7d. |
| **Twilio (SMS & Voice)** | Verify per-org credentials decrypted & re-encrypted in `polo.integration.token`. | Point Twilio Messaging & Voice webhook URLs (form-urlencoded!) to canonical `polo-gateway` endpoints. | `POST .../api/v1/integrations/twilio/webhook/{status,inbound}` · `POST .../api/v1/integrations/twilio-voice/{webhook,twiml/:id}` | Verify `X-Twilio-Signature` validation passes on real form-encoded test SMS & call! |
| **Zoom Video** | Verify `ZOOM_ACCOUNT_ID`/`CLIENT_ID`/`CLIENT_SECRET`/`SECRET_TOKEN` in Vault. | Re-validate Zoom Event Subscription endpoint (`endpoint.url_validation` raw-body HMAC). | `POST https://<host>/api/v1/integrations/zoom/webhook` | Confirm `recording.completed` downloads into S3 AES256 before Deepgram. |
| **DocuSign** | Provision **production** DocuSign RS256 Integration Key, User ID, Private Key, and `DOCUSIGN_WEBHOOK_HMAC_KEY`. | Set `DOCUSIGN_AUTH_HOST=account.docusign.com` & `DOCUSIGN_BASE_URL=https://na*.docusign.net/restapi`; verify Connect HMAC webhook. | `POST https://<host>/api/v1/signatures/webhook/docusign` | Retires legacy sandbox hardcode (`account-d.docusign.com`) cleanly! |
| **Enrichment, AI, Storage & Obs** | Rotate `APP_SECRET`, `NPS_TOKEN_SECRET`, `POLO_INTERNAL_S2S_SECRET`, `PII_ENCRYPTION_MASTER_KEY` (via ETL), `INTEGRATION_TOKEN_KEY` (via ETL); verify Apollo, Seamless, Sillage, SharePoint, 360L, Cohere, Deepgram, LLM keys, S3 IAM, Sentry DSN & OTLP collector. | Enable outbound workers after smoke verification. | Internal private network + S3 IAM roles | Zero secret values committed or echoed; rotate legacy DB credentials after 72h hypercare. |

### 7.4 Post-Cutover Smoke Verification Checklist (Executed Before Lifting Maintenance Page)

1. **Infra & Probes:** `/livez`, `/readyz`, `/health`, `/metrics` (with `METRICS_BEARER_TOKEN`) green across `polo-gateway`, `odoo-18`, `polo-engine`, and `polo-ai`.
2. **Auth & Security Gates (`SEC-01`–`SEC-06`):**
   - Clerk JWT login resolves existing migrated user + company without creating duplicate user.
   - Non-admin (`SDR`) calling `POST /api/v1/integrations/api-keys` receives **`403 Forbidden`**.
   - Forged webhook signature on `/webhooks/dust`, `/slack/events`, `/zoom/webhook`, `/twilio-voice/twiml/:id` receives **`403`**.
   - Cross-company IDOR lookup returns **`404`**.
3. **Core CRM & Exact Micros:** List migrated Opportunities, inspect `valueMicros` & `OPP-xxxx`, perform test stage transition (and revert), confirm `polo.audit.log` entry cannot be `UPDATE`/`DELETE`d in SQL.
4. **Bid/No-Bid, RFP & `BidFact`:** Load migrated Bid Score + MemOS trace, open RFP SSE stream (verify `>35s` keep-alive past legacy 30s Nginx kill!), verify `GET /api/v1/bid-facts` returns migrated facts & citations.
5. **KAM Cockpit & MCP:** Call `GET /api/v1/kam/accounts`, execute MCP `tools/list` (assert exact **34 tools**), call `sales_toolkits_list` with `read`-only key (assert `200`), call `crm_search_companies` (assert unified `res.partner` results), verify API key calling `POST /api/v1/kam/drafts/:id/approve` gets **`403`**.
6. **Realtime WS, Yjs & Public Routes:** Connect `WS /api/realtime` & `WS /api/yjs-sync` (assert `101 Switching Protocols` — zero `rewriteUrl` collision!), open `/book/:slug` (assert shell-less!), verify `GET /api/v1/track/email/open/:token` returns `200 image/gif` and tampered `/click/:token?url=https://evil.example` returns `400`.
7. **Native Odoo Web Client:** Sign into `/odoo` as Admin, open Customer Success Kanban (`polo_cs`) and Service Desk (`polo.service.case`), verify QWeb PDF render without Chromium.

### 7.5 Automated Rollback Procedure & Triggers

| Rollback Trigger (Any Single Condition During T+0 to T+72h) | Automated Action & Recovery Window |
| :--- | :--- |
| • `polo-migrate --verify` fails any count, micros, orphan, or isolation check (`T+18m`)<br>• Post-cutover smoke suite fails any P0 gate (`SEC-01..06`, Auth, CRM, RFP, MCP)<br>• Sustained HTTP `5xx > 1.0%` for 5 minutes OR P95 latency `> 2.5s` on `/api/v1/*`<br>• Any verified cross-tenant data visibility anomaly or silent data corruption | **Immediate Rollback (< 10 min RTO):**<br>1. **Before Public Traffic Opens (`T <= 35m`):** Zero user writes occurred on Odoo. Keep legacy Front Door origin active, boot legacy `apps/api`, `apps/worker`, `apps/mcp-server` against untouched frozen legacy PostgreSQL DB, lift maintenance page. Zero data loss!<br>2. **After Public Traffic Opens (`T+35m` to `T+72h`):** Put `polo-gateway` into read-only maintenance mode → run `polo-migrate --rollback-plan --export-post-cutover-delta` (exports all records created/updated in Odoo since `cutover_ts` as replayable NDJSON so zero post-cutover user work is lost!) → flip Front Door origin + external webhook URLs back to legacy cluster → re-enable legacy BullMQ workers → reconcile exported delta into legacy DB via audited script. |

---

## Section 8 — Production Authorization Gate

> [!CAUTION]
> **MANDATORY GOVERNANCE GATE — NO PRODUCTION SWITCH WITHOUT EXPLICIT WRITTEN AUTHORIZATION**
>
> This architecture, ETL CLI, and cutover runbook are engineered to be **100% repeatable and verified in staging**, but **NO agent, engineer, or CI pipeline is authorized to execute a production database migration, DNS/Front Door traffic switch, external webhook URL repointing, or production credential cutover** until ALL of the following are recorded in a signed Change Advisory / Release Authorization ticket:
>
> 1. **Staging Rehearsal Proof:** Two consecutive passing full-scale staging rehearsals (`polo-migrate --verify` = `PASS`, `0` discrepancies across all 149 active models, 12 active micros sums, pgvector, S3 SHA-256, and `ir.rule`/RLS isolation probes) + one timed rollback drill (`RTO < 15 min`).
> 2. **Security & Compliance Sign-Off:** Written approval from the **Security Lead** confirming `SEC-01` through `SEC-06` and `OQ-07`/`OQ-09` (GDPR Art. 17/20 & EU AI Act Art. 50) pass independent verification.
> 3. **Product & Business Sign-Off:** Written approval from the **Product Owner (Tony Walteur)** resolving open business decisions (`OQ-01`–`OQ-06`) and confirming UAT parity across all 66 features (`F01`–`F66`).
> 4. **Verified Pre-Cutover Backup Proof:** Fresh encrypted production `pg_dump` + S3 snapshot verified by an automated restore test into an isolated scratch instance within `T-1h` of the window.
> 5. **Explicit Written "GO" Command:** Named sign-off from **Product Owner + Security Lead + Platform SRE** authorizing the exact UTC maintenance window. Without all five signatures, the target Odoo 18 platform remains strictly in staging / shadow mode.
