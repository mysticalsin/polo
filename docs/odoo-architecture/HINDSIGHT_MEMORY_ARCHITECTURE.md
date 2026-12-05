# Polo PreSales × Hindsight Agent Memory Architecture

> **Status:** Implemented (Odoo 18 `polo_bid` MemOS schema, PostgreSQL 16 `polo_hindsight` DB, Docker Compose `hindsight` profile)  
> **Applies To:** `odoo-platform/addons/polo_bid/`, `odoo-platform/deploy/`, `odoo-platform/services/polo-ai/`, `odoo-platform/services/polo-engine/`  
> **Methodology:** `hindsight-architect` (Per-Tenant Memory Banks, Deterministic Zero-PII Tagging, Auto-Refreshing Mental Models, Defense-in-Depth Security)

---

## 1. Architectural Overview & MemOS Evolution

Polo PreSales originally modeled organizational learning as a 3-tier **MemOS** inside Odoo (`polo.memos.trace`, `polo.memos.policy`, `polo.memos.world.model`). While PostgreSQL-backed Odoo tables provide strong multi-company `ir.rule` isolation, transactional auditing, and deterministic compliance reporting, they lack temporal semantic recall, cross-opportunity entity resolution, and automatic background belief consolidation.

**Hindsight** upgrades Polo's 3-tier `MemOS` into a hybrid **System-of-Record (Odoo 18) + Biomimetic Agent Memory Engine (Hindsight on PostgreSQL 16 `pgvector`)** without breaking offline or zero-LLM-key deployments:

```mermaid
flowchart LR
    Odoo["Odoo 18 CE (polo_bid MemOS)<br/>L1 Trace / L2 Policy / L3 World Model"]
    Gate["Security & Compliance Gates<br/>NDA Tier-D 403 | ai_opt_out 403 | SERUM ADR-0003"]
    Engine["Rust polo-engine<br/>7-Rule Pre-Egress PII Scrubbing"]
    AI["Python polo-ai<br/>Hindsight Client & Orchestrator"]
    HS["Hindsight API (:8888, loopback)<br/>ApiKeyTenantExtension + MemoryDefenseRegexExtension"]
    PG["PostgreSQL 16 pgvector<br/>Dedicated DB: polo_hindsight (vector, pgcrypto)"]

    Odoo -->|"L1 Events / L2 Directives / GDPR Art. 17"| Gate
    Gate -->|"Allowed (non-Tier-D, non-opt-out)"| Engine
    Engine -->|"Redacted Payload + Zero-PII Tags"| AI
    AI -->|"retain / recall / reflect (Bearer API Key)"| HS
    HS <--> PG
    HS -->|"document_id / directive_id / mental_model_id"| Odoo
```

### 3-Tier MemOS → Hindsight Mapping

| Polo MemOS Tier | Odoo 18 Authoritative Model (`polo_bid`) | Hindsight Primitive | Sync & Lineage Fields on Odoo Model | Operational Role |
| :--- | :--- | :--- | :--- | :--- |
| **L1 — Episodic Traces** | `polo.memos.trace` | `retain` (Immutable Episodic Documents & Extracted Facts) | `hindsight_bank_id` (computed, stored, indexed), `hindsight_document_id`, `hindsight_sync_state` (`pending`, `retained`, `skipped_tier_d`, `erased_gdpr`, `error`) | Captures scrubbed Bid/No-Bid decisions, RFP requirement outcomes, Win/Loss post-mortems, Call summaries, and KAM check-ins. |
| **L2 — Distilled Policies** | `polo.memos.policy` | **Observations & Directives** | `hindsight_directive_id` (indexed) | Encodes hard organizational rules (e.g., discount floors, cite-or-omit compliance constraints, escalation mandates) injected into every Hindsight `reflect` prompt. |
| **L3 — World Model Beliefs** | `polo.memos.world.model` | **Auto-Refreshing Mental Models** | `hindsight_mental_model_id` (indexed) | Maintains consolidated, living domain synthesis (org bid lessons, account buying profiles, KAM health) refreshed automatically after background consolidation, mirrored back to Odoo with expiry metadata. |

---

## 2. Per-Tenant Bank Strategy & Disposition

### 2.1 Strict Per-Company Bank Isolation

Every Odoo `res.company` tenant maps 1-to-1 to a dedicated Hindsight Memory Bank via the canonical helper `polo.memos.trace.get_hindsight_bank_id(company=None)`:

```text
polo-org-{company.legacy_uuid}   # Primary canonical identifier (UUIDv4 from polo_core)
polo-org-{company.id}            # Deterministic fallback if legacy_uuid is unset
```

- **Zero cross-tenant sharing:** A bank NEVER spans multiple `res.company` records. Cross-tenant isolation is enforced simultaneously at three layers:
  1. Odoo `ir.rule` (`rule_polo_memos_*_company` in `polo_bid/security/polo_bid_security.xml`).
  2. `polo-ai` bank resolution derived strictly from the authenticated tenant context (never client-supplied bank IDs).
  3. Hindsight bank boundary backed by dedicated PostgreSQL 16 database `polo_hindsight` (`vector` + `pgcrypto`) inside the shared `pgvector/pgvector:pg16` cluster, completely separated from `polo_odoo` and `polo_legacy`.

### 2.2 PreSales Bank Disposition Profile

Every newly provisioned `polo-org-*` bank is initialized with a high-rigor enterprise PreSales disposition:

| Disposition Axis | Value (1–5) | Rationale for Enterprise PreSales & Bid Piloting |
| :--- | :---: | :--- |
| **`skepticism`** | **`4`** | Enforces Polo's **cite-or-omit** discipline: resists unverified capability claims, flags missing certifications or conflicting historical RFP answers, and demands evidence before endorsing a bid verdict. |
| **`literalism`** | **`4`** | Preserves exact commercial figures (64-bit integer micros, discount caps), SLA clauses, contractual deadlines, and security questionnaire wording without creative drift. |
| **`empathy`** | **`3`** | Balanced reading of buyer, Decision Unit, and KAM consultant sentiment—captures political friction, champion enthusiasm, and churn warning signals without over-indexing on isolated emotional remarks. |

---

## 3. Deterministic Identity Tag Schema (Zero PII)

All Hindsight `retain`, `recall`, `reflect`, and Mental Model definitions use **strict, deterministic, zero-PII identity tags**.

### 3.1 Canonical Tag Namespaces

| Namespace | Format | Source Entity | Allowed Values |
| :--- | :--- | :--- | :--- |
| **Account** | `account:{partner_legacy_uuid}` | `res.partner` (`is_company=True`) | UUIDv4 / opaque surrogate ID only |
| **Opportunity** | `opp:{lead_legacy_uuid}` | `crm.lead` (`type='opportunity'`) | UUIDv4 / opaque surrogate ID only |
| **Actor User** | `user:{user_legacy_uuid}` | `res.users` | UUIDv4 / opaque surrogate ID only |
| **Workspace** | `workspace:{workspace_uuid}` | RFP / Proposal Workspace | UUIDv4 / opaque surrogate ID only |
| **Module** | `module:{module_key}` | Polo domain module | Closed enum: `bid_score`, `rfp`, `win_loss`, `competitor`, `calls`, `kam`, `cs`, `forecast` |

**Non-Negotiable Tag Hygiene Invariant:** NEVER embed personal names, email addresses, phone numbers, company legal names, deal titles, or free-text prose inside tags. Tags are indexed plaintext metadata and must remain 100% GDPR-neutral so subject erasure never requires scanning tag vocabularies for PII.

### 3.2 Strict Recall Filtering (`any_strict` vs. `all_strict`)

Polo NEVER runs untagged or loose (`any` / `all` including untagged) recall in multi-account workspaces:

- **`all_strict` (Intersection — Default for Account / Opportunity / KAM Workflows):**
  - Opportunity RFP drafting: `tags=["account:{acct_uuid}", "opp:{opp_uuid}"]`, `tags_match="all_strict"` (returns ONLY memories explicitly tagged with both that account and opportunity; excludes untagged items and sibling opportunities).
  - Account-level KAM health: `tags=["account:{acct_uuid}", "module:kam"]`, `tags_match="all_strict"`.
- **`any_strict` (Union of Explicit Scopes — Org-Wide Playbooks & Cross-Module Account Briefs):**
  - Full account pre-call brief combining RFP + Calls + Bid History: `tags=["account:{acct_uuid}"]`, `tags_match="any_strict"` (strictly excludes untagged records).
  - Org-wide Bid Lessons synthesis: `tags=["module:bid_score", "module:win_loss", "module:rfp", "module:competitor"]`, `tags_match="any_strict"`.

---

## 4. Polo Mental Model Blueprints (L3 Auto-Refreshing Synthesis)

Hindsight Mental Models replace stale periodic cron summaries with consolidated, auto-refreshing views that mirror into `polo.memos.world.model` via `hindsight_mental_model_id`.

### Blueprint 1: Organization-Wide Bid Lessons (`bid-lessons-org`)

- **Mental Model ID:** `bid-lessons-org`
- **Odoo L3 Mirror:** `polo.memos.world.model` (`domain='bid_lessons'`, `key='bid-lessons-org'`, `hindsight_mental_model_id='bid-lessons-org'`)
- **Scope:** `tags=["module:bid_score", "module:win_loss", "module:rfp", "module:competitor"]`, `tags_match="any_strict"`
- **Trigger:** `refresh_after_consolidation: true`
- **Source Query:**
  > Synthesize recurring Bid/No-Bid win and loss drivers across this organization. Identify which evaluation criteria predict Closed-Won vs. Closed-Lost, when manual Bid overrides succeeded or failed, recurring competitor pricing/technical objections, and top compliance gaps observed in RFP extractions. Cite concrete patterns and omit unverified claims.

### Blueprint 2: Account Buying & Technical Profile (`account-profile-{account_id}`)

- **Mental Model ID:** `account-profile-{account_id}` (where `{account_id}` is `res.partner.legacy_uuid`)
- **Odoo L3 Mirror:** `polo.memos.world.model` (`domain='account_profile'`, `key='account-profile-{account_id}'`)
- **Scope:** `tags=["account:{account_id}"]`, `tags_match="all_strict"`
- **Trigger:** `refresh_after_consolidation: true`
- **Source Query:**
  > Build a concise enterprise account dossier for this customer: procurement process and decision-unit dynamics (champions vs. blockers, without personal PII), technical architecture and security/compliance mandates (ISO 27001, SOC 2, sovereign cloud, NDA constraints), historical RFP objections, and proven win themes from prior interactions.

### Blueprint 3: KAM Account Health & Expansion Radar (`kam-account-health-{account_id}`)

- **Mental Model ID:** `kam-account-health-{account_id}` (where `{account_id}` is `res.partner.legacy_uuid`)
- **Odoo L3 Mirror:** `polo.memos.world.model` (`domain='kam_health'`, `key='kam-account-health-{account_id}'`)
- **Scope:** `tags=["account:{account_id}", "module:kam"]`, `tags_match="all_strict"` (supplemented with `module:cs` when CS/NPS telemetry is opted in)
- **Trigger:** `refresh_after_consolidation: true`
- **Source Query:**
  > Summarize current Key Account Management health for this account: consultant delivery satisfaction trends, renewal or churn risk indicators, executive sponsor engagement, recurring delivery escalations, and concrete cross-sell/upsell expansion signals. Flag risk severity objectively with supporting trace evidence.

---

## 5. Enterprise Security & Compliance Matrix

| Control Domain | Enforcement Point | Fail-Closed Behavior | Audit & Traceability |
| :--- | :--- | :--- | :--- |
| **NDA Tier-D Block (`403`)** | `polo-ai` (`security.is_document_ai_safe` / `assert_document_ai_safe`) before any Hindsight `retain`/`recall`/`reflect` | Any document or opportunity marked `tier_d_no_ai` (or unknown/unrecognized NDA tier) is **hard-blocked with HTTP `403`**. Zero payload bytes leave the perimeter. | `polo.memos.trace.hindsight_sync_state = 'skipped_tier_d'`; `hindsight_document_id` remains `NULL`. |
| **Account & Consultant AI Opt-Out (`403`)** | `res.partner.ai_opt_out` (`polo_account_intel/models/res_partner_intel.py`) & `polo.kam.consultant.ai_opt_out` (`polo_kam/models/polo_kam_consultant.py`) checked by `polo-ai` | Any opted-out account or consultant fails closed with HTTP **`403`** on `retain`, `recall`, `reflect`, and Mental Model creation/refresh. | `polo.memos.trace.hindsight_sync_state = 'skipped_tier_d'`; existing Mental Model for opted-out account is purged. |
| **Double PII Scrubbing (Defense-in-Depth)** | **Layer 1:** Rust `polo-engine` `/v1/pii/scan` (7-rule deterministic redaction before egress from `polo-ai`).<br>**Layer 2:** Hindsight built-in `HINDSIGHT_API_MEMORY_DEFENSE_EXTENSION=hindsight_api.extensions.builtin.memory_defense_regex:MemoryDefenseRegexExtension`. | Unredacted emails, IBANs, SSNs, phone numbers, API keys, and prompt-injection patterns are stripped or rejected before memory persistence. | Rust scan summary logged; Hindsight defense blocks anomalous ingestion server-side. |
| **SERUM ADR-0003 Fail-Closed `reflect`** | `polo-ai` SERUM policy client (`security.py`) wrapping `reflect`, directive writes, and mental-model mutations | If SERUM denies the action, requires `approval_confirmed=True` / `propose-only`, or is unreachable, `reflect` **fails closed** (`403` / `503`) and never auto-mutates Odoo records. | Logged in `polo.serum.policy.eval` and `polo.audit.log`. |
| **GDPR Art. 17 Subject Erasure Sync** | Triggered alongside `polo.gdpr.erasure.log` (`polo_core/models/polo_gdpr.py`) | Deletes affected Hindsight documents by `hindsight_document_id` (or drops the entire `polo-org-{uuid}` bank on full tenant offboarding), forces asynchronous Mental Model refresh to evict derived facts, and updates Odoo traces to `hindsight_sync_state = 'erased_gdpr'`. | One-way `subject_email_sha256` receipt in `polo.gdpr.erasure.log`; immutable PostgreSQL `polo_audit_log_immutable_trg` audit trail. |
| **Transport, Network & Tenant Auth** | `odoo-platform/deploy/docker-compose.yml` | Host ports bound strictly to loopback (`127.0.0.1:${HINDSIGHT_PORT:-18888}:8888`, `127.0.0.1:${HINDSIGHT_UI_PORT:-19999}:9999` — NEVER `0.0.0.0`). `HINDSIGHT_API_TENANT_EXTENSION=hindsight_api.extensions.builtin.tenant:ApiKeyTenantExtension` enforces Bearer `HINDSIGHT_API_KEY`. Zero hardcoded fallback secrets. | `stop_grace_period: 75s` guarantees clean draining of background consolidation jobs on container shutdown. |

---

## 6. Deployment & Operations

### 6.1 Database & Docker Compose Profile

- **Dedicated PostgreSQL 16 DB:** `odoo-platform/deploy/init-db.sql` idempotently provisions `polo_hindsight` with `CREATE EXTENSION IF NOT EXISTS vector;` and `CREATE EXTENSION IF NOT EXISTS pgcrypto;` on the existing `pgvector/pgvector:pg16` instance.
- **Opt-In Compose Profile (`hindsight`):**
  - Default offline / core stack (no paid LLM key required):
    ```bash
    docker compose -f odoo-platform/deploy/docker-compose.yml up -d
    ```
  - Full stack with Hindsight Agent Memory enabled (requires `HINDSIGHT_API_KEY`, `HINDSIGHT_API_LLM_API_KEY`, and `HINDSIGHT_API_URL=http://hindsight:8888` in `.env`):
    ```bash
    docker compose -f odoo-platform/deploy/docker-compose.yml --profile hindsight up -d
    ```
- **Healthcheck:** `GET http://127.0.0.1:8888/health` (container-local; exposed on host loopback `127.0.0.1:18888` and Hindsight Console UI on `127.0.0.1:19999`).

### 6.2 `mysticalsin/software-factory` Integration Readiness

This memory architecture is intentionally decoupled and ready to plug into **`mysticalsin/software-factory`** automation pipelines (for example, standardized Hindsight evaluation harnesses, automated memory-defense red-team suites, directive promotion workflows, and multi-tenant bank provisioning templates) once the private `mysticalsin/software-factory` repository is attached to the workspace project resources. Until attached, Polo operates completely self-contained on the Odoo 18 + `polo-ai` + `polo-engine` + Hindsight Docker Compose stack with zero external private-repo build dependencies.
