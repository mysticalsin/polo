# Polo 360° — Bank-Grade Ontological & Domain-Modeling Audit Report

**Date:** 2026-12-25  
**Scope Audited:** Complete read-only deep audit of `odoo-platform/` (all 10 Odoo 18 Community addons: `polo_core`, `polo_bid`, `polo_rfp`, `polo_kam`, `polo_account_intel`, `polo_comms`, `polo_cs`, `polo_esign`, `polo_serum`, `polo_presales`; Go `services/polo-gateway`; Rust `services/polo-engine`; Python `services/polo-ai`; React `web/src/`; Python `migration/`; `deploy/`), cross-referenced against legacy `packages/db/prisma/schema.prisma`, `packages/shared/`, `apps/worker/`, and `apps/mcp-server/`.

---

## Executive Summary & Quantified Risk Scorecard

| Metric / Structural Indicator | Verified Count | Risk Level |
|---|---|---|
| Production `.sudo()` calls in `odoo-platform/addons/` | **156** (`polo_presales`: 37, `polo_core`: 30, `polo_cs`: 26, `polo_comms`: 13, `polo_esign`: 12, `polo_bid`: 11, `polo_serum`: 10, `polo_rfp`: 8, `polo_kam`: 5, `polo_account_intel`: 4) | **P0 Critical** |
| Untyped `*_json` `fields.Text` blob columns in Odoo addons | **99** | **P1 High** |
| Independent ADR-0004 Noisy-OR implementations (diverging math/dedup) | **6** (legacy TS, Rust `evidence.rs`, Odoo `adr0004_scorer.py`, Odoo `polo_presales_engine.py`, `polo-ai` `rfp_pipeline.py`, React `bidMath.ts`) | **P0 Critical** |
| Independent PII regex scrubbers (diverging rules & redaction tags) | **4** (`ai_invocation.py`, `polo_presales_engine.py`, `polo-ai/security.py`, Rust `chunker.rs`) | **P0 Critical** |
| Independent MCP servers (diverging SERUM enforcement) | **3** (legacy `apps/mcp-server`, Go `polo-gateway/internal/mcp`, Odoo `plug_and_play_api.py`) | **P0 Critical** |
| Independent RBAC / role systems (drifting 14 vs 15 roles) | **3** (`res.groups`, `polo.rbac.role`, `res.users.polo_role_code` + hardcoded Go matrix) | **P0 Critical** |
| Independent SERUM policy evaluators (with client-supplied policy bypass) | **3** (Odoo `serum_config.py`, Go `serum/policy.go`, Python `polo-ai/security.py`) | **P0 Critical** |
| Incompatible tenant `org_id` formats in active code paths | **4** (`<uuid>`, `"company-<id>"`, `"demo-org-<id>"`, `"<int>"` -> prefixed `"polo-org-*"`) | **P0 Critical** |
| Cross-layer enum contradictions (`web/src/lib/types.ts` vs Odoo) | **14+** verified mismatches | **P1 High** |
| Services sharing single PostgreSQL `SUPERUSER` role (`odoo`) | **5 of 5** (`odoo`, `polo-gateway`, `polo-engine`, `polo-ai`, `hindsight`), 0 RLS policies | **P0 Critical** |

---

## 1. Overloaded Entities & Polymorphic Table Workarounds

### ONT-01: `res.partner` 5-Way Ontological Overloading & Incomplete `_fields_sync` Hack [P0 Critical]
- **Evidence:**
  - `res.partner` is extended with **+46 custom fields** across 3 addons: `polo_kam/models/res_partner.py:13-134` (+27 fields), `polo_account_intel/models/res_partner_intel.py:6-76` (+14 fields), `polo_cs/models/res_partner_cs.py:4` (+5 fields).
  - One polymorphic table simultaneously models **5 distinct real-world ontologies**: (1) Odoo Tenant HQ (`res.company.partner_id`), (2) Global Holding Account (`is_company=True, is_global_account=True`), (3) Regional Legal-Entity Subsidiary (`is_company=True, parent_id!=False`), (4) Individual Human Contact (`is_company=False, parent_id!=False`), and (5) Odoo User/System Bot Partner (`res.users.partner_id`, OdooBot).
  - `polo_kam/models/res_partner.py:22-54` stamps `account_tier='standard'` (`required=True`) and `kam_status='identified'` (`required=True`) onto **every** `res.partner` row — including individual contacts, Tenant HQ, and OdooBot.
- **Confirmed Workarounds & Failures:**
  1. **Incomplete `_fields_sync` parent-country overwrite hack** (`polo_kam/models/res_partner.py:230-252`): Because Odoo's `res.partner._fields_sync` copies parent address/country onto children on `parent_id` linkage, `create()` manually re-writes `('country_id', 'state_id', 'city', 'street', 'street2', 'zip')` post-create. **Blast radius:** It ONLY runs on `create()`, NOT on `write()`. Editing a Holding Company's HQ `country_id` silently overwrites every child subsidiary's legal-entity jurisdiction (`res.partner.country_id`) and corrupts `polo.access.group` country Chinese walls.
  2. **Multi-currency rollup mixing + N+1 storm** (`polo_kam/models/res_partner.py:150-229`): `_compute_gam_rollups()` executes 5-6 separate ORM queries per partner in a loop and sums raw `opp.value_micros` across multi-country subsidiaries (`lines 178-198`) **without FX conversion** (`100M JPY + 1M EUR = 101M EUR` displayed in `partner.currency_id`).
  3. **GDPR erasure filter hack** (`polo_core/models/polo_gdpr.py:161-163`): Must hardcode `('company_id', '=', company_id), ('is_company', '=', False)` so Art. 17 erasure doesn't wipe Customer Accounts or Tenant HQs — and **misses** any contact whose `company_id` is `False` (Odoo's default for contacts!).
  4. **UI-only account constraint** (`polo_account_intel/models/account_enrichment.py:39`, `contract_governance.py:23`, `polo_cs/models/cs_subscription.py:23`): `domain="[('is_company', '=', True)]"` is NOT enforced via `@api.constrains`, so RPC/API callers can attach ARR subscriptions, MSAs, and enrichments to individual contacts or Tenant HQs.

### ONT-02: `crm.lead` Lead-vs-Opportunity Duality & Broken Readonly `stage_key` Writes [P0 Critical]
- **Evidence:** `polo_bid/models/crm_lead.py:14-272` (+24 fields), `polo_esign/models/crm_lead_esign.py:4` (+2), `polo_rfp/models/polo_bid_workspace.py:69` (+2).
- **Failures:**
  1. **Dual conflicting conversion models:** `convert_lead_atomic()` (`crm_lead.py:192-271`) clones a **second** `crm.lead` row (`type='opportunity'`) and links self-FK `converted_opp_id` (`line 91`), whereas native Odoo UI (`convert_opportunity`) mutates the existing row's `type` in-place (handled separately in `crm_lead.py:183-186`). Both models coexist and produce contradictory audit/pipeline semantics.
  2. **Broken readonly `stage_key` write in Go Gateway:** `crm_lead.py:35-41` defines `stage_key` as `related='stage_id.stage_key', store=True, readonly=True`. Yet Go `services/polo-gateway/internal/api/handlers_crm.go:196` (`handleCreateOpportunity`) and `handlers_crm.go:312` (`handleOpportunityStage`) write `{"stage_key": stage}` directly to `crm.lead` without resolving `stage_id` from `crm.stage` — silently failing to change `stage_id` in Odoo!

### ONT-03: Other Overloaded Entities & Shadow Polymorphism [P1 High]
- **`project.task` dual unsynced status** (`polo_bid/models/project_task.py:37-47`): `polo_task_status` (`open|in_progress|done|blocked`) duplicates Odoo 18 native `project.task.state` (`01_in_progress`, `1_done`, etc.) and `stage_id` with zero bidirectional sync.
- **`ir.attachment` vs `polo.bid.document`** (`polo_core/models/ir_attachment_ext.py:9-43` vs `polo_rfp/models/polo_bid_document.py:19-97`): `ir.attachment` is overloaded with `polo_document_kind` (`rfp|sow|proposal|qa|reference`), `s3_storage_key`, `dust_doc_id` alongside Odoo's CSS/JS/avatar/PDF attachments, while `polo.bid.document` declares a conflicting 11-value `document_type`.
- **`mail.message` overloaded as Pinned Notes** (`polo_core/models/mail_message_ext.py:7-21`): Mixes user markdown notes (`polo_note_title`, `is_pinned`, `body_md`, `dust_doc_id`) into Odoo's system chatter/tracking/email table.
- **Shadow EAV metadata engine** (`polo_core/models/polo_custom_schema.py:116-150`, `polo_platform.py:236-265`): `polo.custom.field.value` and `polo.entity.tag` use untyped polymorphic `(entity_type: Char, entity_res_id: Integer)` with zero FK integrity. `PoloCustomFieldValue._check_value_json` (`line 142-149`) never validates values against `definition_id.field_type` (a `currency` field accepts `"banana"`), and `entity_type` is `Selection` on `PoloCustomField:51` but `Char` on `PoloCustomFieldValue:129`.
- **Semantic shoehorning on churn signals** (`polo_cs/models/cs_health_nps.py:178-190, 265-275`): Because `signal_type` omits `'nps_detractor'`, `cron_detect_churn_signals()` logs NPS detractor scores as `signal_type = 'low_usage'` (`line 273`).

---

## 2. Identity & Multi-Tenant Ontology Impedance Mismatches

### ONT-04: `company_id` / `companyId` Terminological Homonym Collision [P0 Critical]
- **Evidence:**
  - Legacy Prisma schema defines `model Org` = Tenant (`packages/db/prisma/schema.prisma:24`) and `model Company` = Customer Account (`schema.prisma:336`).
  - Odoo 18 defines `res.company` (`company_id`) = Tenant and `res.partner (is_company=True)` = Customer Account.
  - `polo_core/controllers/internal_api.py:387-401` explicitly confesses this collision: `# Guard against legacy customer-company UUID strings colliding with Odoo's integer company_id` and dynamically pops non-int `company_id` while remapping `company_legacy_uuid` to `parent_uuid` or `partner_uuid`.
  - Meanwhile, all MCP tool schemas (`polo_presales/controllers/plug_and_play_api.py:95, 115, 271, 358` and `polo-gateway/internal/mcp/tools.go`) still name the Customer Account parameter **`companyId`**, directly colliding with Odoo's Tenant `company_id`.

### ONT-05: 4-Way Tenant `org_id` Schizophrenia & Cryptographic / Memory Bank Split [P0 Critical]
- **Evidence:** The exact same Odoo tenant (e.g., `res.company.id = 3`) is serialized under **4+ incompatible string identities**:
  1. `auth.go:840` (demo): `CompanyUUID = "demo-org-3"`
  2. `auth.go:950, 988` (dev stub / non-prod JWT fallback): `CompanyUUID = "company-3"`
  3. `auth.go:563` (Odoo `/whoami`): `CompanyUUID = "<uuid-v4>"`
  4. `handlers_intel_admin.go:1705-1706` (`actorMemoryOrgID` fallback): `orgID = "3"`
  5. `polo_memos.py:60` & `polo_presales_engine.py:539`: `bank_id = "polo-org-<legacy_uuid or id>"`
  6. `handlers_intel_admin.go:1819` sends `X-Polo-Company-Id: <orgID>` (a string UUID/alias in a header named `Company-Id`).
- **Blast Radius:**
  - **Cryptographic key mismatch:** Rust `polo-engine/src/crypto.rs:163` and `migration/etl/crypto.py:100` derive per-tenant AES-256-GCM keys and HMAC email blind indices using `HKDF-SHA256(salt = org_id.as_bytes())`. Encrypting/hashing with `"3"` vs `"company-3"` vs `"<uuid>"` produces completely different keys and unsearchable/undecryptable PII.
  - **Split Hindsight memory banks & incomplete GDPR erasure:** Memories retained under one `org_id` format land in a different Hindsight bank (`polo-org-company-3` vs `polo-org-<uuid>`) and survive GDPR Art. 17 erasure executed under another format.
  - **Banking terminology hazard:** Hindsight's `bank_id` (`polo_memos.py:30, 54-60`, `hindsight_memory.py:84-91`) collides directly with "Bank" (financial institution / banking tenant / banking client) in bank compliance reviews and audit trails.

### ONT-06: Nullable `company_id` & Unscoped Multi-Tenant Leakage [P0 Critical]
- **Evidence:**
  - `polo.rbac.role.company_id` (`polo_core/models/polo_rbac.py:161-166`) is nullable (`False` = global). PostgreSQL `UNIQUE (company_id, code)` (`line 203`) allows duplicate `(NULL, 'admin')` rows because `NULL != NULL` without `NULLS NOT DISTINCT`.
  - `crm.stage.company_id` (`polo_bid/models/polo_pipeline.py:55-60`) is nullable; `crm_lead.py:224` and `polo_kam_initiative.py:225-227` query `crm.stage` by `stage_key` **without filtering `company_id`**, attaching Company A's custom stage to Company B's opportunities.
  - `polo_presales_engine.py:1068-1069, 1252` and `plug_and_play_api.py:1461` (`allow_shared_company=True`) query `('company_id', '=', False)` alongside `company.id` — and **none of the 10 addons add a strict `ir.rule` on `res.partner` or `crm.lead` blocking `company_id = False`**. Any partner/lead created without `company_id` leaks across all tenants.
  - `auth.go:906-909` defaults `companyID := 1` if a JWT omits `company_id`, binding unmapped JWTs to Tenant #1.
  - `polo_vector_embeddings` has **duplicate polymorphic identity columns** (`entity_type + entity_id + legacy_uuid` AND `source_model + entity_uuid`) and **conflicting DDL** between `deploy/init-db.sql:47-62` (no FK, `legacy_uuid NOT NULL`, `UNIQUE(company_id, legacy_uuid)`) and `polo_rfp/models/polo_reference.py:103-118` (FK to `res_company`, nullable `legacy_uuid`, `UNIQUE(company_id, entity_type, entity_id)`).
  - `PoloLegacyUuidMixin` (`mixins.py:11-33`) uses `Char(36)` (not native PG `uuid`) with per-company uniqueness, contradicting global `UNIQUE(legacy_uuid)` on `res.company:61` and `res.users:57`, and 20+ models in `polo_account_intel`, `polo_cs`, `polo_comms`, `polo_esign`, `polo_serum` redundantly redeclare `unique(company_id, legacy_uuid)`, creating duplicate B-tree unique indexes.

### ONT-07: Fragmented Actor / Principal Ontology [P1 High]
- **Evidence:** Go `Actor` (`auth.go:243-261`) carries 3 user IDs (`UserID`, `UserUUID`, `OdooUID`) + 2 company IDs + 4 authz structures (`Roles`, `Permissions`, `IsAdmin`, `APIKeyScopes`). Odoo has no `ServicePrincipal` entity, so `polo_audit_log.py:29-34, 136-142` resorts to a stringly-typed `actor_ref` (`user:<id>`, `apikey:<uuid>`, `system`, `public_booking:<slug>`, `public_sign:<uuid>`, `public_nps:<uuid>`) and models rely on fragile `env.context['polo_actor_type']` flags.

---

## 3. Money, Precision & Currency Ontology

### ONT-08: Dimensionless `value_micros` & Silent Multi-Currency Corruption [P0 Critical]
- **Evidence:**
  - `crm.lead` adds `value_micros = BigIntField(...)` (`polo_bid/models/crm_lead.py:30-34`) with **NO `currency_id` column** (relying solely on `company_id.currency_id`).
  - `polo_cs/models/cs_subscription.py:219-224`: `cron_create_renewal_opportunities()` copies `sub.arr_micros` (which may be in USD/GBP via `sub.currency_id`) directly onto `crm.lead.value_micros` (EUR company currency) with **zero FX conversion**.
  - `polo_kam/models/res_partner.py:178-198`: `_compute_gam_rollups()` adds `opp.value_micros` across international subsidiaries without FX conversion.
  - `handlers_crm.go:136`: `handleDashboardExecutive()` hardcodes `"currency": "EUR"` regardless of company currency and computes pipeline totals in Go over only `Limit: 200` opportunities (`handlers_crm.go:37`).

### ONT-09: Dual-Write `int8` Micros ↔ IEEE-754 `float` Drift & Silent Zero Coercion [P0 Critical]
- **Evidence:**
  - `crm_lead.py:144-153` (`_sync_monetary_vals`): Syncs `value_micros` ↔ `expected_revenue` ONLY if one of the two is omitted. When callers pass BOTH (`handlers_crm.go:202-204, 274-276`, `mcp/tools.go:1189`), conflicting values bypass sync.
  - `polo_core/models/fields_ext.py:11-24`: `micros_to_monetary()` quantizes to `'0.01'` and casts back to Python `float`, truncating sub-cent micros (`1_234_567` -> `1.23` -> inverse writes `1_230_000`), whereas `account_enrichment.py:87`, `contract_governance.py:288`, and `cs_subscription.py:80, 171, 308` do unquantized `float(Decimal(micros) / Decimal('1000000'))`.
  - `fields_ext.py:32-33, 53-54`: `monetary_to_micros()` silently catches `(InvalidOperation, ValueError, TypeError)` and returns `0`; `BigIntField.convert_to_cache()` coerces `None`/`False`/`''` to `0`.
  - **Float precision loss:** `handlers_crm.go:62` (`int64(float64(val) * (prob / 100.0))`) and `polo_presales_engine.py:1074, 1083` (`round(micros * (prob / 100.0))`) cast `int64` micros through IEEE-754 `float64` instead of exact integer basis-point arithmetic (`web/src/lib/micros.ts:65-70`).

### ONT-10: Cross-Language Rounding Divergence on Bid/No-Bid Go Threshold [P1 High]
- **Evidence:** Odoo `polo_bid/models/polo_bid_score.py:55` uses Python 3 banker's rounding (`round(74.5) == 74` -> `caution`), while React `web/src/lib/bidMath.ts:137` uses JS round-half-up (`Math.round(74.5) == 75` -> `bid`).

---

## 4. Stringly-Typed Enums & Illegal States Made Representable

### ONT-11: `propose_only` vs `propose-only` & Broken Denylist Regex [P0 Critical]
- **Evidence:**
  - Odoo `polo_serum/models/serum_config.py:96, 442-449` and Go `services/polo-gateway/internal/serum/policy.go:87, 552-558` default to `"propose_only"` (underscore) and enforce autonomy ONLY via a **denylist regex** `(?i)(unrestricted|write|autonomous)` — NO allowlist! Any string like `"auto_apply"`, `"full_exec"`, or `"god_mode"` **passes SERUM enforcement**.
  - Python `polo-ai/app/security.py:557-559, 577, 677` defaults to `"propose-only"` (hyphen) and requires `normalize_serum_autonomy()` (`.replace("_", "-")`).
  - Odoo `serum_config.py:522-541` (`evaluate_tool_policy`) only checks `if scope == 'write'`, ignoring mutating `scope == 'kam'` tools (`kam_ingest_transcript`, `kam_propose_session_draft`, `kam_update_task_status`, `kam_log_prospection`).

### ONT-12: NDA Confidentiality Tier Fragmentation, False Blocks & Fail-Open Gaps [P0 Critical]
- **Evidence:** **4 incompatible string vocabularies & contradictory semantics:**
  1. Odoo `polo_rfp/models/polo_bid_document.py:9-16`: `('public', 'standard', 'strict', 'tier_d_no_ai')` — fails closed on empty/unset `nda_tier` (`line 102`), labels `'strict'` as `"Private LLM Only"`.
  2. Odoo `polo_presales/models/polo_presales_engine.py:43-61, 555`: **FAILS OPEN** if `nda_tier` is `None` or `""` (`line 555`).
  3. Python `polo-ai/app/security.py:31-74` & `hindsight_memory.py:50, 186`: **OMITS `'strict'`** from `ALLOWED_AI_NDA_TIERS` (falsely rejecting Odoo Tier-C docs), yet **FAILS OPEN** on `None`/`""` (`security.py:68-69`, `hindsight_memory.py:186`)!
  4. React `web/src/lib/types.ts:4` (`'A'|'B'|'C'|'D'`) & `web/src/pages/RfpWorkspacePage.tsx:353`: Falsely states `nda_tier='D'` permits "on-premise sovereign models".
  5. **Tier-C Private-LLM-Only unenforced:** `polo-ai/app/llm_router.py` happily sends Tier-C strict NDA banking data to public cloud APIs (Claude, OpenAI, Moonshot `api.moonshot.cn`, Dust). `polo-ai/app/rfp_pipeline.py:994, 1008, 1261` hardcodes `nda_tier="standard"`.

### ONT-13: `polo_actor_type` String Drift = Human-Only Gate Bypass [P0 Critical]
- **Evidence:** `polo_core/models/polo_api_key.py:85`, `polo_rfp/models/polo_approval_gate.py:79`, `polo_kam/models/polo_kam_session.py:118`, and `plug_and_play_api.py:712` set/check `polo_actor_type == 'api'`, whereas `polo_serum/models/serum_config.py:287` checks `actor_type in ('api_key', 'agent', 'system', 'bot')` — **OMITTING `'api'`**, allowing API-key contexts to bypass `_assert_human_approver()`.

### ONT-14: Cross-Layer Enum Drift (`web/src/lib/types.ts` vs Odoo) [P1 High]
| Concept | React `web/src/lib/types.ts` | Odoo Backend Model |
|---|---|---|
| NDA Tier | `'A'\|'B'\|'C'\|'D'` (`:4`) | `'public'\|'standard'\|'strict'\|'tier_d_no_ai'` (`polo_bid_document.py:9-14`) |
| KAM Status | `'identified'\|'active'\|'expanding'\|'at_risk'\|'closed'` (`:117`) | `'identified'\|'kickoff'\|'mapped'\|'active'\|'paused'\|'closed'` (`polo_kam/res_partner.py:42-48`) |
| Contract Status | `'active'\|'expiring_soon'\|'draft'` (`:72`) | `'active'\|'pending'\|'expired'\|'terminated'` (`contract_governance.py:61-67`) |
| Contract Type | `'MSA'\|'SOW'\|'NDA'\|'Framework'` (`:71`) | `'msa'\|'sow'\|'nda'\|'framework'` (`contract_governance.py:27-33`) |
| Cross-Sell Status | `'installed'\|'whitespace'\|'in_pursuit'` (`:93`) | `'open'\|'in_progress'\|'done'` (`contract_governance.py:240-245`) |
| Decision Unit Influence | `'high'\|'medium'\|'low'` (`:134`) | `Integer 1..5` (`polo_decision_unit.py:27-31`) |
| Decision Unit Sentiment | `'champion'\|'positive'\|'neutral'\|'skeptical'\|'opposed'` (`:135`) | `'hot'\|'warm'\|'neutral'\|'cold'` (`polo_decision_unit.py:33-38`) |
| SERUM Status | `'draft'\|'validated'\|'approved'\|'published'\|'rolled_back'` (`:335`) | `'draft'\|'pending_approval'\|'approved'\|'published'\|'rolled_back'` (`serum_config.py:185-192`) |
| SERUM Surfaces | 8 surfaces (omits `retrieval`) (`:320-328`) | 9 surfaces incl. `retrieval` (`serum_config.py:15-25`, `policy.go:32-42`) |
| KAM Prospection Source | `'abc_mirror'\|'manual'` (`:295`) | `'abc'\|'manual'` (`polo_kam_prospection.py:32-35`) |
| Forecast Category | `'closed_won'` (`:19`) | `'closed'` (`polo_pipeline.py:16-22`) |
| MemOS Tier | `'L1_TRACE'\|'L2_POLICY'\|'L3_WORLD_MODEL'` (`:176`) | `'l1'\|'l2'\|'l3'` (`polo_memos.py:11-16`) |
| E-Sign Public Status | `'pending'\|'signed'\|'expired'` (`:400`) | `'draft'\|'sent'\|'viewed'\|'signed'\|'declined'\|'voided'\|'expired'` (`signature_request.py:58-67`) |

### ONT-15: Illegal Domain States Representable by Schema [P1 High]
- `polo.decision.unit` (`polo_decision_unit.py:26, 43-44`): Allows `is_champion=True` AND `is_blocker=True` simultaneously.
- `polo.bid.score` (`polo_bid_score.py:137-167, 219`): Dual `verdict` vs `recommendation` drift when `override_verdict` is set.
- `polo.compliance.row` (`polo_rfp_requirement.py:122-162`): 3 uncoordinated status fields allow `status='approved'` with `response_status='PENDING'`.
- `polo.rfp.orchestration` (`polo_rfp_orchestration.py:19-47, 181-187`): `action_pause_for_gate()` overwrites `current_phase = 'awaiting_approval'`, destroying which gate paused the pipeline.
- `polo.call.summary.confidence` uses `fields.Float` (`polo_comms/models/calls_sms_slack.py:97`) instead of `confidence_bps` (`Integer 0..10000`).

---

## 5. Dual / Split Sources of Truth & Shadow Subsystems

### ONT-16: 3-Way RBAC Split + Go 14-vs-15 Role Drift [P0 Critical]
- `res.users.polo_role_code` (15 values incl. `gam`), `polo.rbac.role` (53 keys), `res.groups` (8 groups), and Go `auth.go:111-135, 147-222` (14 roles — **omits `Global Account Manager` (`gam`)**).

### ONT-17: 3 MCP Servers & Unprotected Native Odoo `/polo/mcp` [P0 Critical]
- `plug_and_play_api.py:623-715` runs all 34 native MCP tools as `SUPERUSER_ID (su=True)` and **never calls `polo.serum.config.version.evaluate_tool_policy()`**.

### ONT-18: 6 ADR-0004 Scorers & Broken Odoo -> Rust HTTP Contract [P0 Critical]
- `polo_rfp/models/adr0004_scorer.py:252-276` posts to `/internal/v1/bidfact/score` without S2S HMAC expecting `score_bps`, while Rust `main.rs:251-362` serves `/v1/evidence/score` with S2S HMAC returning `confidence_bps`, does NOT call `dedupe_observations()`, and lacks `deny_unknown_fields`.
- `polo_presales_engine.py:365-374` omits `CEILING=0.99` and `CONTRADICTED=0.45` caps.
- `polo-ai/app/rfp_pipeline.py:183-238` uses banker's `round()` vs Rust half-away-from-zero vs Odoo `math.floor(x+0.5)`.

### ONT-19: 3 SERUM Policy Engines & Client-Supplied Policy Injection Bypass [P0 Critical]
- `polo-ai/app/main.py:303-306` (`MemoryReflectRequest`) accepts `serum_policy` in HTTP JSON and `hindsight_memory.py:300-305` trusts it; Go `handlers_intel_admin.go:1718-1770` forwards it signed with S2S HMAC!

### ONT-20: Contradictory 10-Stage RFP Pipelines, Split Config, Volatile RAM State & 99 JSON Blobs [P1 High]
- Odoo `polo_rfp_orchestration.py` puts `compliance_fill` at Stage 10 (after Gate 2); Python `rfp_pipeline.py` puts `compliance_fill` at Stage 5.
- `polo-ai` never opens Postgres/Redis; `EmbeddingService._cache`, `LlmRouter._daily_spend_micros`, `SerumPolicyClient`, and Go `realtime/hub.go` `yjsRooms` live in unbounded RAM.
- `plug_and_play_api.py:1547-1548` writes raw plaintext email & phone into `attendee_email_enc` and `attendee_phone_enc`.

---

## 6. Security & Permission Ontology Workarounds

### ONT-21: Critical `.sudo()`, Superuser Impersonation, Domain Injection & Cross-Tenant Exploits [P0 Critical]
1. **Unbalanced Domain Injection + `.sudo()` Exfiltration** (`polo_core/models/polo_analytics.py:78-124`): `list(domain) + [('company_id', '=', ...)]` with prefix `'|'` exfiltrates `res.users`, `polo.api.key`, `polo.integration.token` across tenants under `SUPERUSER_ID`!
2. **Unrestricted Superuser ETL Endpoint** (`polo_core/controllers/internal_api.py:345-350`): Allows writing arbitrary `ir.*`, `res.*`, `mail.*` models as `SUPERUSER_ID`.
3. **Tenant Admin = Platform Superadmin** (`polo_core/security/polo_security.xml:64-73`): `group_polo_admin` implies `base.group_system`.
4. **Go Shared Admin UID Impersonation** (`services/polo-gateway/internal/odoo/client.go:227-294`, `handlers_rfp_kam.go:303-312, 362-364`): All approvals/writes attributed to Admin UID 2; raw int FKs bypass `ResolveIDByUUID`.
5. **Go Gateway Cross-Tenant AI IDOR** (`handlers_rfp_kam.go:418-443`): Forwards untrusted `org_id` to `polo-ai` with valid S2S HMAC.
6. **Public E-Sign Auth Bypass & Draft Auto-Sign** (`plug_and_play_api.py:1584-1660`): Accepts non-secret `legacy_uuid`, auto-transitions `draft` -> `sent`, omits required `signer_email`.
7. **SEC-06 Audit Log Leak** (`handlers_crm.go:118-122`): `GET /api/v1/dashboard/executive` exposes `polo.audit.log` to `Read-Only` users.
8. **Fail-Open Country Scoping** (`polo_access_group.py:46, 56`, `handlers_crm.go:238-283`).
9. **Incomplete GDPR Art. 17 Erasure** (`polo_gdpr.py:145-163, 252-259`, `polo_presales_engine.py:968-1015`).

---

## 7. Lifecycle, State-Machine, Concurrency & Immutability Workarounds

### ONT-22: Bypassable State Machines via Direct `.write()`, Zero 4-Eyes & WORM Cracks [P0 Critical]
- Direct `.write({'status': ...})` bypasses workflows on `polo.approval.gate`, `polo.proposal`, `polo.submission.package`, `polo.bid.fact`, `polo.serum.config.version`, `polo.kam.session.draft`, `polo.signature.request`, `polo.workflow.action`.
- Zero 4-Eyes (`maker != checker`) across all governance gates.
- `polo_audit_log.actor_user_id` (`ondelete='set null'`) crashes WORM trigger on user delete; `polo.signature.event`, `polo.bid.fact.decision`, `polo.document.template.version`, `polo.gdpr.erasure.log` have NO PG WORM trigger and use `ondelete='cascade'`; `polo.source.chunk` has no immutability guard; `polo.ai.invocation.unlink()` bypassable via context flag.
- Ignored `Idempotency-Key` header; missing `FOR UPDATE` on version sequences; blocking `urllib` inside Odoo transactions; `_parse_iso_dt` (`plug_and_play_api.py:424-438`) strips `+HH:MM` timezone offsets instead of converting to UTC.

---

## 8. Structural Remediation Matrix (Bank-Grade Target Ontology)

Every single P0/P1 item above is mapped directly into our Phase B Debate and Phase C Implementation Waves in `docs/enterprise/ENTERPRISE_MASTER_PLAN.md`, prioritizing **making illegal states unrepresentable** at the type, ORM, API, and PostgreSQL constraint levels while maintaining 100% plug-and-play Odoo 18 Community Edition compatibility.
