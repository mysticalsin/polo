# BidStack 360° / Polo PreSales — End-to-End Business Workflows & Hardcoded Rules

> **Ground-Truth Verification Note:** Every workflow step, state machine transition, scoring formula, threshold, SLA window, queue name, and implementation caveat in this document is verified directly against `apps/api/src/**`, `apps/worker/src/**`, `packages/shared/src/**`, `packages/memos/src/**`, `packages/db/src/**`, and `apps/web/src/**`. Where documentation (`docs/adr/*`, `handoff/openapi.yaml`, inline comments) diverges from live code, the discrepancy is explicitly flagged.

---

## Table of Contents

1. [Lead Capture, BANT Qualification, Territory Routing, Lead Rot Detection & Conversion](#1-lead-capture-bant-qualification-territory-routing-lead-rot-detection--conversion)
2. [Opportunity 360° Lifecycle, Pipeline Stage Transitions, Win/Loss & Competitor Radar](#2-opportunity-360-lifecycle-pipeline-stage-transitions-winloss--competitor-radar)
3. [Bid / No-Bid Weighted Scoring & MemOS Calibration Flywheel](#3-bid--no-bid-weighted-scoring--memos-calibration-flywheel)
4. [RFP Automation Engine (Upload → Extraction → Matching → BidFact Ledger → Drafting → Legal Scan → QA → Approval Gate)](#4-rfp-automation-engine)
5. [Key Account Management (KAM) Operating Loop](#5-key-account-management-kam-operating-loop)
6. [Sales Quotations, Orders, ERP/Odoo Presales Kit, Contracts & Multi-Currency Exchange Rates](#6-sales-quotations-orders-erp-odoo-presales-kit-contracts--multi-currency-exchange-rates)
7. [Visual Workflow Automation Engine & Outbound Webhooks](#7-visual-workflow-automation-engine--outbound-webhooks)
8. [Two-Way Calendar Sync (Google + Microsoft) & Public Booking Pages](#8-two-way-calendar-sync-google--microsoft--public-booking-pages)
9. [Omnichannel Email, Tracking Pixels, SMS (Twilio), Slack Commands & Notifications](#9-omnichannel-email-tracking-pixels-sms-twilio-slack-commands--notifications)
10. [Voice & Video Call Intelligence Pipeline](#10-voice--video-call-intelligence-pipeline)
11. [Document Templates, E-Signature Envelope & Public Signing](#11-document-templates-e-signature-envelope--public-signing)
12. [Customer Success Engine (Health Score, Churn, NPS, Renewals, Expansion) & Service Desk](#12-customer-success-engine--service-desk)
13. [Predictive ML Deal & Lead Scoring (Feature Extraction, Training & Inference)](#13-predictive-ml-deal--lead-scoring)
14. [Multi-Agent Crew Execution & AI Assistant](#14-multi-agent-crew-execution--ai-assistant)
15. [Data Migration, Duplicate Merge, Custom Objects/Fields, Yjs Collaboration, SERUM Control Plane & GDPR](#15-data-migration-duplicate-merge-custom-objects-yjs-serum--gdpr)
16. [Master Catalog of Hardcoded Business Rules, State Machines, Formulas, Thresholds & SLAs](#16-master-catalog-of-hardcoded-business-rules-state-machines-formulas-thresholds--slas)

---

## 1. Lead Capture, BANT Qualification, Territory Routing, Lead Rot Detection & Conversion

### End-to-End 10-Step Flow

| Step | Layer | Verified Behavior & Evidence |
|---|---|---|
| **1. Entry Point** | Web UI / Chrome Ext / SDK / API | `/leads`, `/leads/new`, `/leads/:id` (`apps/web/src/routes/AppRoutes.tsx`), Chrome extension (`apps/chrome-extension/src/background/api.js` → `POST /leads`), or REST API. |
| **2. User Action** | Lead Lifecycle | Rep captures lead with BANT fields (`budget`, `authority`, `need`, `timeline`), updates status/score/custom fields, runs territory routing evaluation, inspects Lead Rot badges/recovery plays, and clicks **Convert Lead**. |
| **3. Frontend** | React Query + API Client | Calls `POST /api/v1/leads`, `PATCH /api/v1/leads/:id`, `POST /api/v1/lead-routing-rules/evaluate`, `GET /api/v1/lead-rot/config`, `POST /api/v1/leads/:id/recovery-suggest`, and `POST /api/v1/leads/:id/convert`. |
| **4. Backend** | Fastify Route Handlers | `routes/leads.write.routes.ts` (all gated by `leads:write` via plugin `preHandler` hook), `routes/leads.read.routes.ts`, `routes/territories-routing.ts`, `services/territories/lead-routing.service.ts`, and `routes/lead-rot.ts`. |
| **5. Data Read** | Prisma (PostgreSQL) | Validates `ownerId` belongs to `req.auth.orgId` (`user.findFirst`); evaluates active `LeadRoutingRule` ordered by `priority DESC`; reads `LeadStageRotConfig` override or `LEAD_ROT_DEFAULTS`; reads `Lead` before mutation/convert. |
| **6. Data Written** | Prisma `$transaction` | **Create:** Inserts `Lead` + `AuditLog` (`lead.create`). **Patch:** Updates `Lead` (`updateMany` org-scoped), upserts `CustomFieldValue`s inside the same `$transaction` (atomic rollback on CF error), logs `lead.update`. **Routing:** Atomically increments `LeadRoutingRule.roundRobinIndex` (`increment: 1`). **Convert:** Inside one `$transaction` wrapped by `withOpportunityCodeRetry`, creates `Contact`, mints `Opportunity` via `mintOpportunityTx` (auto-links existing `Company` by normalized customer name, never auto-creates company), atomically flips `Lead.status = 'converted'` (`where: { status: { not: 'converted' } }`), stamps `convertedToOpportunityId` & `convertedAt`, logs `lead.convert`. **Delete:** Soft-deletes `Lead` (`deletedAt`) + `lead.delete`. |
| **7. External APIs / Queues** | Async Side Effects | `pushLeadToDust(id, orgId)` (fire-and-forget Dust sync), `fanOutWebhookEvent(orgId, 'lead.created', ...)` (`webhook.delivery` queue), `dispatchWorkflowEvent(orgId, 'record_created', 'lead', id, ...)` (`workflow.dispatch` queue). |
| **8. Business Rules** | Hardcoded Invariants | • Rate limits: create `30/min`, patch `60/min`, convert `15/min`, delete `10/min`.<br>• Conversion rejects `converted` and `disqualified` leads with `409 Conflict` (`leads.write.routes.ts:271-276`); concurrent converts serialize via `where: { status: { not: 'converted' } }` returning `409`.<br>• Routing criteria (`lead-routing.service.ts:128-156`): first active rule (highest `priority`) matching `industry`, `countryCode`, and `valueMicros >= criteria.minValue`; if `roundRobinTeam.length > 0`, selects `team[roundRobinIndex % team.length]`.<br>• Lead Rot defaults (`packages/shared/src/schemas/lead-rot.ts:15-22`): `new: 7d`, `contacted: 14d`, `qualified: 21d`, `nurture: 30d`, `disqualified: null`, `converted: null`. `isRotten = rottenDays !== null && floor((now - statusChangedAt)/86400s) >= rottenDays`.<br>• Recovery plays (`lead-rot.ts:158-203` — **heuristic stub, not yet Dust AI**): `send_reengagement_email` (`0.75`, new/contacted), `schedule_call` (`0.60`, contacted/qualified), `add_to_nurture` (`0.55`, nurture/qualified), `mark_lost` (`0.40`, all rotten leads), max 4 plays. |
| **9. UI Result** | Optimistic/Refetched View | Kanban cards display rot badges & recovery plays; conversion navigates to newly minted Opportunity 360° page with linked Contact. |
| **10. Notifications / Follow-Ups** | Downstream Workflows | Active `record_created` workflows matching `recordType: 'lead'` may create tasks, send owner notifications (`input.ownerId`), or fire webhooks. |

```mermaid
flowchart LR
  A["Lead Created (POST /api/v1/leads)"] --> B["LeadRoutingRule.evaluate (priority DESC + round-robin)"]
  A --> C["Dust Push + Webhook lead.created + Workflow record_created"]
  B --> D["Status Progression: new -> contacted -> qualified -> nurture"]
  D -->|"daysInStage >= rottenDays"| E["Lead Rot Alert (7/14/21/30d) + Heuristic Recovery Plays"]
  D -->|"POST /leads/:id/convert"| F["Atomic Tx + Code Retry"]
  F --> G["Contact Created"]
  F --> H["Opportunity Minted (link-only Company)"]
  F --> I["Lead -> converted (409 on race / disqualified)"]
```

---

## 2. Opportunity 360° Lifecycle, Pipeline Stage Transitions, Win/Loss & Competitor Radar

### End-to-End 10-Step Flow

| Step | Layer | Verified Behavior & Evidence |
|---|---|---|
| **1. Entry Point** | Web UI / API / SDK | `/opportunities`, `/opportunities/:id`, `/pipeline`, `/win-loss` (`apps/web/src/routes/AppRoutes.tsx`). |
| **2. User Action** | Deal Piloting | User creates/edits opportunity, drags Kanban card across pipeline stages, links decision-unit contacts, generates executive brief, tracks competitors, and records win/loss outcome analysis. |
| **3. Frontend** | React Query | Calls `GET/POST/PATCH/DELETE /api/v1/opportunities`, `POST /api/v1/opportunities/:id/stage`, `POST /api/v1/opportunities/:id/brief`, `/api/v1/opportunity-contacts`, `/api/v1/opportunities/:id/timeline`, `/api/v1/competitors`, and `/api/v1/win-loss`. |
| **4. Backend** | Fastify Routes | `routes/opportunities.ts` (registers `opportunities.export.ts`, `opportunities.mutations.ts`, `opportunities.transitions.ts`), `routes/opportunity-contacts.ts`, `routes/opportunity-timeline.ts`, `routes/competitors.ts`, `routes/win-loss.ts`, `services/opportunities/mint.ts`. |
| **5. Data Read** | Prisma | Reads `Opportunity` scoped by `orgId` + country access scope (`applyOpportunityScope` in `lib/access-scope.ts`), `PipelineStage` (validating active, non-archived stage in org's pipeline), linked `Task` (top 8), `Contact` (top 8), `Note` (top 5) for brief, `Competitor`, `WinLossRecord` (scan cap `1000`, recent cap `50`). |
| **6. Data Written** | Prisma `$transaction` | **Stage Transition (`opportunities.transitions.ts:103-149`):** Optimistic concurrency guard `updateMany({ where: { id, orgId, deletedAt: null, stage: opp.stage, pipelineStageId: opp.pipelineStageId }, data: { stage, pipelineStageId } })` — `count === 0` throws `409 Conflict` (lost update). Logs `opportunity.stage` in `AuditLog`. **Competitors / Win-Loss:** Creates/updates `Competitor`, `OpportunityCompetitor`, `WinLossRecord` + audit entries. |
| **7. External APIs / Queues** | Async Side Effects | `pushOpportunityToDust(id, orgId)`, `fanOutWebhookEvent(orgId, 'opportunity.stage_changed', ...)`, `dispatchWorkflowEvent(orgId, 'stage_changed', 'opportunity', id, ...)`; competitor research enqueues `competitor.research` worker (`apps/worker/src/queues/competitor-research.ts`) using SSRF-safe fetch (`safe-research-fetch.ts`). |
| **8. Business Rules** | Hardcoded Invariants | • **Canonical Stage Enum** (`opportunities.transitions.ts:35-43`): `s1_lead`, `s1_ongoing`, `s2_sent`, `s3_technical_iteration`, `s4_negotiation`, `closed_won`, `closed_lost`. *(Contradicts stale `handoff/openapi.yaml`.)*<br>• **Grounded Executive Brief (`opportunities.transitions.ts:205-280`, `opportunities.brief.ts`):** Purely deterministic (`model: 'crm-grounded-v1'`, zero LLM call) assembling opp metadata + tasks + contacts + notes; replaces contacts where `aiOptOut === true` with `'Opted-out stakeholder (PII withheld)'`.<br>• **Monetary Convention:** Stored as `valueMicros` (`BigInt` = currency × `1e6`).<br>• **Bid Deadline Alert Worker (`apps/worker/src/queues/bid-deadline-alerts.helpers.ts`):** Alerts at `[7, 3, 1]` days before `dueDate` (picks **nearest crossed bucket only**, deduped once-ever per `(opportunityId, threshold)` via `Notification.url = /opportunities/:id?deadline=:t`) and once-ever overdue alert (`OVERDUE_DEDUPE_THRESHOLD = 0` when `daysUntil < 0`). |
| **9. UI Result** | Cockpit & Kanban | Pipeline board updates stage/probability; Opportunity 360° renders timeline, decision unit, brief markdown, competitor cards, and win/loss analytics. |
| **10. Notifications / Follow-Ups** | In-App + Workflow | On real stage change by someone other than `ownerId`, **awaits** `createNotification(type: 'stage_change')` to `ownerId` (swallows failure so move succeeds). Deadline worker alerts owner at 7d/3d/1d/overdue. |

```mermaid
stateDiagram-v2
  [*] --> s1_lead
  s1_lead --> s1_ongoing
  s1_ongoing --> s2_sent
  s2_sent --> s3_technical_iteration
  s3_technical_iteration --> s4_negotiation
  s4_negotiation --> closed_won
  s4_negotiation --> closed_lost
  s1_lead --> closed_lost
  s1_ongoing --> closed_lost
  s2_sent --> closed_lost
  s3_technical_iteration --> closed_lost
```

---

## 3. Bid / No-Bid Weighted Scoring & MemOS Calibration Flywheel

### End-to-End 10-Step Flow

| Step | Layer | Verified Behavior & Evidence |
|---|---|---|
| **1. Entry Point** | Web UI | `/bid-matrix` or Opportunity 360° Bid/No-Bid panel. |
| **2. User Action** | Qualification Gate | Bid manager optionally runs **AI Calibrate** to pre-fill 10 criteria (0–5 scale), adjusts scores, submits decision (or **Override** with ≥30-char justification if below bid threshold), and optionally invokes **Defend** to generate executive justification. |
| **3. Frontend** | React Query | Calls `POST /api/v1/bid-scores/:opportunityId/ai-calibrate`, `POST /api/v1/bid-scores`, `GET /api/v1/bid-scores/:opportunityId/latest`, and `POST /api/v1/bid-scores/:id/defend`. |
| **4. Backend** | Fastify + MemOS + Dust | `routes/bid-scores.ts`, `packages/shared/src/schemas/bid-criteria.ts` (`computeBidComposite`), `packages/memos/src/index.ts` (`MemOSService`), `services/ai/dust-agent.service.ts` (`defendBidScore`). |
| **5. Data Read** | Prisma + MemOS | Verifies `Opportunity` in `orgId`; fetches L2 `MemosPolicy` (`scopeType='opportunity'`, `category='bid_pattern'`, limit 5–10) and L3 `MemosWorldModel` (`domain='win_rate'`, `expiresAt > now`, limit 5). |
| **6. Data Written** | Prisma `$transaction` + MemOS | Mints sequential `version` (`latest.version + 1`) inside `$transaction` with up to **5 retry attempts** on `(orgId, opportunityId, version)` `P2002` collision (`bid-scores.ts:165-221`). Inserts `BidScore`; on override also writes `AuditLog` (`bid_score.override`). Logs MemOS **L1 `MemosTrace`** (`module: 'bid_nobid'`, `action: 'score'`); if `totalScore >= 90 || totalScore <= 20`, upserts MemOS **L2 `MemosPolicy`** (`confidence: 8500`). |
| **7. External APIs** | Dust AI | `ai-calibrate` is currently **local heuristic calibration** (reports whether `DUST_API_KEY` is set); `defend` calls `defendBidScore()` → Dust agent (or stub fallback). |
| **8. Business Rules** | Hardcoded Scoring Formula & Thresholds | • **10 Criteria (Weights Sum = `100`, `packages/shared/src/schemas/bid-criteria.ts:35-123`):** Strategic (`strategic_fit: 14`, `relationship: 8`, `competitive: 12` = 34), Technical (`tech_capability: 12`, `resource_avail: 10`, `solution_ready: 8` = 30), Commercial (`deal_size: 12`, `payment_terms: 8` = 20), Risk (`financial_risk: 10`, `timeline_risk: 6` = 16).<br>• **Composite Formula:** `totalScore = Math.round((Σ (clamp(rating, 0, 5) / 5 * weight) / 100) * 100)`. Missing criteria score `0` (divisor always `100`).<br>• **Recommendation Bands:** `bid >= 75`, `proceed_with_caution >= 50`, `no_bid < 50`.<br>• **Override Rule (`bid-scores.ts:135-149`):** `decision: 'override'` forbidden if already `bid` (`400`); requires `override.justification` ≥ 30 chars.<br>• **AI Calibrate Heuristics (`bid-scores.ts:324-371`):** Starts all criteria at `3`; L2 policy `'strong'` → `strategic_fit + 1`; `'weak'|'risk'` → `financial_risk - 1`; `'profit'|'margin'` → `financial_risk + 1`; L3 `trend === 'up'` → `competitive + 1`; `opp.probability > 70` → `relationship + 1`; `opp.valueMicros > 10_000_000_000_000` (> €10M) → `deal_size = 5`.<br>• Rate limits: `POST /bid-scores` `30/min`, `ai-calibrate` `10/min`, `defend` `10/min`. |
| **9. UI Result** | Score Card & History | Renders versioned composite gauge, 4 category subscores, recommendation badge, and AI defense memo. |
| **10. Notifications / Follow-Ups** | Escalation | On override, queries all org users holding roles `'Manager'` or `'Sales Manager'` (limit 100) and dispatches `notifyUsers(type: 'bid_override', excludeUserId: actor)`. |

---

## 4. RFP Automation Engine

*(Drop PDF/DOCX → Extraction Sandbox/OCR → Requirement Extraction → Embedding & Hybrid Reference/Story Matching → Propose-Only BidFact Ledger → Section Planning & Drafting Gate → Multi-Persona Legal/Risk Scan → Proposal Compilation → QA Review → Final Human Approval Gate)*

### End-to-End 10-Step Flow

| Step | Layer | Verified Behavior & Evidence |
|---|---|---|
| **1. Entry Point** | Web UI | `/rfp-response`, `/rfp/:id/pipeline`, `/proposals/:id` (Bid Workspace). |
| **2. User Action** | Two-Step Upload + Two Human Gates | Bid manager uploads RFP document (via presigned URL + `POST /api/v1/files/finalize`), starts pipeline (`POST /api/v1/opportunities/:opportunityId/rfp/upload`), monitors real-time SSE stream, approves section drafting gate (`approve-drafting`), reviews/accepts or dismisses `BidFact` proposals (`POST /api/v1/bid-facts/:id/decide`), resolves/waives high/critical `ReviewIssue`s, and passes final EU AI Act Art. 50 approval gate (`POST /api/v1/proposals/:proposalId/rfp-approve`). |
| **3. Frontend** | EventSource SSE + React Query | Uploads file (`POST /api/v1/files/presign` → direct PUT → `POST /api/v1/files/finalize`), triggers `POST /api/v1/opportunities/:id/rfp/upload`, opens `EventSource` to `GET /api/v1/bid-workspaces/:workspaceId/rfp/:orchestrationId/stream`, calls `approve-drafting`, `rfp-autofill`, `GET /api/v1/bid-facts`, `POST /api/v1/bid-facts/:id/decide`, and `POST /api/v1/proposals/:proposalId/rfp-approve`. |
| **4. Backend + Worker** | Fastify + 10 BullMQ Queues | API: `routes/rfp-pipeline.ts`, `routes/rfp-pipeline-stream.ts`, `routes/bid-facts.ts`, `routes/bid-workspace*.ts`. Worker chain: `rfp-orchestrator.ts` → `rfp-requirement-extract.processor.ts` → `rfp-embed-requirement.ts` + `rfp-story-match.ts` → `rfp-section-planning.ts` → *[Human Gate 1: `approve-drafting`]* → `rfp-section-draft.ts` → `rfp-legal-scan.ts` → `rfp-proposal-compile.ts` → `rfp-qa-review.ts` → *[Human Gate 2: `rfp-approve`]* → `rfp-compliance-fill.ts` (direct or propose-only `BidFact` ledger). |
| **5. Data Read** | Prisma + Object Storage | `FileAttachment` (bytes from S3/local storage), `Opportunity`, `DocumentVersion`, `DocumentChunk`, `Requirement`, `ProjectReference` / `ReferenceStory` (pgvector cosine + keywords + tags + recency), `Proposal`, `ProposalSection`, `ComplianceMatrixRow`, `ReviewIssue`, `BidFact`, `BidFactCitation`, SERUM runtime policies (`loops`, `retrieval`, `agents`). |
| **6. Data Written** | Prisma + Raw SQL + Audit | Atomically creates `BidDocument` + `DocumentVersion` + `RfpOrchestration` (`state='queued'`). Rolls back if BullMQ enqueue fails (`503`). Workers persist `DocumentChunk`s, `Requirement`s, `ComplianceMatrixRow`s, 1024-dim embeddings, `Proposal` (`humanReviewRequired=true`), `ProposalSection`s, `ReviewIssue`s, `BidFact` + `BidFactCitation` + `BidFactDecision`, `AuditLog` (`rfp_orchestration.start`, `approve_drafting`, `proposal.rfp_approve`, `bid_fact.accept|dismiss`), and `AiInvocation` (EU AI Act Art. 50 fire-and-forget post-commit). |
| **7. External APIs** | LLM / Embeddings / Dust / OCR | Provider-neutral `runRfpCompletion()` (`worker/src/lib/rfp-llm.ts`): Direct LLM (`RFP_LLM_PROVIDER` — Anthropic/OpenAI/etc., default max 4096 tokens) → Dust Agent (`rfp-extractor-agent`, `rfp-draft-agent`, `rfp-legal-scan-agent`, `rfp-finance-review-agent`, `rfp-marketing-review-agent`, `rfp-presales-review-agent`, `rfp-bid-manager-agent`, `rfp-qa-agent`, `rfp-compliance-fill-agent`) → `UNAVAILABLE` fallback (unknown ≠ bad). Embeddings: Cohere `embed-multilingual-v3.0` (`1024` dims). Text extraction: sandboxed PDF/DOCX + OCR fallback. |
| **8. Business Rules** | Hardcoded Constants & Gates | • **Upload Limits (`rfp-pipeline.helpers.ts`):** Max `50 MiB`, per-org quota `10 uploads / hour` (`rfp:upload:{orgId}`, TTL 3600s, fail-open).<br>• **Extraction Sandbox (`extract-text-sandbox.ts`, `extract-text.ts`):** `90s` timeout, `256 MB` max heap; triggers OCR if PDF yields `< 50` text chars (`OCR_MAX_BUFFER = 20 MiB`). NDA Tier-D documents blocked upstream by `isDocumentAiSafe()`.<br>• **Hybrid Reference/Story Matching (`rfp-story-match.ts`):** `score = 0.55*cosine + 0.20*keyword + 0.15*tag + 0.10*recency` (`RECENCY_HALF_LIFE_DAYS = 365`, `DEFAULT_TOP_K = 5`).<br>• **Propose-Only BidFact Evidence Arithmetic (`worker/src/agent/evidence.ts`, ADR-0004):** Noisy-OR `score = min(0.99, 1 - Π(1 - w_i))`; if any `contradiction` present, clamps to `min(score, 0.45)` (`POSSIBLE`, never averaged). Bands: `VERIFIED >= 0.85 && hasPrimary`, `PROBABLE >= 0.55`, `POSSIBLE >= 0.30`, `< 0.30 → null` (refused, never stored). Weights: `rfp.stated-in-document` (0.95, primary), `library.delivered-project` (0.85, primary), `crm.client-correspondence` (0.85, primary), `proposal.prior-submission` (0.80, primary), `compliance.certificate-on-file` (0.80, primary), `web.cited-claim` (0.40), `competitor.insight` (0.35), `similar-requirement-only` (0.20), `contradiction` (0.00 clamp).<br>• **BidFact Immutability & Dedupe (`bid-facts.ts`, `worker/src/agent/facts.ts`):** SHA-256 over NFKC → lowercase('en') → strip `\p{P}\p{S}` → collapse whitespace. `DISMISSED` is terminal & permanently blocks re-proposal; `accept` supersedes prior `APPLIED` (`status='SUPERSEDED'`, `supersededById`) and refuses (`409`) if a human edited `answerDraft` since `fact.createdAt` (checked via `AuditLog` `compliance_matrix.update` both pre-tx and inside-tx!). Quotes MUST be verbatim re-found in `DocumentChunk` text or rejected.<br>• **Final Approval Gate (`rfp-pipeline.ts:350-518`):** Requires `humanReviewRequired=true`, `approvedAt=null`, `orchestration.state === 'awaiting_approval'` AND `'qa_review' ∈ completedPhases`, and **0 unresolved `high`/`critical` `ReviewIssue`s** (`status ∈ {open, acknowledged, in_progress}`) scoped to `proposalId` — recounted inside `$transaction` (TOCTOU-safe).<br>• **Stuck-Pipeline Reaper (`rfp-orchestrator.ts:245-273`):** Runs every `5 min`; marks `queued`/`running` orchestrations inactive `> 30 min` as `failed` (never touches `awaiting_approval` or `paused`).<br>• **SSE Stream:** `2s` DB poll, `30s` heartbeat, `30 min` max connection, closes on `{completed, failed, rejected}`.<br>• **KNOWN LIVE CODE BUG:** `routes/rfp-pipeline.ts:322-328` calls `enqueueRfpComplianceFill(...)` without `approvalConfirmed: true`, causing SERUM to deny `rfp-compliance-fill` when `RFP_PROPOSE_FACTS=true` (`worker/src/queues/rfp-compliance-fill.ts:79` defaults `approvalConfirmed=false`). Also `bid-facts.ts:151` writes `evidenceKinds: []` on `BidFactDecision` because `BidFact` lacks an `evidenceKinds` column. |
| **9. UI Result** | Live Progress & Review Strip | SSE updates pipeline phase stepper in real time; review strip surfaces `PROPOSED` `BidFact`s with re-verified chunk quotes & page ranges; compliance matrix & compiled proposal unlock on approval. |
| **10. Notifications / Follow-Ups** | Audit & Compliance | EU AI Act Art. 50 `AiInvocation` logs recorded for every human approval and fact accept/dismiss decision; mandatory unevidenced requirements create high-severity `ReviewIssue`s that block approval until resolved or waived. |

```mermaid
flowchart TD
  U["1. Upload RFP (<=50MiB, 10/hr/org)"] --> O["2. rfp.orchestrate (SERUM Loop Policy Check)"]
  O --> E["3. rfp.requirement-extract (Sandbox 90s/256MB + OCR<50ch + Tier-D NDA Gate)"]
  E --> EM["4a. rfp.embed-requirement (Cohere 1024-dim)"]
  E --> SM["4b. rfp.story-match (0.55 cos + 0.20 kw + 0.15 tag + 0.10 recency)"]
  SM --> SP["5. rfp.section-planning -> state: awaiting_approval"]
  SP -->|"Human Gate 1: POST approve-drafting"| SD["6. rfp.section-draft (per ProposalSection)"]
  SD --> LS["7. rfp.legal-scan (5 Personas: Legal/Finance/Marketing/PreSales/BidMgr)"]
  LS --> PC["8. rfp.proposal-compile"]
  PC --> QA["9. rfp.qa-review -> state: awaiting_approval"]
  QA -->|"Human Gate 2: POST rfp-approve (0 high/crit ReviewIssues)"| AP["10. Proposal & Orchestration -> approved"]
  AP -->|"POST rfp-autofill"| CF["11. rfp.compliance-fill (concurrency 6, 30/min)"]
  CF -->|"RFP_PROPOSE_FACTS=true"| BF["BidFact (PROPOSED) -> POST /bid-facts/:id/decide -> APPLIED / DISMISSED"]
  CF -->|"Default direct path"| CM["Direct write ComplianceMatrixRow (or UNAVAILABLE)"]
```

---

## 5. Key Account Management (KAM) Operating Loop

### End-to-End 10-Step Flow

| Step | Layer | Verified Behavior & Evidence |
|---|---|---|
| **1. Entry Point** | Web UI | KAM Account Cockpit (account-scoped views calling `/api/v1/kam/*`). |
| **2. User Action** | Account Operating Rhythm | Key Account Manager views Account Cockpit, creates strategic Initiatives & Tasks, ingests workshop Sessions/transcripts (manual paste/PATCH — SharePoint pull is a stub boundary returning `pulled: false`), reviews AI-generated Drafts (notes + initiatives + tasks), approves or rejects drafts, tracks cross-team Handoffs & Prospections, and exports KAM Reports. |
| **3. Frontend** | React Query | Calls `/api/v1/kam/accounts`, `/api/v1/kam/initiatives`, `/api/v1/kam/tasks`, `/api/v1/kam/sessions`, `/api/v1/kam/drafts`, `/api/v1/kam/handoffs`, `/api/v1/kam/prospections`, and `/api/v1/kam/reports`. |
| **4. Backend** | Fastify KAM Suite | 8 route plugins (`kam-accounts.ts`, `kam-initiatives.ts`, `kam-tasks.ts`, `kam-sessions.ts`, `kam-drafts.ts`, `kam-handoffs.ts`, `kam-prospections.ts`, `kam-reports.ts`) + `kam-access.ts` (`assertCompanyVisible`) + worker `task-kam-alerts.ts`. |
| **5. Data Read** | Prisma | Every route enforces `kam:read` / `kam:write` AND `assertCompanyVisible(server, req, companyId)` (country/group access scope). Validates `consultantIds` belong to `(orgId, companyId)` before attaching to sessions. |
| **6. Data Written** | Prisma `$transaction` | **Draft Approve (`kam-drafts.ts:202-261`):** Atomically flips `KamSessionDraft.status` from `'pending'` → `'approved'` (`updateMany` guard prevents double-approve → `409`), creates all `KamInitiative`s, creates all `Task`s linked to `createdInitiativeIds[t.initiativeIndex]`, stamps `KamSession.aiNote` / `aiNoteStatus='approved'` / `committedAt`, and logs `kam_draft.approve`. **Reject:** Sets `status='rejected'`, commits zero initiatives/tasks. |
| **7. External APIs** | None (SharePoint Unwired) | `POST /api/v1/kam/sessions/:id/pull-transcript` explicitly returns `{ pulled: false, reason: 'SharePoint connector not configured...' }` — never fabricates transcripts (`kam-sessions.ts:149-172`). |
| **8. Business Rules** | Hardcoded Invariants | • **Human-Only Draft Approval (`kam-drafts.ts:180-184`):** `if (req.auth.role === 'api') throw 403` — Dust agents / API keys may stage `pending` drafts but can NEVER approve them.<br>• **Draft Editability:** Only `pending` drafts may be patched (`409` once approved/rejected).<br>• **Transcript Limit:** `transcriptText` max `500,000` chars; `attendees` max `100` entries.<br>• **KAM Staleness & Task-Due Alert Worker (`worker/src/queues/task-kam-alerts.helpers.ts`):** `KAM_STALE_THRESHOLD_DAYS = 14` (days without task activity); tasks alert when `daysUntilDue <= 1` (due tomorrow, today, or overdue). Per-(entity, UTC day) dedupe URLs (`/tasks?taskId=:id&due=YYYY-MM-DD` and `/kam?initiative=:id&stale=YYYY-MM-DD`) nudge once per calendar day without intraday spam. |
| **9. UI Result** | Cockpit & Review Queue | Draft review drawer shows low-confidence flags; approving commits initiatives/tasks immediately into the Account Cockpit. |
| **10. Notifications / Follow-Ups** | Daily Nudges | `task-kam-alerts` worker emits daily in-app notifications for stale initiatives (≥14d) and due/overdue tasks (≤1d). |

---

## 6. Sales Quotations, Orders, ERP/Odoo Presales Kit, Contracts & Multi-Currency Exchange Rates

### End-to-End 10-Step Flow

| Step | Layer | Verified Behavior & Evidence |
|---|---|---|
| **1. Entry Point** | Web UI / API | `/sales-toolkits`, `/sector-view`, `/cross-sell`, Account/Opportunity Contract Agreements, ERP Presales Kit, global currency switcher. |
| **2. User Action** | Commercial Structuring | Rep queries ERP partners/quotations (`res.partner`, `crm.lead`, `sale.order`, `sale.order.line`, `product.template`), tracks `ContractAgreement` terms & expiration, logs `CrossSellAction` plays, browses `/sector-view` and `/sales-toolkits`, and converts currency displays via live FX rates. |
| **3. Frontend** | React Query | Calls `/api/v1/integrations/erp/*` (legacy `/odoo/*` 307-redirects to `/erp/*`), `/api/v1/contract-agreements`, `/api/v1/cross-sell-actions`, `/api/v1/exchange-rates`, `/api/v1/sector-view`, `/api/v1/sales-toolkits`. |
| **4. Backend** | Fastify + ERP MCP Client | `routes/erp-integration.ts` (boot-gated by `ERP_ENABLED==='true'`), `services/crm/erp*.ts`, `packages/odoo-mcp-client`, `routes/contract-agreements.ts`, `routes/cross-sell.ts`, `routes/exchange-rates.ts`, `routes/sector-view.ts`, `routes/sales-toolkits.ts`. |
| **5. Data Read** | Prisma + ERP MCP + FX API | Reads `ContractAgreement`, `CrossSellAction` (scan batch `500`, cap `5000`), `SalesToolkit`, `Opportunity`/`Company` (for Sector View), live ERP models via MCP JSON-RPC (`ERP_MCP_URL`), and FX rates from `open.er-api.com`. |
| **6. Data Written** | Prisma | CRUD on `ContractAgreement`, `CrossSellAction`, `SalesToolkit` + audit logs. ERP MCP supports read/search/aggregate/message/record actions per tool availability. |
| **7. External APIs** | Odoo/ERP MCP & FX Provider | • **ERP MCP:** One global connection (`ERP_MCP_URL`) shared across orgs in v0.1 — hence **off by default** (`ERP_ENABLED` must equal `'true'`). 6 Presales Kit modules map Odoo models (`res.partner`, `crm.lead`, `sale.order`, `mail.activity`, `documents.document`, `project.project`) to BidStack surfaces (`erp.kit.service.ts`).<br>• **Exchange Rates (`routes/exchange-rates.ts:80`):** `GET https://open.er-api.com/v6/latest/EUR` (not Frankfurter). |
| **8. Business Rules** | Hardcoded Thresholds | • **FX Coverage & Caching (`exchange-rates.ts:4-19, 66-78`):** Public endpoint, `300 req/min` rate limit, `1 hour` in-process cache, `Cache-Control: private, max-age=900, stale-while-revalidate=3600`. Rejects upstream (`502`) unless all **13 required currencies** are positive finite numbers: `BRL, COP, CLP, USD, CAD, EUR, GBP, AUD, CHF, JPY, SEK, NOK, DKK`.<br>• **Sector View (`routes/sector-view.ts`):** `DATA_QUALITY_FLOOR = 0.6` (60% data completeness threshold).<br>• **ERP Backward-Compat Redirects (`server.routes.ts:206-213`):** `GET/POST /api/v1/integrations/odoo/*` returns `307 Temporary Redirect` to `/api/v1/integrations/erp/*`. |
| **9. UI Result** | Commercial Views | Displays multi-currency KPIs in micros formatted at edge, ERP presales readiness badges (`sidecar`/`ready`/`planned`), sector rollups, and cross-sell trackers. |
| **10. Notifications / Follow-Ups** | Contract Extraction | Uploaded contracts can trigger `document-extract` + `contract-extract-llm` worker to extract structured contract fields into `ContractAgreement`. |

---

## 7. Visual Workflow Automation Engine & Outbound Webhooks

### End-to-End 10-Step Flow

| Step | Layer | Verified Behavior & Evidence |
|---|---|---|
| **1. Entry Point** | Web UI / Event Trigger / Cron | `/workflows`, `/webhooks` (manual test run or automatic CRM record events / scheduled cron). |
| **2. User Action** | Automation Design | Admin/manager creates a `Workflow` with `triggerKind`, `triggerConfig` (optional `recordType`, `stage`/`targetStage`), and ordered `WorkflowAction[]` (`sortOrder`), toggles `active`, or configures `WebhookSubscription` endpoints + event filters. |
| **3. Frontend** | React Query | Calls `GET/POST/PATCH/DELETE /api/v1/workflows`, `POST /api/v1/workflows/:id/run`, `GET /api/v1/workflows/:id/runs`, and `/api/v1/webhook-subscriptions*`. |
| **4. Backend + Worker** | Shared Pure Engine + 3 Queues | `routes/workflows.ts`, `routes/webhook-subscriptions.ts`, `services/workflows/workflow-engine.service.ts` (API sync binding), **`packages/shared/src/workflow-engine.ts`** (single source of truth for execution & matching), worker queues `workflow.dispatch`, `workflow.schedule`, `webhook.delivery`. |
| **5. Data Read** | Prisma | Loads active `Workflow` rows matching `(orgId, triggerKind)` + ordered `WorkflowAction`s; verifies target user/opp belongs to `orgId` (`userBelongsToOrg`, `oppBelongsToOrg`); loads active `WebhookSubscription` rows matching event topic. |
| **6. Data Written** | Prisma | Creates `WorkflowRun` (`outputs` keyed as `step_<n>_<kind>`, `error`, `status`); executes side effects (`Task`, `Notification`, `Opportunity.ownerId`, allow-listed field updates on `Opportunity`/`Lead`/`Task`); creates `WebhookDelivery` rows and increments `WebhookSubscription.failureCount` (auto-disables on repeated failure). |
| **7. External APIs** | Outbound HTTPS Webhooks | `webhook-delivery.ts` POSTs HMAC-signed JSON payloads to subscribed HTTPS endpoints with DNS-rebind SSRF protection. |
| **8. Business Rules** | Hardcoded Engine Rules | • **Triggers (`workflow-engine.ts:340-366`, `workflow-schedule.ts`):** `record_created`, `stage_changed` (realtime via BullMQ `workflow.dispatch`), `schedule` (cron scanned every **`15 min`**, batch size **`500`**), and `manual` (`POST /workflows/:id/run`).<br>• **Implemented Actions (5):** `create_task`, `create_notification` (falls back to `ctx.input.ownerId`), `call_webhook` (**HTTPS-only + `isPublicHostname()` SSRF guard**, fans out via org webhook subscriptions), `assign_owner` (**`opportunity` ONLY**), `update_field`.<br>• **Strict `UPDATE_FIELD_ALLOWLIST` (`workflow-engine.ts:44-52`):** `opportunity: ['probability', 'industry', 'country']` (**`stage` deliberately excluded** to preserve stage-transition invariants); `lead: ['status', 'priority', 'source']`; `task: ['status', 'title']`.<br>• **Unimplemented Actions (3):** `send_email`, `send_slack`, `run_dust_agent` return `{ executed: false, error: 'Action "..." is not implemented' }` (`workflow-engine.ts:277-283`).<br>• **Error Semantics:** Resolvable input errors record `{ error }` on the step and continue; thrown I/O exceptions halt the run and mark it failed.<br>• **Webhook Delivery (`worker/src/queues/webhook-delivery.ts`):** `DELIVERY_TIMEOUT_MS = 10_000` (10s), **`AUTO_DISABLE_AFTER = 10`** consecutive failures auto-disables the subscription. |
| **9. UI Result** | Run History & Delivery Logs | Displays per-step JSON outputs (`step_1_...`), error traces, and webhook HTTP response codes/latencies. |
| **10. Notifications / Follow-Ups** | Loop Output | Generated tasks and in-app notifications surface immediately in assignee's inbox/task list. |

---

## 8. Two-Way Calendar Sync (Google + Microsoft) & Public Booking Pages

### End-to-End 10-Step Flow

| Step | Layer | Verified Behavior & Evidence |
|---|---|---|
| **1. Entry Point** | Web UI + Public URL | Authenticated `/calendar` + `/settings` (Google/Microsoft calendar OAuth + booking page config); Public guest page `/book/:slug` (`apps/web/src/routes/AppRoutes.tsx:85`). |
| **2. User Action** | Scheduling & Sync | Rep connects Google Workspace or Microsoft 365 calendar, configures `BookingPage` (slug, `durationMinutes`, `availabilityRules`, `bufferBeforeMinutes`/`bufferAfterMinutes`, `minNoticeHours`, `maxAdvanceDays`, custom questions). External prospect picks slot on `/book/:slug` and submits booking (or clicks cancel link in email). |
| **3. Frontend** | React Query | Authenticated: `/api/v1/calendar*`, `/api/v1/booking-pages*`. Public: `GET /api/v1/booking-pages/:slug/availability?date=YYYY-MM-DD&tz=...`, `POST /api/v1/booking-pages/:slug/bookings`, `GET /api/v1/bookings/:id/cancel?token=<uuid>`. |
| **4. Backend + Worker** | Fastify + Calendar Sync Workers | `routes/calendar.ts`, `routes/calendar-deadlines.ts`, `routes/bookings.ts` (`bookings-pages.ts` + `bookings-public.ts`), `worker/src/queues/calendar-sync.ts` (`calendar-sync-google.ts`, `calendar-sync-microsoft.ts`, `calendar-sync-claim.ts`). |
| **5. Data Read** | Prisma | Looks up active `BookingPage` by `slug` (never trusts client `orgId`); fetches up to `1,000` overlapping `CalendarEvent`s (`syncState != 'DELETED_REMOTE'`, `!isCancelled`) and `CONFIRMED` `Booking`s (`BOOKING_BLOCKING_LOOKUP_LIMIT = 1000`); computes slots via `computeSlots()` (`@bidstack/shared`). |
| **6. Data Written** | Prisma `$transaction` + Advisory Lock | Serializes booking creation per page using Postgres **`pg_advisory_xact_lock(hashtext('booking:' + page.id))`** (`bookings-public.ts:283`), re-checks overlapping `CONFIRMED` bookings (`409` on clash), inserts `Booking` (`status: 'CONFIRMED'`, UUID `cancelToken`), creates `CalendarEvent` (`provider: 'google_workspace'`, `syncState: 'PENDING_PUSH'`), links `booking.calendarEventId`. Cancel sets `status: 'CANCELLED'`. |
| **7. External APIs / Queues** | Google Calendar / MS Graph / BullMQ | Enqueues `calendar.push` (`operation: 'push'` or `'delete'`). Periodic sync workers (`calendar-sync.ts`): **Pull** every **`2 min`** (`PULL_REPEAT_EVERY_MS = 120_000`, batch `200`), **Watch renewal** every **`24 hours`** (`WATCH_REPEAT_EVERY_MS = 86_400_000`), **Stranded-push sweep** every **`30 min`** (`PUSH_SWEEP_EVERY_MS = 1_800_000`, sweeps rows stuck `> 30 min`). |
| **8. Business Rules** | Rate Limits & Security | • Public availability: `60 req/min/IP`.<br>• Public booking create: **`5 req/hour/IP`** (configurable via `PUBLIC_BOOKING_RATE_LIMIT_MAX`).<br>• Public cancel: `20 req/hour/IP`; requires matching BOTH `booking.id` AND `cancelToken` (UUID never exposed in authenticated list endpoints).<br>• Note: `bookings-public.ts:318` hardcodes `provider: 'google_workspace'` on booking-created `CalendarEvent`s. |
| **9. UI Result** | Confirmation & Calendar Sync | Guest receives booking confirmation + cancel token; host sees event in `/calendar` and external Google/Outlook calendar. |
| **10. Notifications / Follow-Ups** | Confirmation Email | Fire-and-forget `sendBookingConfirmationEmail()` sends confirmation with `/api/v1/bookings/:id/cancel?token=...` link. |

---

## 9. Omnichannel Email, Tracking Pixels, SMS (Twilio), Slack Commands & Notifications

### End-to-End 10-Step Flow

| Step | Layer | Verified Behavior & Evidence |
|---|---|---|
| **1. Entry Point** | Web UI / Slack / Inbound Webhooks | `/integrations`, Contact/Opportunity email & SMS composers, Slack slash commands & events, Twilio inbound SMS/status webhooks, MS Graph change-notification webhook, Web Push / In-App Notification bell. |
| **2. User Action** | Multi-Channel Outreach | Rep connects Gmail / MS Graph Mail / Slack / Twilio, composes email (using rendered `EmailTemplate`) or SMS, runs Slack slash commands, or receives inbound email/SMS/notifications. |
| **3. Frontend** | React Query + WS | Calls `/api/v1/email*`, `/api/v1/email-templates*`, `/api/v1/sms*`, `/api/v1/notifications*`, and connector OAuth endpoints in `ConnectorsSection.tsx`. |
| **4. Backend + Worker** | Fastify + Integration Services + Workers | `routes/integrations/{gmail,microsoft-mail,microsoft-webhook,email,slack,slack-commands,twilio}.ts`, `routes/email-templates.ts`, `routes/notifications.ts`, `routes/track.ts` *(ORPHANED!)*, `services/{email-integration*,microsoft-graph*,twilio-sms,slack,notification}.service.ts`, workers `email-sync.ts`, `sms.ts`. |
| **5. Data Read** | Prisma | Reads encrypted `IntegrationToken` (with single-flight OAuth refresh lock `lib/oauth-refresh-lock.ts`), `EmailTemplate`, `SmsOptOut`, `NotificationPreference`, `Contact` / `Opportunity`. |
| **6. Data Written** | Prisma | Persists `EmailMessage` / `EmailThread`, `Activity` (`email`, `sms`), `SmsMessage`, `SmsOptOut` (on STOP keyword), `Notification` rows, updates `EmailTemplate.useCount` & `lastUsedAt`. |
| **7. External APIs** | Gmail / MS Graph / Twilio / Slack / Resend | • Gmail REST API (`googleapis.com/gmail`), Microsoft Graph Mail + Subscriptions (`graph.microsoft.com`), Twilio REST API (`https://api.twilio.com/2010-04-01`), Slack Web API (`https://slack.com/api`), Resend (transactional email) & Web Push. |
| **8. Business Rules & Critical Live Bugs** | Hardcoded Guards & Verified Defects | • **Twilio TCPA Opt-Out (`services/twilio-sms.service.ts`):** Inbound SMS matching `STOP_KEYWORDS = {'stop','stopall','unsubscribe','end','quit','cancel'}` (case-insensitive) immediately opts the phone number out; inbound webhooks are HMAC-verified (`X-Twilio-Signature`) and idempotent on `MessageSid`.<br>• **Slack Security:** Verifies Slack signing secret HMAC + timestamp freshness on `POST /api/v1/integrations/slack/commands` and Slack events.<br>• **Email Template RBAC (`routes/email-templates.ts`):** Authoring (create/patch/delete) requires `settings:write`; `GET`, `/render`, and `/:id/track-use` require only `settings:read`.<br>• **CRITICAL DEFECT #1 — Orphaned Tracking Routes (`routes/track.ts`):** `email-integration.helpers.ts` and `microsoft-graph.service.ts` embed `/track/email/open/:token` and `/track/email/click/:token` in outbound HTML emails, but `track.ts` is **never registered in `server.routes.ts`** → every open pixel and tracked click returns `404`!<br>• **CRITICAL DEFECT #2 — Double-Prefixed OAuth/Webhook Routes:** `gmail.ts`, `microsoft-mail.ts`, `microsoft-webhook.ts`, and `slack.ts` mount at `/api/v1/integrations/integrations/*` while `ConnectorsSection.tsx` calls `/api/integrations/{gmail,microsoft/mail,slack}/*` → OAuth connect/disconnect currently returns `404`! |
| **9. UI Result** | Unified Activity Timeline | Emails, SMS threads, and notifications render in Contact/Opportunity timelines and Notification Bell (pushed via `/api/realtime` `notification:user:<userId>`). |
| **10. Notifications / Follow-Ups** | Sync & Fanout | `email-sync` worker polls/renews Graph subscriptions; `notification.service.ts` persists in-app `Notification` + publishes to Redis realtime channel. |

---

## 10. Voice & Video Call Intelligence Pipeline

### End-to-End 10-Step Flow

| Step | Layer | Verified Behavior & Evidence |
|---|---|---|
| **1. Entry Point** | Web UI / Provider Webhooks | `/calls` (initiate/manage calls) or unauthenticated webhooks from Zoom (`POST /api/v1/integrations/zoom/webhook`), MS Teams (`POST /api/v1/integrations/teams/webhook`), Twilio Voice (`POST /api/v1/integrations/twilio-voice/webhook` & TwiML callback). |
| **2. User Action** | Recording → Coaching | Rep conducts sales/discovery call on Zoom, Teams, Google Meet, or Twilio Voice (or triggers manual re-analysis via `POST /api/v1/calls/:id/extract-insights`). |
| **3. Frontend** | React Query | Calls `GET /api/v1/calls`, `GET /api/v1/calls/:id`, `GET /api/v1/calls/:id/recording`, `POST /api/v1/calls`, `POST /api/v1/calls/:id/extract-insights`. |
| **4. Backend + Worker** | Fastify + 4-Stage BullMQ Pipeline | `routes/calls.{read,write}.routes.ts`, `routes/integrations/calls-webhooks.ts`, `worker/src/queues/calls.ts` (4 isolated queues: `call.fetch-recording` → `call.transcribe` → `call.analyze` → `call.update-deal`), `worker/src/services/calls/{zoom,twilio-voice,recording-storage,transcription,analysis}.service.ts`. |
| **5. Data Read** | Prisma + S3 | Reads `CallSession` (`transcriptText`, `transcriptStructured`, `entityType`, `entityId`), provider OAuth credentials, and generates presigned S3 GET URL for Deepgram transcription. |
| **6. Data Written** | Prisma + S3 | **Stage 1:** Uploads recording (MP4/MP3/WebM) to S3, updates `CallSession.recordingS3Key`. **Stage 2:** Writes `transcriptText` (encrypted when `PII_FIELD_ENCRYPTION=true`) + speaker-diarized `transcriptStructured` segments. **Stage 3:** Updates `CallSession` (`summary`, `actionItems`, `sentimentScore`, `talkRatio`), replaces `CallSummary` MEDDIC rows (`deleteMany` + `createMany`). **Stage 4:** Atomically creates `AiInsight` rows (`kind: CALL_DEAL_SUGGESTION_<FIELD>`, `status: 'PENDING'`, `confidenceBps`) inside `$transaction`. |
| **7. External APIs** | Zoom / Teams / Twilio / S3 / Deepgram / Claude | Provider recording APIs → S3 storage → **Deepgram** ASR (with server-side PCI `redact` and dual-channel support for Twilio stereo) → **Claude** MEDDIC extraction (`analysis.service.ts`). |
| **8. Business Rules** | Hardcoded Thresholds & Guards | • **Confidence Gate (`worker/src/queues/calls.ts:298`):** Only deal suggestions with **`confidence >= 0.80`** advance to `call.update-deal`.<br>• **Human-in-the-Loop Invariant (`calls.ts:332`):** NEVER auto-mutates `Opportunity` fields (`stage`, `amount`, `closeDate`, `nextStep`); surfaces `PENDING` `AiInsight` proposals only.<br>• **Idempotency Lock (`calls.ts:324-329`):** Redis `SET calls:dealupdate:<callSessionId> 1 EX 86400 NX` prevents duplicate `AiInsight` creation across BullMQ retries (released on transaction failure).<br>• **Webhook Validation:** Per-provider HMAC / signature verification before enqueueing. |
| **9. UI Result** | Call Detail & MEDDIC Panel | Displays audio playback (signed URL), diarized transcript, talk ratio, sentiment score, MEDDIC signals with verbatim `sourceQuoteRef`, and pending deal suggestions. |
| **10. Notifications / Follow-Ups** | Rep Review | Pending `AiInsight` suggestions prompt the deal owner to review and apply stage/amount/closeDate/nextStep updates manually. |

```mermaid
sequenceDiagram
  participant P as Zoom / Teams / Twilio
  participant API as Fastify Webhooks
  participant W1 as call.fetch-recording
  participant W2 as call.transcribe (Deepgram)
  participant W3 as call.analyze (Claude MEDDIC)
  participant W4 as call.update-deal
  participant DB as PostgreSQL + S3

  P->>API: Signed recording-ready webhook
  API->>W1: Enqueue call.fetch-recording
  W1->>DB: Upload audio to S3
  W1->>W2: Enqueue call.transcribe (signed S3 URL)
  W2->>DB: Store transcriptText (PCI redacted) + diarized segments
  W2->>W3: Enqueue call.analyze
  W3->>DB: Write CallSession summary/sentiment + CallSummary MEDDIC rows
  alt Any dealSuggestion.confidence >= 0.80
    W3->>W4: Enqueue call.update-deal
    W4->>DB: Redis NX lock (24h) + Create PENDING AiInsight rows (never auto-apply)
  end
```

---

## 11. Document Templates, E-Signature Envelope & Public Signing

### End-to-End 10-Step Flow

| Step | Layer | Verified Behavior & Evidence |
|---|---|---|
| **1. Entry Point** | Web UI + Public URL | Authenticated document generation & signature requests; Public signing page `/sign/:token` (`apps/web/src/pages/PublicSignPage.tsx`, shell-less route in `App.tsx:40`). |
| **2. User Action** | Generate → Send → Sign | Rep renders HTML/PDF `Document` from `DocumentTemplate`, sends `SignatureRequest` via `DOCUSIGN` or `INTERNAL` provider (or voids pending request). Signer opens `/sign/:token`, enters typed name + canvas signature, and submits. |
| **3. Frontend** | React Query | Authenticated: `/api/v1/document-templates*`, `/api/v1/signatures/requests*`. Public: `GET /api/v1/sign/:token`, `POST /api/v1/sign/:token` (`useSignatureRequests.ts:150,166`). |
| **4. Backend** | Fastify + Document/Signature Services | `routes/document-templates.ts`, `routes/signatures.ts`, `routes/public-sign.ts`, `services/documents/document.service.ts` (`htmlToPdf` via Puppeteer with `pdf-lib` fallback incrementing `pdf_render_fallback_total`), `services/documents/signature.service.ts`. |
| **5. Data Read** | Prisma + S3 | Reads `Document` (org-scoped), `SignatureRequest` (by `providerRequestId = token` for INTERNAL or `envelopeId` for DOCUSIGN). |
| **6. Data Written** | Prisma + S3/Local Storage | Creates `SignatureRequest` (`DRAFT → SENT`) + immutable `SignatureEvent` audit trail (`SENT`, `VIEWED`, `DELIVERED`, `SIGNED`, `DECLINED`, `VOIDED`). On INTERNAL sign: atomically claims `SIGNED` transition (`updateMany where status notIn ['SIGNED','VOIDED']`), renders signed PDF (`signed-docs/<orgId>/<requestId>/signed.pdf`), uploads to storage, records `SIGNED` `SignatureEvent` with `ipAddress` & `userAgent`. |
| **7. External APIs** | DocuSign eSignature v2.1 | RS256 JWT Bearer grant (`account-d.docusign.com/oauth/token`, cached 2h with 60s refresh margin), `POST /v2.1/accounts/{accountId}/envelopes` (anchor `/sig/`), `PUT .../envelopes/{id}` (void), and DocuSign Connect webhook `POST /api/v1/signatures/webhook/docusign`. |
| **8. Business Rules** | Hardcoded Security & TOCTOU Invariants | • **DocuSign Webhook Fail-Closed (`signature.service.ts:275-289`):** Mandatory `DOCUSIGN_WEBHOOK_HMAC_KEY` (`503` if unset); timing-safe HMAC-SHA256 verification on `X-DocuSign-Signature-1` (`400` on mismatch).<br>• **Terminal State Lock (`DOCUSIGN_TERMINAL_STATUSES`):** `['SIGNED', 'VOIDED', 'DECLINED', 'EXPIRED']` — atomic `updateMany` prevents duplicate `SignatureEvent` rows or reopening terminal envelopes on at-least-once webhook retries.<br>• **INTERNAL Provider Hardening (`signature.service.ts:171, 448-506, 595-608`):** 32-byte random hex token; TOCTOU atomic claim before PDF render; HTML-escapes `typedName`/`documentName` and validates signature canvas strictly against `/^data:image\/(png|jpeg|gif|webp);base64,[a-z0-9+/=]+$/i`; 20s S3 PUT timeout.<br>• **Legal Caveat (`signature.service.ts:15, 632`):** INTERNAL provider explicitly marks signed PDFs as internal approval signatures, not legally equivalent to DocuSign.<br>• **Sandbox Hardcode Caveat (`signature.service.ts:78, 92`):** DocuSign OAuth audience & token endpoint are currently hardcoded to `account-d.docusign.com` (sandbox)! |
| **9. UI Result** | Audit Trail & Signed PDF | Public page shows confirmation + download link; CRM shows envelope status timeline and signed PDF attachment. |
| **10. Notifications / Follow-Ups** | Worker Reminders | `apps/worker/src/queues/signatures.ts` handles background signature reminders/status sync. |

---

## 12. Customer Success Engine & Service Desk

### End-to-End 10-Step Flow

| Step | Layer | Verified Behavior & Evidence |
|---|---|---|
| **1. Entry Point** | Web UI + Public NPS Page + Nightly Worker | Authenticated `/service-desk`, `/service-desk/:id`, Account CS tab (`/api/v1/cs/*`); Public zero-JS server-rendered HTML NPS page `GET /api/v1/public/nps/:token` (`routes/public-nps.ts`) and `POST /api/v1/nps/surveys/:id/respond` (`routes/cs.ts:215`). |
| **2. User Action** | Post-Sale Retention & Support | CSM monitors composite Health Scores, resolves Churn Signals, dispatches NPS surveys (or relies on quarterly auto-batch), works 90/60/30-day Renewal Opportunities & Expansion candidates, and resolves Service Desk cases. Customers click email link and score 0–10 + feedback. |
| **3. Frontend / Public HTML** | React Query + SSR HTML | CS hooks call `/api/v1/cs/*`, `/api/v1/service-cases*`; public NPS form posts directly without JS/auth using HMAC token. |
| **4. Backend + Worker** | Fastify + 5 CS Services + CS Worker | `routes/cs.ts`, `routes/public-nps.ts`, `routes/service-desk.ts`, `services/cs/{health-score,churn-detection,nps,renewal,expansion}.service.ts`, `worker/src/queues/cs.ts`. |
| **5. Data Read** | Prisma | Queries `Activity` (7d/30d/60d), `ServiceCase` (30d/60d/total), `NpsSurvey`, `ChurnSignal`, `Subscription` (`ACTIVE`), `HealthScore`, `RenewalOpportunity`, `ExpansionOpportunity`. |
| **6. Data Written** | Prisma | Appends `HealthScore` snapshots; upserts `ChurnSignal` (7d dedupe window); creates/updates `NpsSurvey` (storing SHA-256 `tokenHash`, never raw token); creates `RenewalOpportunity` (serialized with `pg_advisory_xact_lock(hashtext('renewal:' + sub.id + ':' + threshold))`); creates `ExpansionOpportunity`; CRUD on `ServiceCase` (with auto-minted case number + cross-tenant link verification). |
| **7. External APIs** | Email / Outbound Webhooks | NPS dispatch fans out webhook `nps.survey_dispatched` AND attempts direct transactional email via org's latest active Gmail/MS Graph `IntegrationToken` (`sendNpsEmailDirect`, fail-open). |
| **8. Business Rules** | Hardcoded Formulas & Thresholds | • **Health Score (`health-score.service.ts`):** `round(0.40*productUsage + 0.20*engagement + 0.15*supportTickets + 0.15*nps + 0.10*execSponsorStability)`.<br>&nbsp;&nbsp;– `productUsage` = `clamp(activities_7d * 15, 5, 100)`<br>&nbsp;&nbsp;– `engagement` = `clamp(activities_30d * 10, 10, 100)`<br>&nbsp;&nbsp;– `supportTickets`: `monthlyAvg = total / 6`; if `0 → 90`; `ratio = recent30d / monthlyAvg`: `>=3 → 10`, `>=2 → 40`, `>=1.5 → 60`, `>=1 → 75`, `<1 → 95`<br>&nbsp;&nbsp;– `nps` = `round((latestScore + 100) / 2)` (default `50`)<br>&nbsp;&nbsp;– `execSponsorStability` = `0` if unresolved `CHAMPION_DEPARTED`/`EXEC_SPONSOR_LOST` in 30d, else `100`<br>&nbsp;&nbsp;– Trend: `delta >= +5 → IMPROVING`, `<= -5 → DECLINING`, else `STABLE`.<br>• **Churn Detection (`churn-detection.service.ts`):** 7-day open dedupe window:<br>&nbsp;&nbsp;– `LOW_USAGE`: 30d vs prior-30d drop `>= 40%` (`MEDIUM`), `>= 70%` (`HIGH`)<br>&nbsp;&nbsp;– `SUPPORT_VOLUME_SPIKE`: 30d cases `>= 3x` 6-mo avg (`HIGH`), `>= 5x` (`CRITICAL`)<br>&nbsp;&nbsp;– `FEATURE_REQUEST_UNRESOLVED`: open/`waiting_internal` cases `> 60d` (`MEDIUM`)<br>&nbsp;&nbsp;– `COMPETITOR_MENTION`: 30d activity subject matches `['switching to','going with','competitor','alternative to','looking at other']` (`HIGH`)<br>&nbsp;&nbsp;– NPS Detractor (`score11 <= 6`): creates `LOW_USAGE` signal (`CRITICAL` if `<= 3`, `HIGH` if `4–6`).<br>• **NPS (`nps.service.ts`):** `SURVEY_TTL_DAYS = 30`, HMAC-SHA256 token (`NPS_TOKEN_SECRET`, ⚠️ defaults to `'change-me-in-production'`); `9–10 = PROMOTER (+100)`, `7–8 = PASSIVE (0)`, `0–6 = DETRACTOR (-100)`. Quarterly auto-batch skips accounts surveyed within `90d`, max `1,000` accounts/run.<br>• **Renewals (`renewal.service.ts`):** Triggers at `[90, 60, 30]` days out (`horizon = 91d`, active window `[threshold - 5, threshold]`), `PAGE_SIZE = 500` cursor pagination.<br>• **Expansion (`expansion.service.ts`):** Requires latest `HealthScore >= 70`; `UPSELL` for `planTier ∈ {starter, basic, standard}` (`+50%` ARR estimate = `arrAmountMicros / 2n`); `RENEWAL_UPLIFT` if renewing within `120d` (`+10%` ARR estimate = `arrAmountMicros / 10n`). |
| **9. UI Result** | CS Health & Case Queues | Account health badges, trend arrows, churn risk alerts, NPS summary, renewal/expansion pipelines, and Service Desk kanban/list. |
| **10. Notifications / Follow-Ups** | Automated Retention Loops | Detractor NPS immediately inserts `ChurnSignal`; nightly CS worker refreshes health, churn, renewals, and expansions. |

---

## 13. Predictive ML Deal & Lead Scoring

### End-to-End 10-Step Flow

| Step | Layer | Verified Behavior & Evidence |
|---|---|---|
| **1. Entry Point** | Web UI / API / Scheduled Retrain | Opportunity/Lead win-probability badges + admin scoring routes (`/api/v1/predictive/scores`, `/api/v1/predictive-scoring/*`). |
| **2. User Action** | Inference & Retraining | Rep requests score explanation for a lead or opportunity; admin triggers retraining or inspects model metrics/feature importances. |
| **3. Frontend** | React Query | Calls `GET /api/v1/predictive/scores`, `GET /api/v1/predictive-scoring/opportunities/:id`, `GET /api/v1/predictive-scoring/leads/:id`, `POST /api/v1/predictive-scoring/retrain`, `GET /api/v1/predictive-scoring/models`. |
| **4. Backend + Worker** | Fastify + Scoring Services + Python Sidecar | `routes/predictive.ts`, `routes/predictive-scoring.ts`, `services/predictive-scoring.service.ts`, `services/scoring/{feature-extraction,trainer}.ts`, `worker/src/queues/predictive-retrain.ts`, `worker/src/services/scoring/{feature-extraction,trainer,trainer-xgboost}.ts`. |
| **5. Data Read** | Prisma + Redis + S3 | **Lead Features (25 PII-free numeric features, `feature-extraction.ts:88-145`):** 7 one-hot `source_*`, 7 one-hot `industry_*`, `company_size_bucket` (0–6), `title_seniority` (0–3), `email_domain_age_bucket` (1–3), `engagement_count_30d`, `activity_recency_days`, `lead_age_days`, `has_company_data`, 4 `bant_*` (`confirmed=1, likely=0.5, unknown/none=0`).<br>**Opportunity Features (13 PII-free numeric features, `feature-extraction.ts:149-250`):** `log_value_micros`, `stage_probability`, `days_in_current_stage`, `total_age_days`, `days_to_expected_close` (default 365), `num_contacts_on_account`, `num_meetings_held`, `num_emails_sent_received`, `last_activity_days_ago`, `owner_close_rate_last_90d` (default 0.5), `qualification_score_norm`, `is_won`, `is_lost`. *(Note: API and Worker keep duplicated copies of `feature-extraction.ts` — drift risk noted in file header!)* |
| **6. Data Written** | Prisma + S3 + Redis | Persists trained model artifact JSON to S3 (`BACKUP_S3_BUCKET`, default `'bidstack-backup'`), metadata/metrics to `PredictiveModel`, caches loaded model (`MODEL_CACHE_TTL_S = 3600s`) and entity scores (`SCORE_CACHE_TTL_S = 3600s`) in Redis. |
| **7. External APIs / Processes** | Python XGBoost Sidecar | When `PREDICTIVE_USE_XGBOOST=true` and `samples >= 10`, spawns `python3 apps/worker/python/train_xgboost.py` via stdin/stdout JSON (`PREDICTIVE_XGBOOST_TIMEOUT_MS = 120_000`, `SIGKILL` on timeout, `test_size = 0.2`, `seed = 42`). On disabled/failure/small sample, transparently falls back to pure-TS Logistic Regression (`trainer.ts`). |
| **8. Business Rules** | Hardcoded Scales & Drift Guard | • Scores represented in basis points (`BASIS_POINTS_SCALE = 10_000`, `100 bp = 1%`).<br>• Model degradation threshold: **`DEGRADATION_THRESHOLD_BP = 2000`** (20% drop triggers degradation/alert).<br>• Zero PII enters feature vectors — derived numeric buckets only. |
| **9. UI Result** | Score & Top Factors | Renders predicted conversion/win probability (0–100%) and top contributing feature importances. |
| **10. Notifications / Follow-Ups** | Scheduled Retrain | `predictive-retrain` worker periodically retrains per-org models as closed-won/closed-lost outcomes accumulate. |

---

## 14. Multi-Agent Crew Execution & AI Assistant

### End-to-End 10-Step Flow

| Step | Layer | Verified Behavior & Evidence |
|---|---|---|
| **1. Entry Point** | Web UI | AI Assistant drawer (Email Draft, Deal Sentiment, Meeting Prep, Contact Enrich, Account Intel) & Crew orchestration UI. |
| **2. User Action** | Grounded AI Workflows | Rep invokes one of 5 AI Assistant actions and submits thumbs-up/down feedback, OR configures `CrewAgent`s + `Crew` (sequential or hierarchical) and kicks off a `CrewRun` (with explicit `approvalConfirmed`). |
| **3. Frontend** | React Query | Calls `POST /api/v1/ai-assistant/{email-draft,deal-sentiment,meeting-prep,enrich-contact,account-intel}`, `POST /api/v1/ai-assistant/sessions/:sessionId/feedback`, `/api/v1/crew-agents*`, `/api/v1/crews*`, `/api/v1/crews/:id/kickoff`, `/api/v1/crew-runs/:id*`. |
| **4. Backend + Worker** | Fastify + Crew Engine | `routes/ai-assistant.ts`, `services/ai-assistant.{service,email,deals,contacts,context,helpers}.ts`, `routes/crew-agents.ts`, `routes/crews.ts`, `worker/src/queues/crew-run.ts`, `worker/src/crew/{engine,dust-executor}.ts`. |
| **5. Data Read** | Prisma + Redis + SERUM | **AI Assistant:** Reads `OrgSettings.aiCostCapDailyMicros`, Redis rolling daily cost/session counters, CRM context (`Contact`, `Opportunity`, `CalendarEvent`, `Activity`, `Company`) with `sanitiseContactForPrompt()` enforcing `aiOptOut`.<br>**Crews:** Loads `Crew`, `CrewAgent`s, `CrewTask`s, and evaluates `checkSerumAgentRuntimePolicy` (`approvalConfirmed`, `autonomy` denylist regex `/unrestricted\|write\|autonomous/i`, `allowedAgentIds`, `maxConcurrentRuns`). |
| **6. Data Written** | Prisma + Redis | **AI Assistant:** Persists `AiAssistantSession` (`model: 'dust-agent-v1'`, token/cost micros, feedback) and increments Redis `bidstack:ai:daily:<orgId>:<userId>:<YYYY-MM-DD>` & `bidstack:ai:sessions:...` (48h TTL).<br>**Crews:** Creates/updates `CrewRun` (`status`, per-task `results`, `finalOutput`, cancellation flag via AbortSignal). |
| **7. External APIs** | Dust / Apollo / Direct LLM | Provider-neutral org credentials (`agent-provider-credentials`, `dust-credentials`); Contact Enrichment queries Apollo (`source: 'apollo'`) with fallback to `'domain-inference'` or `'none'`. Crew `dust-executor.ts` dispatches each task prompt to Dust/LLM. |
| **8. Business Rules** | Hardcoded Caps, Context Bounds & Safety | • **AI Assistant Gates (`routes/ai-assistant.ts`, `ai-assistant.helpers.ts`):** Human-actor only (`requireHumanAiActor`), per-entity read permissions (`contacts:read`/`opportunities:read`/`activities:read`/`accounts:read`), route rate limit `30/min`.<br>• **Daily Cost & Session Caps:** Default **`$5.00/user/day`** (`DEFAULT_DAILY_CAP_MICROS = 5_000_000n`; `0n` = unlimited via `OrgSettings`) and **`100 sessions/user/day`** (`DEFAULT_DAILY_SESSION_CAP = 100`). Fallback pricing: `5 micros/input token` (`$5/1M`), `15 micros/output token` (`$15/1M`). Exceeding cap returns retry-after until next UTC midnight.<br>• **Confidentiality:** Contacts with `aiOptOut=true` have PII redacted before prompts; NDA Tier-D documents must never enter crew inputs.<br>• **Crew Engine Semantics (`worker/src/crew/engine.ts`):** `validateCrew()` **fails loud** on missing agents, duplicate IDs, or forward/cyclic `task.context` refs; execution **fails open** per task (`ok: false` placeholder, crew continues). Template syntax `{{ var }}` (flat `\w+` keys only; unknown collapses to `''`). Per-context-block truncation ceiling **`MAX_CONTEXT_CHARS = 8000`** to prevent `O(N²)` prompt blowup. `hierarchical` mode runs workers sequentially then invokes manager (`managerAgentId` or `SYNTHESIZED_MANAGER`) on a `__consolidation__` task. |
| **9. UI Result** | Drafts, Scores & Run Outputs | Email drawer presents 3 drafts (`formal`/`friendly`/`direct`); Sentiment returns `-1..1` score + risk flags; Crew Run shows per-task outputs & consolidated deliverable. |
| **10. Notifications / Follow-Ups** | Audit & Feedback Loop | Session feedback (`helpful`, comment) saved to `AiAssistantSession`; AI invocation telemetry logged to `AiInvocation`. |

---

## 15. Data Migration, Duplicate Merge, Custom Objects, Yjs, SERUM & GDPR

### 15A. Data Migration (CSV / Salesforce CSV / HubSpot OAuth)
- **Entry & Routes:** `POST /api/v1/migrations/start-csv`, `GET/POST /api/v1/migrations/mappings`, `GET /api/v1/migrations/:id`, `DELETE /api/v1/migrations/:id/cancel`, `DELETE /api/v1/migrations/:id/undo`, `GET /api/v1/migrations/:id/errors.csv`, plus HubSpot OAuth (`GET /migrations/hubspot/auth`, `GET /migrations/hubspot/callback`, `POST /migrations/start-hubspot`) — all mutations gated by `settings:write` (`routes/migrations.ts`, `routes/migrations-hubspot.routes.ts`, worker `queues/migration.ts`).
- **Mechanics & Rules:** Client parses CSV into `rows` (`1–10,000` rows, `10 req/min`), stores in Redis key `migration:<jobId>:<entityType>:rows` (TTL `3600s`), fans out chunks of **`CHUNK_SIZE = 100`** to BullMQ `migration` queue with `dedupStrategy` (`update` default).
- **24-Hour Atomic Undo (`migrations.ts:282-384`):** Only `COMPLETE` jobs within `undoableUntil` (24h; expired returns `410 Gone`) can be undone. Combines `source='migration:<jobId>'` tags (Companies/Leads) + `AuditLog` `migration.chunk.imported` IDs (Contacts/Opportunities, bounded `take: 1000`) and deletes in strict FK order (`opportunity → contact → company → lead`) inside one interactive `$transaction`, flipping job to `FAILED` (`meta.undone = true`).
- **CRITICAL LIVE BUG:** Both `migrations.ts:46-50, 159-164` and `migrations-hubspot.routes.ts:93-97` access `(server as unknown as { redis }).redis`, which is **never decorated** on Fastify in `server.ts` or `main.ts`!

### 15B. Deterministic Duplicate Detection & Merge (`routes/duplicates.ts`, `duplicates.helpers.ts`)
- **Detection:** `GET /api/v1/duplicates/companies` (matches via exact normalized account name `normalizeAccountName` OR normalized domain stripping protocol/path/`www.`) and `GET /api/v1/duplicates/contacts` (exact lowercased `email` OR normalized `name` + `customer` tag). Uses iterative union-find clustering with path compression; **never fuzzy** to avoid false-positive permanent merges. Scan cap `SCAN_CAP = 1_000`; oldest row suggested as survivor (`ids[0]`).
- **Merge:** `POST /api/v1/duplicates/merge` re-parents child relations onto survivor, soft-deletes duplicates, guards hierarchy cycles (`MAX_ANCESTOR_DEPTH = 1_000`), and audits merge.

### 15C. Custom Objects & Custom Fields (`routes/custom-objects.*.ts`, `routes/custom-fields.ts`)
- **Metadata & Records:** Admins define `CustomObject` schemas, typed fields (`/custom-objects/:id/fields`), and relations (`/custom-objects/:id/relations`), then CRUD/search dynamic records (`/custom-objects/:id/records`, `/records/search`, Web SPA `/o/:objectKey/:recordId`). Core entities (`lead`, `company`, `contact`, `opportunity`) support org-scoped `CustomFieldDefinition` + transactional `CustomFieldValue` upserts.

### 15D. Real-Time Presence & Yjs CRDT Collaboration (`plugins/realtime.ts`, `plugins/yjs-collab.ts`, `services/yjs-persistence.service.ts`, `worker/queues/yjs-compaction.ts`)
- **Presence & Locks:** `WS /api/realtime` + REST `/api/v1/realtime/*` (Redis Pub/Sub channels `presence:org:<orgId>`, `entity:<orgId>:<type>:<id>:edits`, `notification:user:<userId>`).
- **Yjs CRDT Sync:** `WS /api/yjs-sync` supports whitelisted entity types `{opportunity, contact, lead}`. Verifies org ownership on `yjs:init`, appends updates to `YjsUpdate` (optionally AES-256-GCM encrypted when `PII_FIELD_ENCRYPTION=true`, `12B` IV + `16B` auth tag), fans out via Redis `yjs:doc:<ydocId>`.
- **Compaction Worker (`yjs-compaction.ts`):** Runs on cron `YJS_COMPACT_CRON` (default **`0 */6 * * *`** — every 6 hours), compacts append-only updates into snapshots, and prunes compacted updates older than **`YJS_PRUNE_DAYS = 30`** days.
- **CRITICAL LIVE BUG:** `server.ts:62-68` `rewriteUrl` rewrites `/api/realtime` and `/api/yjs-sync` to `/api/v1/...`, colliding with their unversioned plugin registrations!

### 15E. SERUM Versioned AI Control Plane (`routes/serum.ts`, `packages/db/src/serum-runtime-policy.ts`)
- **State Machine:** `draft` → *(if high-risk: `request-approval` → `pending_approval` → `approve` → `approved`)* → `publish` → `published` → *(optional `rollback`)* → `rolled_back` / superseded.
- **8 High-Risk Config Types Requiring Approval (`serum.ts:151-160`):** `agents`, `loops`, `model_router`, `tools`, `connectors`, `prompt_library`, `evals_quality_gates`, `dust_mcp_gateway`.
- **Zero-Secret Guard (`serum.ts:142-150, 209-233`):** Rejects any key matching `/(api[_-]?key|password|private[_-]?key|credential|secret)$/i` unless in `ALLOWED_SECRET_REFERENCE_KEYS` (`secretRef`, `secretRefs`, `secretReference`, `secretReferences`, `hasSecret`, `secretConfigured`).
- **9 Runtime Policy Evaluators:** `agents`, `tools`, `loops`, `connectors`, `model-router`, `dust-mcp-gateway`, `retrieval`, `prompt-library`, `evals-quality-gates`. **Important nuance (ADR-0003):** `agent.autonomy` is a free-form string checked against denylist regex `/unrestricted|write|autonomous/i` (not yet a closed allowlist enum), and `humanApprovalRequired` defaults to `true`.

### 15F. GDPR Art. 20 Data Portability Export & Art. 17 Right to Erasure (`routes/tenant-export.ts`, `routes/erasure.ts`)
- **Art. 20 Export:** Admin-gated (`settings:write`), cross-tenant `:orgId === req.auth.orgId` guard, `5 req/min` rate limit, **single-flight** (returns `200` with existing `pending`/`running` row instead of spawning parallel tenant scans). Worker (`worker/src/queues/tenant-export.ts`) streams gzipped NDJSON (`application/gzip`) to S3 (fresh signed download URL) or local disk (authenticated streaming download route checking org prefix + expiry → `410 Gone`).
- **Art. 17 Erasure:** Admin-gated (`settings:write`), cross-tenant guard, `20 req/min`, supports `contact` & `lead`. Idempotent (bypasses soft-delete filter via `deletedAt: { not: undefined }`). Deterministic tombstones: `name = 'Erased subject'`, `lastName = ''`, `email = 'erased+' + sha256(orgId:subjectId).slice(0,16) + '@erased.invalid'` (RFC 2606), `phone = null`, `notes = '[erased]'`, `intel = Prisma.JsonNull`, sets `deletedAt`, scrubs linked `ActivityAttendee.email = null` for contacts, and writes `gdpr.erasure` in `AuditLog`.

```mermaid
stateDiagram-v2
  direction LR
  [*] --> draft: POST /serum/configs/:type/:key/draft
  draft --> pending_approval: POST /:id/request-approval (8 high-risk types)
  pending_approval --> approved: POST /:id/approve
  draft --> published: POST /:id/publish (low-risk only)
  approved --> published: POST /:id/publish
  published --> rolled_back: POST /:id/rollback
```

---

## 16. Master Catalog of Hardcoded Business Rules, State Machines, Formulas, Thresholds & SLAs

### 16.1 State Machine Transition Tables

| Entity / Subsystem | States & Valid Transitions | Guards & Source Evidence |
|---|---|---|
| **Lead** | `new \| contacted \| qualified \| nurture` → `converted \| disqualified` | Convert blocks `converted` & `disqualified` (`409`); atomic `status != 'converted'` gate (`leads.write.routes.ts:271-326`). |
| **Opportunity** | `s1_lead`, `s1_ongoing`, `s2_sent`, `s3_technical_iteration`, `s4_negotiation`, `closed_won`, `closed_lost` | Optimistic lock on `(stage, pipelineStageId)` (`409` on concurrent move, `opportunities.transitions.ts:104-118`). |
| **RFP Orchestration** | `queued → running → awaiting_approval (drafting) → running → awaiting_approval (final QA) → approved → completed` (any active → `failed` / `rejected` / `paused`) | Gate 1: `state='awaiting_approval'` (`approve-drafting`). Gate 2: `state='awaiting_approval' && 'qa_review' ∈ completedPhases && 0 high/crit ReviewIssues` (`rfp-pipeline.ts:396-471`). Reaper sweeps `queued`/`running` idle `>30m` → `failed`. |
| **BidFact Ledger** | `PROPOSED → APPLIED → SUPERSEDED` or `PROPOSED → DISMISSED` (terminal) | Immutable claim/verdict/hash; `DISMISSED` permanently blocks re-proposal by `valueHash`; `accept` refuses (`409`) if human edited `answerDraft` after `fact.createdAt` (`bid-facts.ts:269-391`). |
| **KAM Session Draft** | `pending → approved` or `pending → rejected` | Human-only approve (`role !== 'api'`); atomic `status='pending'` flip (`409` on race, `kam-drafts.ts:182-208`). |
| **SignatureRequest** | `DRAFT → SENT → VIEWED → SIGNED \| DECLINED \| VOIDED \| EXPIRED` | Terminal set `{SIGNED, VOIDED, DECLINED, EXPIRED}` locked atomically against late webhooks/resubmits (`signature.service.ts:320-359, 455-467`). |
| **MigrationJob** | `PENDING → RUNNING → COMPLETE \| CANCELLED \| FAILED` (`COMPLETE → FAILED` on undo) | Cancel forbidden on `{COMPLETE, CANCELLED, FAILED}`; Undo allowed only on `COMPLETE` within `24h` (`undoableUntil`, `migrations.ts:260-301`). |
| **SERUM ConfigVersion** | `draft → pending_approval → approved → published → rolled_back` | 8 high-risk types require approval before publish; raw secret keys rejected (`serum.ts:142-195`). |
| **TenantExport** | `pending → running → ready \| failed` | Single-flight: existing `pending`/`running` returns `200`; expired `ready` download returns `410 Gone` (`tenant-export.ts:49-55, 144-146`). |

### 16.2 Hardcoded Scoring Formulas & Thresholds

| Domain | Formula / Thresholds | Source |
|---|---|---|
| **Bid / No-Bid Composite** | `round((Σ(clamp(r_i,0,5)/5 * w_i) / 100) * 100)`; 10 criteria sum to 100 (`strategic_fit:14, competitive:12, tech_capability:12, deal_size:12, resource_avail:10, financial_risk:10, relationship:8, solution_ready:8, payment_terms:8, timeline_risk:6`). Bands: `bid >= 75`, `proceed_with_caution >= 50`, `no_bid < 50`. Override justification `>= 30 chars`. MemOS L2 auto-crystallize at `>= 90` or `<= 20` (`confidence: 8500`). | `packages/shared/src/schemas/bid-criteria.ts`, `routes/bid-scores.ts` |
| **RFP BidFact Evidence** | Noisy-OR `min(0.99, 1 - Π(1 - w_i))`; contradiction clamp `0.45`; Floors: `VERIFIED >= 0.85 && hasPrimary`, `PROBABLE >= 0.55`, `POSSIBLE >= 0.30`, `< 0.30 → null` (refused). 9 evidence weights (`0.95` down to `0.00`). | `apps/worker/src/agent/evidence.ts`, `docs/adr/0004-bid-evidence-vocabulary.md` |
| **RFP Story Matching** | `0.55*cosine + 0.20*keyword + 0.15*tag + 0.10*recency` (`halfLife = 365d`, `topK = 5`, Cohere `1024`-dim). | `apps/worker/src/queues/rfp-story-match.ts`, `rfp-embed-requirement.ts` |
| **CS Health Score** | `round(0.40*usage7d + 0.20*engagement30d + 0.15*supportRatio + 0.15*npsNorm + 0.10*execSponsor)`. Trend: `>= +5 IMPROVING`, `<= -5 DECLINING`. Expansion threshold `>= 70` (`UPSELL: +50% ARR`, `RENEWAL_UPLIFT: +10% ARR within 120d`). | `services/cs/health-score.service.ts`, `expansion.service.ts` |
| **CS Churn Signals** | `LOW_USAGE`: 30d drop `>=40%` (MED) / `>=70%` (HIGH); `SUPPORT_VOLUME_SPIKE`: `>=3x` (HIGH) / `>=5x` (CRIT) 6-mo avg; `FEATURE_REQUEST_UNRESOLVED`: open `>60d`; NPS Detractor `<=6` (`<=3` CRIT, `4-6` HIGH); 7-day open dedupe window. | `services/cs/churn-detection.service.ts`, `nps.service.ts` |
| **Call Deal Suggestions** | Enqueues `call.update-deal` only when `confidence >= 0.80`; 24h Redis NX idempotency lock; creates `PENDING` `AiInsight`s only. | `apps/worker/src/queues/calls.ts:298-355` |
| **Predictive ML Scoring** | `10,000` bp scale; degradation alert `>= 2000 bp` (20%); XGBoost requires `>= 10` samples (`timeout 120s`, `test_size 0.2`); 1h model & score Redis cache. | `services/predictive-scoring.service.ts`, `trainer-xgboost.ts` |
| **AI Assistant Cost Caps** | Default `$5.00/user/day` (`5_000_000n` micros; `0n` = unlimited) & `100 sessions/user/day`; fallback token cost `5 micros` in / `15 micros` out; 48h Redis key TTL. | `services/ai-assistant.helpers.ts:23-39` |
| **Sector View Quality** | `DATA_QUALITY_FLOOR = 0.6` (60%). | `routes/sector-view.ts` |

### 16.3 Hardcoded SLAs, Alert Windows, Limits & Cadences

| Subsystem | Window / Cap / Cadence | Source |
|---|---|---|
| **Lead Rot Defaults** | `new: 7d`, `contacted: 14d`, `qualified: 21d`, `nurture: 30d`, `disqualified/converted: null`. | `packages/shared/src/schemas/lead-rot.ts:15-22` |
| **Bid Deadline Alerts** | `[7, 3, 1]` days before dueDate (nearest crossed bucket only, once-ever per threshold) + once-ever overdue (`0`). | `worker/src/queues/bid-deadline-alerts.helpers.ts` |
| **Task Due & KAM Staleness** | Task due/overdue when `daysUntil <= 1`; KAM Initiative stale at `>= 14 days` (`KAM_STALE_THRESHOLD_DAYS = 14`); deduped 1/UTC-day. | `worker/src/queues/task-kam-alerts.helpers.ts` |
| **CS Renewals & NPS** | Renewals at `[90, 60, 30]` days out (`[t-5, t]` window); NPS link TTL `30d`, quarterly cadence `90d` (`1,000` accounts/run). | `services/cs/{renewal,nps}.service.ts` |
| **RFP Pipeline & Sandbox** | Max upload `50 MiB`; `10 uploads/hr/org`; extraction sandbox `90s` / `256 MB`; OCR fallback `< 50 chars` (`20 MiB` max); SSE poll `2s`, heartbeat `30s`, max `30m`; stuck reaper every `5m` for idle `> 30m`; compliance-fill concurrency `6`, limiter `30/min`. | `rfp-pipeline.helpers.ts`, `rfp-orchestrator.ts`, `rfp-compliance-fill.ts`, `extract-text*.ts` |
| **Calendar Sync & Bookings** | Pull every `2m` (batch `200`), watch renew `24h`, stranded-push sweep `30m` (idle `> 30m`); Public availability `60/min/IP`, booking create `5/hr/IP`, cancel `20/hr/IP`. | `worker/src/queues/calendar-sync.ts`, `routes/bookings-public.ts` |
| **Workflows & Webhooks** | Scheduled workflow scan every `15m` (batch `500`); webhook HTTP timeout `10s`, auto-disable after `10` failures. | `worker/src/queues/workflow-schedule.ts`, `webhook-delivery.ts` |
| **Yjs Compaction** | Compaction cron `0 */6 * * *` (6h); prune compacted updates older than `30 days`. | `worker/src/queues/yjs-compaction.ts` |
| **Migrations** | CSV max `10,000` rows/request (`10 req/min`), chunk size `100`, Redis staging TTL `1h`, Undo window `24h`. | `routes/migrations.ts` |
| **Auth / Cache / Idempotency / Query Guard** | Clerk DB-resolution cache `60s` (50k max); Demo token TTL `2h`, demo org TTL `24h` (max `500` orgs); Idempotency cache `24h`, lock `30s`; Slow query `> 500ms`, N+1 `> 10`, unbounded `findMany` rejected (`400`); FX cache `1h`. | `plugins/{auth,demo-auth,idempotency,query-guard}.ts`, `routes/exchange-rates.ts` |
