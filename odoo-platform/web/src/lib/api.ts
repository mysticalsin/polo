import { useCallback, useEffect, useRef, useState } from 'react';
import {
  PREVIEW_ACCOUNTS,
  PREVIEW_APPROVALS,
  PREVIEW_AUDIT_BUNDLE,
  PREVIEW_AUDIT_CHAIN_RESULT,
  PREVIEW_BID_SCORE,
  PREVIEW_BOOKING,
  PREVIEW_DASHBOARD,
  PREVIEW_KAM,
  PREVIEW_OPPORTUNITIES,
  PREVIEW_RFP_WORKSPACE,
  PREVIEW_SECURITY_POLICY,
  PREVIEW_SERUM,
  PREVIEW_SIEM_SINKS,
  PREVIEW_SIGNATURE,
  PREVIEW_SYSTEM_POSTURE,
  PREVIEW_TENANT_KEYS,
} from './previewData';
import type { BidCriterionId, BidFactBand, BidRatings, BidVerdict, EvidenceKind } from './bidMath';
import { BID_CRITERIA, computeBidComposite } from './bidMath';
import {
  PIPELINE_STAGES,
  type Account360,
  type AiInvocationRecord,
  type ApprovalRequestItem,
  type AuditChainVerificationResult,
  type AuditEvidenceBundle,
  type BidFactCitation,
  type BidFactItem,
  type BidScoreRecord,
  type BuyingSignal,
  type CompetitorEntry,
  type ConnectorStatus,
  type ContractAgreement,
  type CrossSellItem,
  type DashboardSummary,
  type DecisionUnitMember,
  type DeploymentMode,
  type GovernanceMeeting,
  type KamHandoff,
  type KamInitiative,
  type KamInitiativeStage,
  type KamProspection,
  type KamSessionDraft,
  type KamWorkspaceData,
  type McpToolEntry,
  type MemosCalibrationEntry,
  type NdaTier,
  type OpportunityRecord,
  type ProvenanceField,
  type ProvenanceSource,
  type PublicBookingPageData,
  type PublicSignatureEnvelope,
  type RfpPipelineStage,
  type RfpReviewIssue,
  type RfpWorkspace,
  type SecurityPolicySummary,
  type SerumConfigVersion,
  type SerumControlPlaneData,
  type SerumSurfaceKey,
  type SiemSinkRecord,
  type StageKey,
  type SystemPosture,
  type TenantEncryptionKey,
} from './types';

export const API_BASE_URL = (import.meta.env.VITE_API_BASE_URL as string | undefined) || '/api/v1';
export const ODOO_BASE_URL = (import.meta.env.VITE_ODOO_URL as string | undefined) || '/odoo';

/**
 * Offline preview dataset is strictly opt-in via `?preview=1` or `VITE_OFFLINE_PREVIEW=1` / `true`.
 * In live mode (default), network and HTTP errors ALWAYS throw honestly — never masked with fake data.
 */
export function isOfflinePreviewEnabled(): boolean {
  const envFlag = String(import.meta.env.VITE_OFFLINE_PREVIEW ?? '').trim().toLowerCase();
  if (envFlag === 'true' || envFlag === '1') {
    return true;
  }
  if (typeof window !== 'undefined' && typeof window.location?.search === 'string') {
    const param = new URLSearchParams(window.location.search).get('preview');
    if (param === '1' || param?.toLowerCase() === 'true') {
      return true;
    }
  }
  return false;
}

export class ApiError extends Error {
  readonly status: number;
  readonly code?: string;
  readonly details?: unknown;

  constructor(message: string, status: number, code?: string, details?: unknown) {
    super(message);
    this.name = 'ApiError';
    this.status = status;
    this.code = code;
    this.details = details;
  }
}

export function generateIdempotencyKey(): string {
  if (typeof crypto !== 'undefined' && typeof crypto.randomUUID === 'function') {
    return crypto.randomUUID();
  }
  const bytes = new Uint8Array(16);
  if (typeof crypto !== 'undefined' && typeof crypto.getRandomValues === 'function') {
    crypto.getRandomValues(bytes);
  } else {
    for (let i = 0; i < bytes.length; i += 1) {
      bytes[i] = Math.floor(Math.random() * 256);
    }
  }
  bytes[6] = (bytes[6] & 0x0f) | 0x40;
  bytes[8] = (bytes[8] & 0x3f) | 0x80;
  const hex = Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`;
}

interface RequestOptions {
  method?: 'GET' | 'POST' | 'PUT' | 'PATCH' | 'DELETE';
  body?: unknown;
  idempotencyKey?: string;
  signal?: AbortSignal;
  keepalive?: boolean;
}

const MUTATING_METHODS = new Set(['POST', 'PUT', 'PATCH', 'DELETE']);

/**
 * Unwraps Go gateway `{ data: T, ... }` response envelopes while passing
 * bare arrays, objects, and primitives through unchanged.
 */
export function unwrapEnvelope<T>(payload: unknown): T {
  if (
    payload !== null &&
    typeof payload === 'object' &&
    !Array.isArray(payload) &&
    Object.prototype.hasOwnProperty.call(payload, 'data')
  ) {
    const record = payload as Record<string, unknown>;
    const inner = record.data;
    if (Array.isArray(inner) || (inner !== null && typeof inner === 'object')) {
      return inner as T;
    }
    // Handle Go nil slice serialized as {"data": null, "count": 0}
    if (inner === null && typeof record.count === 'number') {
      return [] as T;
    }
  }
  return payload as T;
}

export async function apiRequest<T>(
  path: string,
  options: RequestOptions = {},
  previewFallback?: () => T,
): Promise<T> {
  if (options.signal?.aborted) {
    throw new DOMException('The operation was aborted.', 'AbortError');
  }
  // Opt-in offline preview short-circuits immediately; live mode NEVER falls back to fake data.
  if (isOfflinePreviewEnabled() && previewFallback) {
    return previewFallback();
  }

  const method = options.method ?? 'GET';
  const headers: Record<string, string> = {
    Accept: 'application/json',
  };

  if (options.body !== undefined) {
    headers['Content-Type'] = 'application/json';
  }
  if (MUTATING_METHODS.has(method)) {
    headers['Idempotency-Key'] = options.idempotencyKey ?? generateIdempotencyKey();
  }

  const url = path.startsWith('http') || path.startsWith('/api') ? path : `${API_BASE_URL}${path}`;

  try {
    const fetchInit: RequestInit = {
      method,
      headers,
      credentials: 'include',
      body: options.body !== undefined ? JSON.stringify(options.body) : undefined,
      signal: options.signal,
    };
    if (options.keepalive) {
      fetchInit.keepalive = true;
    }
    const response = await fetch(url, fetchInit);

    if (!response.ok) {
      let errorPayload: { error?: string; message?: string; code?: string } | undefined;
      try {
        errorPayload = (await response.json()) as { error?: string; message?: string; code?: string };
      } catch {
        // Non-JSON error response
      }
      throw new ApiError(
        errorPayload?.message || errorPayload?.error || `HTTP ${response.status} ${response.statusText}`,
        response.status,
        errorPayload?.code ?? (errorPayload?.message && errorPayload?.error ? errorPayload.error : undefined),
        errorPayload,
      );
    }

    if (response.status === 204) {
      return undefined as T;
    }
    const raw = (await response.json()) as unknown;
    return unwrapEnvelope<T>(raw);
  } catch (err) {
    if (err instanceof DOMException && err.name === 'AbortError') {
      throw err;
    }
    if (err instanceof ApiError) {
      throw err;
    }
    throw new ApiError(
      err instanceof Error ? err.message : 'Unable to reach workspace API service',
      0,
      'NETWORK_ERROR',
    );
  }
}

/* ─── Deterministic Normalization Helpers (Odoo 18 + Go Gateway Parity) ─── */

function asRecord(value: unknown): Record<string, unknown> {
  return value !== null && typeof value === 'object' && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : {};
}

function asArray<T = unknown>(value: unknown): T[] {
  return Array.isArray(value) ? (value as T[]) : [];
}

/** Handles Odoo `false` / `null` / `undefined` cleanly without turning `false` into `"false"`. */
function asString(value: unknown, fallback = ''): string {
  if (value === null || value === undefined || value === false) return fallback;
  const s = String(value);
  return s.length > 0 ? s : fallback;
}

function asOptionalString(value: unknown): string | undefined {
  if (value === null || value === undefined || value === false) return undefined;
  const s = String(value);
  return s.length > 0 ? s : undefined;
}

function asNumber(value: unknown, fallback = 0): number {
  if (typeof value === 'number' && Number.isFinite(value)) return value;
  if (typeof value === 'string' && value.trim() !== '') {
    const parsed = Number(value);
    if (Number.isFinite(parsed)) return parsed;
  }
  return fallback;
}

function asOptionalNumber(value: unknown): number | undefined {
  if (value === null || value === undefined || value === false || value === '') return undefined;
  const parsed = Number(value);
  return Number.isFinite(parsed) ? parsed : undefined;
}

function asMicrosString(value: unknown, fallback = '0'): string {
  if (typeof value === 'bigint') return value.toString();
  if (typeof value === 'number' && Number.isFinite(value)) return Math.trunc(value).toString();
  if (typeof value === 'string' && /^-?\d+$/.test(value.trim())) return value.trim();
  return fallback;
}

function many2oneId(value: unknown): number | undefined {
  if (Array.isArray(value) && value.length >= 1) {
    return asOptionalNumber(value[0]);
  }
  return asOptionalNumber(value);
}

function many2oneName(value: unknown, fallback = ''): string {
  if (Array.isArray(value) && value.length >= 2) {
    return asString(value[1], fallback);
  }
  if (typeof value === 'string') return value || fallback;
  return fallback;
}

function parseJsonSafe<T>(value: unknown, fallback: T): T {
  if (value === null || value === undefined || value === false) return fallback;
  if (typeof value === 'string') {
    const trimmed = value.trim();
    if (!trimmed) return fallback;
    try {
      return JSON.parse(trimmed) as T;
    } catch {
      return fallback;
    }
  }
  if (typeof value === 'object') {
    return value as T;
  }
  return fallback;
}

function stripProtocol(url: string): string {
  return url.replace(/^https?:\/\//i, '').replace(/\/+$/, '');
}

const VALID_STAGES = new Set<StageKey>(PIPELINE_STAGES.map((s) => s.key));
function normalizeStageKey(value: unknown): StageKey {
  const s = asString(value, 's1_lead') as StageKey;
  return VALID_STAGES.has(s) ? s : 's1_lead';
}

function normalizeNdaTier(value: unknown): NdaTier {
  const upper = asString(value, 'A').trim().toUpperCase();
  return upper === 'A' || upper === 'B' || upper === 'C' || upper === 'D' ? upper : 'A';
}

function normalizeBidVerdict(value: unknown, fallback: BidVerdict = 'caution'): BidVerdict {
  const v = asString(value, '').trim().toLowerCase();
  if (v === 'bid' || v === 'go') return 'bid';
  if (v === 'no_bid' || v === 'no-bid' || v === 'nobid') return 'no_bid';
  if (v === 'caution' || v === 'conditional') return 'caution';
  return fallback;
}

const CANONICAL_RFP_STAGES: ReadonlyArray<{ index: number; key: string; label: string }> = [
  { index: 1, key: 'orchestrate', label: '1. Orchestrate' },
  { index: 2, key: 'requirement_extract', label: '2. Req Extract' },
  { index: 3, key: 'embed_requirement', label: '3. Embed (1024d)' },
  { index: 4, key: 'story_match', label: '4. Ref Match' },
  { index: 5, key: 'section_planning', label: '5. Section Plan' },
  { index: 6, key: 'section_draft', label: '6. Section Draft' },
  { index: 7, key: 'legal_scan', label: '7. 5-Persona Scan' },
  { index: 8, key: 'proposal_compile', label: '8. Compile' },
  { index: 9, key: 'qa_review', label: '9. QA & Gate 2' },
  { index: 10, key: 'compliance_fill', label: '10. BidFact Fill' },
];

const VALID_SERUM_SURFACES = new Set<SerumSurfaceKey>([
  'agents',
  'loops',
  'model_router',
  'tools',
  'connectors',
  'prompt_library',
  'evals_quality_gates',
  'dust_mcp_gateway',
]);

/* ─── Live Response Normalizers (All 7 Core Domains + Governance) ─── */

export function normalizeDashboardSummary(raw: unknown): DashboardSummary {
  const r = asRecord(raw);
  const envRaw = asString(r.serumEnvironment ?? r.serum_environment, 'production').toLowerCase();
  const serumEnvironment: DashboardSummary['serumEnvironment'] =
    envRaw === 'dev' || envRaw === 'staging' || envRaw === 'production' ? envRaw : 'production';
  const statusRaw = asString(r.serumStatus ?? r.serum_status, 'healthy').toLowerCase();
  const serumStatus: DashboardSummary['serumStatus'] =
    statusRaw === 'healthy' || statusRaw === 'degraded' || statusRaw === 'halted'
      ? statusRaw
      : 'healthy';

  const stageBreakdown = asArray(r.stageBreakdown ?? r.stage_breakdown).map((item) => {
    const s = asRecord(item);
    const stageKey = normalizeStageKey(s.stageKey ?? s.stage_key);
    const stageMeta = PIPELINE_STAGES.find((p) => p.key === stageKey);
    return {
      stageKey,
      label: asString(s.label, stageMeta?.label ?? stageKey),
      count: asNumber(s.count, 0),
      valueMicros: asMicrosString(s.valueMicros ?? s.value_micros, '0'),
      weightedMicros: asMicrosString(s.weightedMicros ?? s.weighted_micros, '0'),
    };
  });

  const recentActivity = asArray(r.recentActivity ?? r.recent_activity).map((item, idx) => {
    const a = asRecord(item);
    const catRaw = asString(a.category, 'bid');
    const category: DashboardSummary['recentActivity'][number]['category'] =
      catRaw === 'bid' || catRaw === 'rfp' || catRaw === 'kam' || catRaw === 'serum' || catRaw === 'account'
        ? catRaw
        : 'bid';
    return {
      id: asString(a.id ?? a.entry_uuid, `act-${idx + 1}`),
      actor: asString(a.actor ?? a.actor_ref, 'System'),
      action: asString(a.action, 'Updated record'),
      target: asString(a.target ?? a.model_name, ''),
      occurredAt: asString(a.occurredAt ?? a.occurred_at, ''),
      category,
    };
  });

  return {
    currency: asString(r.currency, 'EUR'),
    weightedPipelineMicros: asMicrosString(r.weightedPipelineMicros ?? r.weighted_pipeline_micros, '0'),
    totalPipelineMicros: asMicrosString(r.totalPipelineMicros ?? r.total_pipeline_micros, '0'),
    winRatePct: asNumber(r.winRatePct ?? r.win_rate_pct, 0),
    activeBidsCount: asNumber(r.activeBidsCount ?? r.active_bids_count, 0),
    pendingHumanGates: asNumber(r.pendingHumanGates ?? r.pending_human_gates, 0),
    freshnessUpdatedAt: asString(
      r.freshnessUpdatedAt ?? r.freshness_updated_at,
      new Date().toISOString(),
    ),
    serumStatus,
    serumEnvironment,
    stageBreakdown,
    recentActivity,
  };
}

export function normalizeAccount(raw: unknown): Account360 {
  const r = asRecord(raw);
  const odooPartnerId = asNumber(r.odooPartnerId ?? r.odoo_partner_id ?? r.id, 0);
  const id = asString(r.id ?? r.legacy_uuid, odooPartnerId > 0 ? String(odooPartnerId) : 'acc-unknown');
  const tierRaw = asString(r.accountTier ?? r.account_tier, 'standard').toLowerCase();
  const accountTier: Account360['accountTier'] =
    tierRaw === 'key' || tierRaw === 'top' || tierRaw === 'standard' ? tierRaw : 'standard';
  const kamRaw = asString(r.kamStatus ?? r.kam_status, 'identified').toLowerCase();
  const kamStatus: Account360['kamStatus'] =
    kamRaw === 'identified' ||
    kamRaw === 'active' ||
    kamRaw === 'expanding' ||
    kamRaw === 'at_risk' ||
    kamRaw === 'closed'
      ? kamRaw
      : 'identified';

  const topAccountRank = asOptionalNumber(r.topAccountRank ?? r.top_account_rank);

  const provenanceFields: ProvenanceField[] = asArray(
    r.provenanceFields ?? r.provenance_fields,
  ).map((pf, idx) => {
    const f = asRecord(pf);
    const srcRaw = asString(f.source, 'internal');
    const source: ProvenanceSource =
      srcRaw === 'internal' || srcRaw === 'external' || srcRaw === 'override' ? srcRaw : 'internal';
    const provider = asOptionalString(f.provider);
    const confidenceBps = asOptionalNumber(f.confidenceBps ?? f.confidence_bps);
    const verifiedBy = asOptionalString(f.verifiedBy ?? f.verified_by);
    const verifiedAt = asOptionalString(f.verifiedAt ?? f.verified_at);
    return {
      key: asString(f.key ?? f.field_name, `field_${idx + 1}`),
      label: asString(f.label ?? f.key ?? f.field_name, 'Attribute'),
      value: asString(f.value ?? f.override_value, ''),
      source,
      ...(provider !== undefined ? { provider } : {}),
      ...(confidenceBps !== undefined ? { confidenceBps } : {}),
      ...(verifiedBy !== undefined ? { verifiedBy } : {}),
      ...(verifiedAt !== undefined ? { verifiedAt } : {}),
    };
  });

  const contracts: ContractAgreement[] = asArray(r.contracts).map((item, idx) => {
    const c = asRecord(item);
    const kindRaw = asString(c.kind ?? c.contract_type, 'MSA');
    const kind: ContractAgreement['kind'] =
      kindRaw === 'MSA' || kindRaw === 'SOW' || kindRaw === 'NDA' || kindRaw === 'Framework'
        ? kindRaw
        : 'MSA';
    const statusRaw = asString(c.status, 'active');
    const status: ContractAgreement['status'] =
      statusRaw === 'active' || statusRaw === 'expiring_soon' || statusRaw === 'draft'
        ? statusRaw
        : 'active';
    const countries = asArray<string>(
      c.countries ?? parseJsonSafe<string[]>(c.countries_json, []),
    ).map((cc) => String(cc));
    const rateCardSummary = asArray(
      c.rateCardSummary ?? c.rate_card_summary ?? parseJsonSafe<unknown[]>(c.rate_card_json, []),
    ).map((rc) => {
      const rate = asRecord(rc);
      return {
        role: asString(rate.role, 'Consultant'),
        dailyRateMicros: asMicrosString(rate.dailyRateMicros ?? rate.daily_rate_micros, '0'),
        currency: asString(rate.currency, 'EUR'),
      };
    });
    return {
      id: asString(c.id ?? c.legacy_uuid, `ctr-${idx + 1}`),
      reference: asString(c.reference ?? c.name, 'Agreement'),
      kind,
      status,
      countries,
      globalRebateBps: asNumber(c.globalRebateBps ?? c.global_rebate_bps, 0),
      validUntil: asString(c.validUntil ?? c.expiry_date, '—'),
      rateCardSummary,
    };
  });

  const governanceMeetings: GovernanceMeeting[] = asArray(
    r.governanceMeetings ?? r.governance_meetings,
  ).map((item, idx) => {
    const m = asRecord(item);
    const actions = asArray(m.actions).map((act, aIdx) => {
      const a = asRecord(act);
      return {
        id: asString(a.id, `ga-${idx + 1}-${aIdx + 1}`),
        summary: asString(a.summary, ''),
        assignee: asString(a.assignee, 'Unassigned'),
        dueDate: asString(a.dueDate ?? a.due_date, ''),
        done: Boolean(a.done),
      };
    });
    const cadRaw = asString(m.cadence ?? m.meeting_type, 'QBR');
    const cadence: GovernanceMeeting['cadence'] =
      cadRaw === 'QBR' ||
      cadRaw === 'SteerCo' ||
      cadRaw === 'Executive Sponsor' ||
      cadRaw === 'Delivery Sync'
        ? cadRaw
        : 'QBR';
    return {
      id: asString(m.id ?? m.legacy_uuid, `gov-${idx + 1}`),
      title: asString(m.title, 'Governance Review'),
      cadence,
      countryCode: asString(m.countryCode ?? m.country_code, 'EU'),
      scheduledAt: asString(m.scheduledAt ?? m.held_at, new Date().toISOString()),
      owner: asString(m.owner, 'Unassigned'),
      openActionsCount: asNumber(m.openActionsCount ?? m.open_actions_count, actions.filter((a) => !a.done).length),
      actions,
    };
  });

  const crossSell: CrossSellItem[] = asArray(r.crossSell ?? r.cross_sell).map((item, idx) => {
    const cs = asRecord(item);
    const stRaw = asString(cs.status, 'whitespace');
    const status: CrossSellItem['status'] =
      stRaw === 'installed' || stRaw === 'whitespace' || stRaw === 'in_pursuit' ? stRaw : 'whitespace';
    return {
      id: asString(cs.id ?? cs.legacy_uuid, `cs-${idx + 1}`),
      practice: asString(cs.practice ?? cs.offer_name, 'Practice'),
      status,
      estimatedArrMicros: asMicrosString(
        cs.estimatedArrMicros ?? cs.estimated_arr_micros ?? cs.estimated_value_micros,
        '0',
      ),
      owner: asString(cs.owner, 'Unassigned'),
    };
  });

  const signals: BuyingSignal[] = asArray(r.signals).map((item, idx) => {
    const sig = asRecord(item);
    const provRaw = asString(sig.provenance, 'external');
    const provenance: ProvenanceSource =
      provRaw === 'internal' || provRaw === 'external' || provRaw === 'override'
        ? provRaw
        : 'external';
    const srcRaw = asString(sig.source, 'Internal Note');
    const source: BuyingSignal['source'] =
      srcRaw === 'Sillage' ||
      srcRaw === 'GDELT' ||
      srcRaw === 'SEC / Filings' ||
      srcRaw === 'TechStack MCP' ||
      srcRaw === 'Internal Note'
        ? srcRaw
        : 'Internal Note';
    const url = asOptionalString(sig.url);
    return {
      id: asString(sig.id ?? sig.legacy_uuid, `sig-${idx + 1}`),
      source,
      provenance,
      headline: asString(sig.headline ?? sig.summary ?? sig.theme, ''),
      relevanceScore: asNumber(sig.relevanceScore ?? sig.relevance_score, 50),
      detectedAt: asString(sig.detectedAt ?? sig.detected_at, ''),
      ...(url !== undefined ? { url } : {}),
    };
  });

  const rawDomain = asString(r.domain, stripProtocol(asString(r.website, '')));
  const countryCode = asString(
    r.countryCode ?? r.country_code,
    many2oneName(r.country_id, 'EU').slice(0, 2).toUpperCase() || 'EU',
  );

  return {
    id,
    odooPartnerId,
    name: asString(r.name, 'Unnamed Account'),
    domain: rawDomain || '—',
    countryCode,
    industry: asString(r.industry, many2oneName(r.industry_id, 'Enterprise')),
    accountTier,
    ...(topAccountRank !== undefined ? { topAccountRank } : {}),
    kamStatus,
    kamOwner: asString(r.kamOwner ?? r.kam_owner, many2oneName(r.user_id, 'Unassigned')),
    annualRevenueMicros: asMicrosString(r.annualRevenueMicros ?? r.annual_revenue_micros, '0'),
    currency: asString(r.currency, 'EUR'),
    openPipelineMicros: asMicrosString(r.openPipelineMicros ?? r.open_pipeline_micros, '0'),
    provenanceFields,
    contracts,
    governanceMeetings,
    crossSell,
    signals,
  };
}

export function normalizeAccounts(raw: unknown): Account360[] {
  const list = Array.isArray(raw)
    ? raw
    : asArray(asRecord(raw).accounts ?? asRecord(raw).data ?? asRecord(raw).items);
  return list.map(normalizeAccount);
}

export function normalizeOpportunity(raw: unknown): OpportunityRecord {
  const r = asRecord(raw);
  const odooLeadId = asNumber(r.odooLeadId ?? r.odoo_lead_id ?? r.id, 0);
  const id = asString(r.id ?? r.legacy_uuid, odooLeadId > 0 ? String(odooLeadId) : 'opp-unknown');
  const stageKey = normalizeStageKey(r.stageKey ?? r.stage_key);
  const stageMeta = PIPELINE_STAGES.find((s) => s.key === stageKey);

  let valueMicros = asMicrosString(r.valueMicros ?? r.value_micros, '');
  if (!valueMicros) {
    const rev = asOptionalNumber(r.expected_revenue);
    valueMicros = rev !== undefined ? Math.round(rev * 1_000_000).toString() : '0';
  }

  const probability = asNumber(r.probability, stageMeta?.probability ?? 10);
  const winProbabilityMl = asNumber(
    r.winProbabilityMl ?? r.win_probability_ml,
    probability,
  );
  const partnerId = many2oneId(r.partner_id);
  const accountId = asString(
    r.accountId ?? r.account_id,
    partnerId !== undefined ? String(partnerId) : '',
  );
  const accountName = asString(
    r.accountName ?? r.account_name,
    many2oneName(r.partner_id, 'Unassigned Account'),
  );

  const bidScore = asOptionalNumber(r.bidScore ?? r.bid_score);
  const rawBidVerdict = asOptionalString(r.bidVerdict ?? r.bid_verdict);
  const bidVerdict = rawBidVerdict ? normalizeBidVerdict(rawBidVerdict) : undefined;

  const decisionUnit: DecisionUnitMember[] = asArray(r.decisionUnit ?? r.decision_unit).map(
    (item, idx) => {
      const m = asRecord(item);
      return {
        id: asString(m.id ?? m.legacy_uuid, `du-${idx + 1}`),
        name: asString(m.name, many2oneName(m.partner_id, 'Stakeholder')),
        title: asString(m.title, ''),
        role: asString(m.role, 'Technical Evaluator') as DecisionUnitMember['role'],
        influence: asString(m.influence, 'medium') as DecisionUnitMember['influence'],
        sentiment: asString(m.sentiment, 'neutral') as DecisionUnitMember['sentiment'],
      };
    },
  );

  const competitors: CompetitorEntry[] = asArray(r.competitors).map((item, idx) => {
    const c = asRecord(item);
    return {
      id: asString(c.id ?? c.legacy_uuid, `cmp-${idx + 1}`),
      name: asString(c.name, 'Competitor'),
      threatLevel: asString(c.threatLevel ?? c.threat_level, 'medium') as CompetitorEntry['threatLevel'],
      incumbent: Boolean(c.incumbent),
      strengths: asString(c.strengths, ''),
      counterPlay: asString(c.counterPlay ?? c.counter_play, ''),
    };
  });

  const rawWinLoss = r.winLossNote ?? r.win_loss_note;
  const winLossNote =
    rawWinLoss && typeof rawWinLoss === 'object'
      ? {
          outcome: asString(asRecord(rawWinLoss).outcome, 'pending') as 'pending' | 'won' | 'lost',
          primaryDriver: asString(
            asRecord(rawWinLoss).primaryDriver ?? asRecord(rawWinLoss).primary_driver,
            '',
          ),
          lessonsLearned: asString(
            asRecord(rawWinLoss).lessonsLearned ?? asRecord(rawWinLoss).lessons_learned,
            '',
          ),
        }
      : undefined;

  return {
    id,
    odooLeadId,
    oppCode: asString(r.oppCode ?? r.opp_code, odooLeadId > 0 ? `OPP-${String(odooLeadId).padStart(4, '0')}` : id),
    name: asString(r.name, 'Untitled Opportunity'),
    accountId,
    accountName,
    countryCode: asString(
      r.countryCode ?? r.country_code,
      many2oneName(r.country_id, 'EU').slice(0, 2).toUpperCase() || 'EU',
    ),
    stageKey,
    valueMicros,
    currency: asString(r.currency, 'EUR'),
    probability,
    winProbabilityMl,
    bidDeadline: asString(r.bidDeadline ?? r.bid_deadline ?? r.date_deadline, 'TBD'),
    ownerName: asString(r.ownerName ?? r.owner_name, many2oneName(r.user_id, 'Unassigned')),
    ...(bidScore !== undefined ? { bidScore } : {}),
    ...(bidVerdict !== undefined ? { bidVerdict } : {}),
    ndaTier: normalizeNdaTier(r.ndaTier ?? r.nda_tier),
    decisionUnit,
    competitors,
    ...(winLossNote !== undefined ? { winLossNote } : {}),
  };
}

export function normalizeOpportunities(raw: unknown): OpportunityRecord[] {
  const list = Array.isArray(raw)
    ? raw
    : asArray(asRecord(raw).opportunities ?? asRecord(raw).data ?? asRecord(raw).items);
  return list.map(normalizeOpportunity);
}

export function normalizeBidScore(raw: unknown, opportunityId: string): BidScoreRecord {
  const source = Array.isArray(raw) ? asRecord(raw[0]) : asRecord(raw);
  const parsedCriteria = parseJsonSafe<Record<string, unknown>>(source.criteria_json, {});
  const rawRatings = asRecord(source.ratings ?? parsedCriteria);

  const ratings: BidRatings = {};
  for (const criterion of BID_CRITERIA) {
    const direct = rawRatings[criterion.id];
    const prefixed = source[`score_${criterion.id}`];
    const resolved = asOptionalNumber(direct ?? prefixed);
    if (resolved !== undefined) {
      ratings[criterion.id] = Math.max(0, Math.min(5, resolved));
    }
  }

  const computed = computeBidComposite(ratings);
  const totalScore = asNumber(source.totalScore ?? source.total_score, computed.totalScore);
  const verdict = normalizeBidVerdict(
    source.verdict ?? source.recommendation,
    computed.verdict,
  );
  const finalDecision = normalizeBidVerdict(
    source.finalDecision ?? source.final_decision ?? source.override_verdict,
    verdict,
  );

  const memosHistory: MemosCalibrationEntry[] = asArray(
    source.memosHistory ?? source.memos_history,
  ).map((item, idx) => {
    const m = asRecord(item);
    const tierRaw = asString(m.tier, 'L1_TRACE');
    const tier: MemosCalibrationEntry['tier'] =
      tierRaw === 'L1_TRACE' || tierRaw === 'L2_POLICY' || tierRaw === 'L3_WORLD_MODEL'
        ? tierRaw
        : 'L1_TRACE';
    const criterionId = asOptionalString(m.criterionId ?? m.criterion_id) as
      | BidCriterionId
      | undefined;
    return {
      id: asString(m.id, `mm-${idx + 1}`),
      tier,
      summary: asString(m.summary, ''),
      ...(criterionId !== undefined ? { criterionId } : {}),
      deltaNote: asString(m.deltaNote ?? m.delta_note, ''),
      recordedAt: asString(m.recordedAt ?? m.recorded_at, ''),
    };
  });

  const leadName = many2oneName(source.lead_id, '');
  return {
    id: asString(source.id ?? source.legacy_uuid, `bs-${opportunityId}-v1`),
    opportunityId: asString(source.opportunityId ?? source.opportunity_id, opportunityId),
    oppCode: asString(source.oppCode ?? source.opp_code, opportunityId.toUpperCase()),
    opportunityName: asString(
      source.opportunityName ?? source.opportunity_name,
      leadName || `Opportunity ${opportunityId}`,
    ),
    version: asNumber(source.version, 1),
    ratings,
    totalScore,
    verdict,
    finalDecision,
    overrideRationale: asString(
      source.overrideRationale ?? source.override_rationale ?? source.override_reason,
      '',
    ),
    scoredBy: asString(source.scoredBy ?? source.scored_by, many2oneName(source.create_uid, 'Reviewer')),
    updatedAt: asString(
      source.updatedAt ?? source.updated_at ?? source.write_date,
      new Date().toISOString(),
    ),
    memosHistory,
  };
}

export function normalizeRfpWorkspace(raw: unknown, workspaceId: string): RfpWorkspace {
  const root = asRecord(raw);
  const ws =
    root.workspace && typeof root.workspace === 'object' && !Array.isArray(root.workspace)
      ? asRecord(root.workspace)
      : root;

  const rawStages = asArray(root.pipelineStages ?? root.pipeline_stages ?? ws.pipelineStages ?? ws.pipeline_stages);
  const pipelineStages: RfpPipelineStage[] =
    rawStages.length > 0
      ? rawStages.map((item, idx) => {
          const s = asRecord(item);
          const statusRaw = asString(s.status, 'pending');
          const status: RfpPipelineStage['status'] =
            statusRaw === 'completed' ||
            statusRaw === 'running' ||
            statusRaw === 'awaiting_approval' ||
            statusRaw === 'pending' ||
            statusRaw === 'blocked'
              ? statusRaw
              : 'pending';
          const durationSec = asOptionalNumber(s.durationSec ?? s.duration_sec);
          return {
            index: asNumber(s.index, idx + 1),
            key: asString(s.key, `stage_${idx + 1}`),
            label: asString(s.label, `Stage ${idx + 1}`),
            status,
            ...(durationSec !== undefined ? { durationSec } : {}),
          };
        })
      : CANONICAL_RFP_STAGES.map((stage, idx) => ({
          index: stage.index,
          key: stage.key,
          label: stage.label,
          status: idx === 0 && asString(ws.status, '') !== '' ? 'completed' : 'pending',
        }));

  const reviewIssues: RfpReviewIssue[] = asArray(
    root.reviewIssues ?? root.review_issues ?? ws.reviewIssues ?? ws.review_issues,
  ).map((item, idx) => {
    const iss = asRecord(item);
    const sevRaw = asString(iss.severity, 'medium').toLowerCase();
    const severity: RfpReviewIssue['severity'] =
      sevRaw === 'critical' || sevRaw === 'high' || sevRaw === 'medium' || sevRaw === 'low'
        ? sevRaw
        : 'medium';
    const personaRaw = asString(iss.persona, 'PreSales');
    const persona: RfpReviewIssue['persona'] =
      personaRaw === 'Legal' ||
      personaRaw === 'Finance' ||
      personaRaw === 'Marketing' ||
      personaRaw === 'PreSales' ||
      personaRaw === 'BidMgr'
        ? personaRaw
        : 'PreSales';
    return {
      id: asString(iss.id ?? iss.legacy_uuid, `ri-${idx + 1}`),
      persona,
      severity,
      title: asString(iss.title ?? iss.description, 'Review finding'),
      resolved: Boolean(iss.resolved),
    };
  });

  const bidFacts: BidFactItem[] = asArray(
    root.bidFacts ?? root.bid_facts ?? ws.bidFacts ?? ws.bid_facts,
  ).map((item, idx) => {
    const f = asRecord(item);
    const bandRaw = asString(f.band, 'POSSIBLE').toUpperCase();
    const band: BidFactBand =
      bandRaw === 'VERIFIED' || bandRaw === 'PROBABLE' || bandRaw === 'POSSIBLE'
        ? bandRaw
        : 'POSSIBLE';
    const verdictRaw = asString(f.verdict, 'COMPLIANT').toUpperCase();
    const verdict: BidFactItem['verdict'] =
      verdictRaw === 'COMPLIANT' ||
      verdictRaw === 'PARTIAL' ||
      verdictRaw === 'NON_COMPLIANT' ||
      verdictRaw === 'NOT_APPLICABLE'
        ? verdictRaw
        : 'COMPLIANT';
    const statusRaw = asString(f.status, 'PROPOSED').toUpperCase();
    const status: BidFactItem['status'] =
      statusRaw === 'PROPOSED' ||
      statusRaw === 'APPLIED' ||
      statusRaw === 'DISMISSED' ||
      statusRaw === 'SUPERSEDED'
        ? statusRaw
        : 'PROPOSED';

    const evidenceKinds = asArray<EvidenceKind>(
      f.evidenceKinds ??
        f.evidence_kinds ??
        parseJsonSafe<EvidenceKind[]>(f.evidence_kinds_json, []),
    );

    const citations: BidFactCitation[] = asArray(
      f.citations ?? parseJsonSafe<unknown[]>(f.citations_json, []),
    ).map((cit, cIdx) => {
      const c = asRecord(cit);
      return {
        id: asString(c.id, `cit-${idx + 1}-${cIdx + 1}`),
        documentName: asString(c.documentName ?? c.document_name, 'Source Document'),
        locator: asString(c.locator, 'Excerpt'),
        quote: asString(c.quote, ''),
        verifiedVerbatim: Boolean(c.verifiedVerbatim ?? c.verified_verbatim ?? true),
      };
    });

    const decidedBy = asOptionalString(f.decidedBy ?? f.decided_by);
    const decidedAt = asOptionalString(f.decidedAt ?? f.decided_at);

    return {
      id: asString(f.id ?? f.legacy_uuid, `bf-${idx + 1}`),
      requirementCode: asString(f.requirementCode ?? f.requirement_code, `REQ-${idx + 1}`),
      requirementTitle: asString(f.requirementTitle ?? f.requirement_title, 'Requirement'),
      claim: asString(f.claim, ''),
      verdict,
      band,
      scoreBps: asNumber(f.scoreBps ?? f.score_bps, 0),
      evidenceKinds,
      rationale: asString(f.rationale, ''),
      status,
      producedByAgentKey: asString(
        f.producedByAgentKey ?? f.produced_by_agent_key,
        'rfp-compliance-proposer',
      ),
      citations,
      ...(decidedBy !== undefined ? { decidedBy } : {}),
      ...(decidedAt !== undefined ? { decidedAt } : {}),
    };
  });

  const leadName = many2oneName(ws.lead_id, '');
  const rawId = root.id !== undefined ? root.id : (ws.id ?? ws.legacy_uuid);
  const resolvedId = typeof rawId === 'string' ? rawId.trim() : asString(rawId, workspaceId === 'default' ? '' : workspaceId);
  const rawOrchId =
    root.orchestrationId ?? root.orchestration_id ?? ws.orchestrationId ?? ws.orchestration_id;
  const resolvedOrchId = typeof rawOrchId === 'string' ? rawOrchId.trim() : asString(rawOrchId, '');
  return {
    id: resolvedId,
    orchestrationId: resolvedOrchId,
    oppCode: asString(root.oppCode ?? root.opp_code ?? ws.oppCode ?? ws.opp_code, leadName || (resolvedId ? `WS-${resolvedId}` : 'NONE')),
    title: asString(root.title ?? ws.title ?? ws.name, resolvedId ? `RFP Workspace ${resolvedId}` : 'No Active RFP Workspace'),
    accountName: asString(root.accountName ?? root.account_name ?? ws.accountName ?? ws.account_name, many2oneName(ws.partner_id, '')),
    ndaTier: normalizeNdaTier(root.ndaTier ?? root.nda_tier ?? ws.ndaTier ?? ws.nda_tier),
    gate1Approved: Boolean(root.gate1Approved ?? root.gate1_approved ?? ws.gate1Approved ?? ws.gate1_approved ?? false),
    gate2Approved: Boolean(root.gate2Approved ?? root.gate2_approved ?? ws.gate2Approved ?? ws.gate2_approved ?? false),
    pipelineStages,
    reviewIssues,
    bidFacts,
  };
}

export function normalizeKamWorkspace(raw: unknown): KamWorkspaceData {
  const r = asRecord(raw);

  const accounts: KamWorkspaceData['accounts'] = asArray(r.accounts).map((item, idx) => {
    const a = asRecord(item);
    const tierRaw = asString(a.tier ?? a.account_tier, 'key').toLowerCase();
    const tier: 'key' | 'top' | 'standard' =
      tierRaw === 'key' || tierRaw === 'top' || tierRaw === 'standard' ? tierRaw : 'key';
    const ownerRaw = asString(a.ownerModel ?? a.kam_owner_model, 'presales_driven').toLowerCase();
    const ownerModel: 'presales_driven' | 'manager_driven' =
      ownerRaw === 'manager_driven' ? 'manager_driven' : 'presales_driven';
    const rank = asOptionalNumber(a.rank ?? a.top_account_rank);
    return {
      id: asString(a.id ?? a.legacy_uuid, `kam-acc-${idx + 1}`),
      name: asString(a.name, 'Key Account'),
      tier,
      ...(rank !== undefined ? { rank } : {}),
      ownerModel,
      directorSponsor: asString(
        a.directorSponsor ?? a.director_sponsor,
        many2oneName(a.director_sponsor_id, 'Unassigned'),
      ),
      activeInitiatives: asNumber(a.activeInitiatives ?? a.active_initiatives, 0),
      pipelineMicros: asMicrosString(a.pipelineMicros ?? a.pipeline_micros, '0'),
      currency: asString(a.currency, 'EUR'),
    };
  });

  const initiatives: KamInitiative[] = asArray(r.initiatives).map((item, idx) => {
    const i = asRecord(item);
    const stRaw = asString(i.stage, 'initiative').toLowerCase();
    const stage: KamInitiativeStage =
      stRaw === 'initiative' || stRaw === 'lead' || stRaw === 'opportunity' || stRaw === 'dropped'
        ? stRaw
        : 'initiative';
    const convertedOppCode =
      asOptionalString(i.convertedOppCode ?? i.converted_opp_code) ??
      (many2oneName(i.converted_lead_id, '') || undefined);
    return {
      id: asString(i.id ?? i.legacy_uuid, `init-${idx + 1}`),
      code: asString(i.code, `KAM-${String(asNumber(i.id, idx + 1)).padStart(3, '0')}`),
      accountName: asString(
        i.accountName ?? i.account_name,
        many2oneName(i.partner_id, 'Account'),
      ),
      title: asString(i.title ?? i.name, 'Untitled Initiative'),
      stage,
      estimatedValueMicros: asMicrosString(
        i.estimatedValueMicros ?? i.estimated_value_micros,
        '0',
      ),
      currency: asString(i.currency, 'EUR'),
      ownerName: asString(i.ownerName ?? i.owner_name, many2oneName(i.owner_id, 'Unassigned')),
      ...(convertedOppCode !== undefined ? { convertedOppCode } : {}),
      updatedAt: asString(i.updatedAt ?? i.write_date, ''),
    };
  });

  const drafts: KamSessionDraft[] = asArray(r.drafts).map((item, idx) => {
    const d = asRecord(item);
    const stRaw = asString(d.status, 'pending').toLowerCase();
    const status: KamSessionDraft['status'] =
      stRaw === 'approved' || stRaw === 'rejected' || stRaw === 'pending' ? stRaw : 'pending';
    const noteDraftParsed = parseJsonSafe<unknown>(d.note_draft_json, '');
    const proposedNotes = asString(
      d.proposedNotes ?? d.proposed_notes,
      typeof noteDraftParsed === 'string'
        ? noteDraftParsed
        : asString(asRecord(noteDraftParsed).summary ?? asRecord(noteDraftParsed).body, ''),
    );
    const rawTasks = d.proposedTasks ?? d.proposed_tasks ?? parseJsonSafe<unknown[]>(d.task_drafts_json, []);
    const proposedTasks = asArray(rawTasks).map((t) =>
      typeof t === 'string' ? t : asString(asRecord(t).title ?? asRecord(t).summary, String(t)),
    );
    const proposedInitiativeTitle = asOptionalString(
      d.proposedInitiativeTitle ?? d.proposed_initiative_title,
    );
    return {
      id: asString(d.id ?? d.legacy_uuid, `drf-${idx + 1}`),
      accountName: asString(
        d.accountName ?? d.account_name,
        many2oneName(d.partner_id, 'Account'),
      ),
      sessionTitle: asString(
        d.sessionTitle ?? d.session_title,
        many2oneName(d.session_id, `Session Draft #${idx + 1}`),
      ),
      consultantName: asString(d.consultantName ?? d.consultant_name, 'Consultant'),
      capturedAt: asString(d.capturedAt ?? d.create_date, ''),
      status,
      proposedNotes,
      proposedTasks,
      ...(proposedInitiativeTitle !== undefined ? { proposedInitiativeTitle } : {}),
      aiAgentKey: asString(d.aiAgentKey ?? d.source, 'kam-transcript-synthesizer'),
    };
  });

  const handoffs: KamHandoff[] = asArray(r.handoffs).map((item, idx) => {
    const h = asRecord(item);
    const stRaw = asString(h.status, 'draft').toLowerCase();
    const status: KamHandoff['status'] =
      stRaw === 'draft' || stRaw === 'exported' || stRaw === 'confirmed' ? stRaw : 'draft';
    const abcReferenceCode = asOptionalString(h.abcReferenceCode ?? h.external_ref);
    const payloadJson = parseJsonSafe<Record<string, unknown>>(
      h.payloadJson ?? h.export_payload_json,
      {},
    );
    return {
      id: asString(h.id ?? h.legacy_uuid, `hof-${idx + 1}`),
      initiativeCode: asString(
        h.initiativeCode ?? h.initiative_code,
        many2oneName(h.initiative_id, `KAM-${idx + 1}`),
      ),
      accountName: asString(
        h.accountName ?? h.account_name,
        many2oneName(h.partner_id, 'Account'),
      ),
      status,
      ...(abcReferenceCode !== undefined ? { abcReferenceCode } : {}),
      payloadJson,
      updatedAt: asString(h.updatedAt ?? h.write_date ?? h.exported_at, ''),
    };
  });

  const prospections: KamProspection[] = asArray(r.prospections).map((item, idx) => {
    const p = asRecord(item);
    const srcRaw = asString(p.source, 'manual').toLowerCase();
    const source: KamProspection['source'] = srcRaw === 'abc_mirror' ? 'abc_mirror' : 'manual';
    const outRaw = asString(p.outcome ?? p.action_type, 'open').toLowerCase();
    const outcome: KamProspection['outcome'] =
      outRaw === 'open' || outRaw === 'meeting_booked' || outRaw === 'qualified' || outRaw === 'closed'
        ? outRaw
        : 'open';
    return {
      id: asString(p.id ?? p.legacy_uuid, `pr-${idx + 1}`),
      accountName: asString(
        p.accountName ?? p.account_name,
        many2oneName(p.partner_id, 'Account'),
      ),
      source,
      contactName: asString(p.contactName ?? p.contact_name, 'Contact'),
      topic: asString(p.topic ?? p.notes, 'Prospection touchpoint'),
      outcome,
      loggedAt: asString(p.loggedAt ?? p.occurred_at, ''),
    };
  });

  return { accounts, initiatives, drafts, handoffs, prospections };
}

export function normalizeSerumControlPlane(raw: unknown): SerumControlPlaneData {
  const r = asRecord(raw);
  const envRaw = asString(r.activeEnvironment ?? r.active_environment, 'production').toLowerCase();
  const activeEnvironment: SerumControlPlaneData['activeEnvironment'] =
    envRaw === 'dev' || envRaw === 'staging' || envRaw === 'production' ? envRaw : 'production';

  const versions: SerumConfigVersion[] = asArray(r.versions).map((item, idx) => {
    const v = asRecord(item);
    const surfRaw = asString(v.surface ?? v.config_key, 'agents') as SerumSurfaceKey;
    const surface: SerumSurfaceKey = VALID_SERUM_SURFACES.has(surfRaw) ? surfRaw : 'agents';
    const vEnvRaw = asString(v.environment, activeEnvironment).toLowerCase();
    const environment: SerumConfigVersion['environment'] =
      vEnvRaw === 'dev' || vEnvRaw === 'staging' || vEnvRaw === 'production'
        ? vEnvRaw
        : activeEnvironment;
    const stRaw = asString(v.status, 'draft').toLowerCase();
    const status: SerumConfigVersion['status'] =
      stRaw === 'draft' ||
      stRaw === 'validated' ||
      stRaw === 'approved' ||
      stRaw === 'published' ||
      stRaw === 'rolled_back'
        ? stRaw
        : 'draft';
    return {
      id: asString(v.id ?? v.legacy_uuid, `sv-${idx + 1}`),
      surface,
      environment,
      version: asNumber(v.version ?? v.version_number, 1),
      status,
      updatedBy: asString(v.updatedBy ?? v.updated_by, many2oneName(v.write_uid, 'System')),
      updatedAt: asString(v.updatedAt ?? v.write_date, ''),
      summary: asString(v.summary ?? v.change_reason ?? v.policy_name, `${surface} policy`),
      configJson: parseJsonSafe<Record<string, unknown>>(v.configJson ?? v.config_json, {}),
    };
  });

  const invocations: AiInvocationRecord[] = asArray(r.invocations).map((item, idx) => {
    const inv = asRecord(item);
    const tokensUsed = asNumber(
      inv.tokensUsed ?? inv.tokens_used,
      asNumber(inv.tokens_in, 0) + asNumber(inv.tokens_out, 0),
    );
    return {
      id: asString(inv.id ?? inv.legacy_uuid, `inv-${idx + 1}`),
      occurredAt: asString(inv.occurredAt ?? inv.create_date, ''),
      provider: asString(inv.provider, 'unknown'),
      model: asString(inv.model ?? inv.model_name, 'unknown'),
      agentKey: asString(inv.agentKey ?? inv.agent_key, 'polo-ai'),
      promptSha256: asString(inv.promptSha256 ?? inv.prompt_sha256, ''),
      responseSha256: asString(inv.responseSha256 ?? inv.response_sha256, ''),
      scrubbedSnippet: asString(
        inv.scrubbedSnippet ?? inv.scrubbed_snippet,
        'EU AI Act Art. 50 redacted invocation record',
      ),
      tokensUsed,
      costMicros: asMicrosString(inv.costMicros ?? inv.cost_micros, '0'),
      euAiActDisclosed: Boolean(inv.euAiActDisclosed ?? inv.eu_ai_act_disclosed ?? true),
    };
  });

  const mcpTools: McpToolEntry[] = asArray(r.mcpTools ?? r.mcp_tools).map((item) => {
    const t = asRecord(item);
    const scopeRaw = asString(t.scope, 'read').toLowerCase();
    const scope: McpToolEntry['scope'] =
      scopeRaw === 'read' || scopeRaw === 'write' || scopeRaw === 'kam' ? scopeRaw : 'read';
    const groupRaw = asString(t.group, 'Core & Presales');
    const group: McpToolEntry['group'] =
      groupRaw === 'Core & Presales' || groupRaw === 'CRM Actions' || groupRaw === 'KAM Suite'
        ? groupRaw
        : 'Core & Presales';
    const name = asString(t.name, 'unknown.tool');
    return {
      name,
      scope,
      group,
      description: asString(t.description, `Governed MCP tool (${scope} scope)`),
      serumEnabled: Boolean(t.serumEnabled ?? t.serum_enabled ?? true),
    };
  });

  const nowMs = Date.now();
  const connectors: ConnectorStatus[] = asArray(r.connectors).map((item, idx) => {
    const c = asRecord(item);
    const lastPassingTestAt = asString(c.lastPassingTestAt ?? c.tested_at, '');
    let within30Days = Boolean(c.within30Days ?? c.within_30_days);
    if (c.within30Days === undefined && c.within_30_days === undefined) {
      const passed = c.passed !== undefined ? Boolean(c.passed) : c.status === 'connected';
      const ts = lastPassingTestAt ? Date.parse(lastPassingTestAt) : NaN;
      within30Days = passed && (Number.isNaN(ts) || nowMs - ts <= 30 * 86_400_000);
    }
    const statusRaw = asString(
      c.status,
      c.passed === false ? 'warning' : within30Days ? 'connected' : 'warning',
    );
    const status: ConnectorStatus['status'] =
      statusRaw === 'connected' || statusRaw === 'warning' || statusRaw === 'disconnected'
        ? statusRaw
        : 'warning';
    const catRaw = asString(c.category, 'AI & RAG');
    const category: ConnectorStatus['category'] =
      catRaw === 'Mail & Calendar' ||
      catRaw === 'Comms' ||
      catRaw === 'AI & RAG' ||
      catRaw === 'Enrichment' ||
      catRaw === 'E-Sign'
        ? catRaw
        : 'AI & RAG';
    return {
      id: asString(c.id ?? c.legacy_uuid, `con-${idx + 1}`),
      name: asString(c.name ?? c.connector_key, 'Connector'),
      category,
      status,
      lastPassingTestAt: lastPassingTestAt || 'Pending test',
      within30Days,
    };
  });

  return {
    activeEnvironment,
    versions,
    invocations,
    mcpTools,
    connectors,
  };
}

function normalizePosture(raw: unknown): SystemPosture {
  const r = asRecord(raw);
  const odoo = asRecord(r.odoo);
  const modeRaw = asString(r.deploymentMode ?? r.deployment_mode ?? odoo.deployment_mode, 'saas_pooled');
  const deploymentMode: DeploymentMode =
    modeRaw === 'onprem_airgapped' || modeRaw === 'saas_silo' || modeRaw === 'saas_pooled'
      ? modeRaw
      : 'saas_pooled';
  const rlsEnforced = Boolean(r.rlsEnforced ?? r.rls_enforced ?? odoo.rls_enforced ?? true);
  const externalEgressBlocked = Boolean(
    r.externalEgressBlocked ??
      r.external_egress_blocked ??
      r.airgapEgressLocked ??
      r.airgap_egress_locked ??
      deploymentMode === 'onprem_airgapped',
  );
  const currentUserId = asOptionalNumber(r.currentUserId ?? r.current_user_id);
  const roles = Array.isArray(r.roles) ? r.roles.map(String) : undefined;
  const isAdmin =
    typeof r.isAdmin === 'boolean'
      ? r.isAdmin
      : typeof r.is_admin === 'boolean'
        ? r.is_admin
        : roles
          ? roles.some((role) => role.toLowerCase() === 'admin')
          : undefined;

  return {
    deploymentMode,
    rlsEnforced,
    isolationTier: asString(
      r.isolationTier ?? r.isolation_tier,
      deploymentMode === 'onprem_airgapped'
        ? 'Air-Gapped Sovereign'
        : deploymentMode === 'saas_silo'
          ? 'Dedicated Database'
          : 'Row-Level Security Enforced',
    ),
    externalEgressBlocked,
    encryptionVersion: asString(
      r.encryptionVersion ?? r.encryption_version ?? r.encryptionEnvelope,
      'enc:v2',
    ),
    tenantName: asOptionalString(r.tenantName ?? r.tenant_name ?? r.company_name),
    currentUserId,
    currentUserName: asOptionalString(r.currentUserName ?? r.current_user_name),
    ...(isAdmin !== undefined ? { isAdmin } : {}),
    ...(roles !== undefined ? { roles } : {}),
    ...(r.dualControlRequired !== undefined || r.dual_control_required !== undefined || odoo.require_dual_control !== undefined
      ? {
          dualControlRequired: Boolean(
            r.dualControlRequired ?? r.dual_control_required ?? odoo.require_dual_control,
          ),
        }
      : {}),
    ...(asOptionalString(r.activeTenantKeyKid ?? odoo.active_tenant_key_kid) !== undefined
      ? { activeTenantKeyKid: asOptionalString(r.activeTenantKeyKid ?? odoo.active_tenant_key_kid) }
      : {}),
    ...(asOptionalString(r.activeTenantKeyProvider ?? odoo.active_tenant_key_provider) !== undefined
      ? {
          activeTenantKeyProvider: asOptionalString(
            r.activeTenantKeyProvider ?? odoo.active_tenant_key_provider,
          ),
        }
      : {}),
    ...(asOptionalNumber(r.auditChainHeadSeq ?? odoo.audit_chain_head_seq) !== undefined
      ? { auditChainHeadSeq: asOptionalNumber(r.auditChainHeadSeq ?? odoo.audit_chain_head_seq) }
      : {}),
    ...(asOptionalString(r.auditChainHeadHash ?? odoo.audit_chain_head_hash) !== undefined
      ? {
          auditChainHeadHash: asOptionalString(r.auditChainHeadHash ?? odoo.audit_chain_head_hash),
        }
      : {}),
  };
}

export function normalizeApproval(raw: unknown): ApprovalRequestItem {
  const r = asRecord(raw);
  const actionType = asString(r.actionType ?? r.action_type, 'regulated.action');
  const targetModel = asOptionalString(r.targetModel ?? r.target_model);
  const makerUserId = asNumber(r.makerUserId ?? r.maker_user_id, 0);
  const checkerRaw = r.checkerUserId ?? r.checker_user_id;
  const checkerUserId =
    checkerRaw !== undefined && checkerRaw !== null && checkerRaw !== false
      ? asOptionalNumber(checkerRaw)
      : undefined;
  const payloadPreview =
    (r.payloadPreview ?? r.payload_preview ?? r.payload) &&
    typeof (r.payloadPreview ?? r.payload_preview ?? r.payload) === 'object'
      ? ((r.payloadPreview ?? r.payload_preview ?? r.payload) as Record<string, unknown>)
      : typeof r.payload_json === 'string' && r.payload_json.trim()
        ? parseJsonSafe<Record<string, unknown> | undefined>(r.payload_json, undefined)
        : undefined;

  return {
    id: asString(r.id ?? r.legacy_uuid, ''),
    actionType,
    status: asString(r.status, 'pending') as ApprovalRequestItem['status'],
    summary: asString(
      r.summary,
      targetModel ? `${actionType} · ${targetModel}` : actionType || 'Pending Approval',
    ),
    reason: asString(r.reason, ''),
    makerUserId,
    makerName: asString(
      r.makerName ?? r.maker_name,
      `User #${makerUserId || '?'}`,
    ),
    ...(checkerUserId !== undefined ? { checkerUserId } : {}),
    ...(asOptionalString(r.checkerName ?? r.checker_name) !== undefined
      ? { checkerName: asOptionalString(r.checkerName ?? r.checker_name) }
      : {}),
    payloadSha256: asString(r.payloadSha256 ?? r.payload_sha256, ''),
    ...(payloadPreview !== undefined ? { payloadPreview } : {}),
    createdAt: asString(r.createdAt ?? r.created_at ?? r.create_date, new Date().toISOString()),
    ...(asOptionalString(r.expiresAt ?? r.expires_at) !== undefined
      ? { expiresAt: asOptionalString(r.expiresAt ?? r.expires_at) }
      : {}),
  };
}

/**
 * Parses approval collections returned by BOTH live Go Gateway (`{"data": [...]}` -> unwrapped array or object)
 * and `{"requests": [...]}` payloads.
 */
export function normalizeApprovalList(raw: unknown): ApprovalRequestItem[] {
  if (Array.isArray(raw)) {
    return raw.map(normalizeApproval);
  }
  const rec = asRecord(raw);
  const candidate = rec.requests ?? rec.data ?? rec.items;
  if (Array.isArray(candidate)) {
    return candidate.map(normalizeApproval);
  }
  return [];
}

function normalizeAuditChainResult(raw: unknown): AuditChainVerificationResult {
  const r = asRecord(raw);
  const brokenSeq = r.broken_at_seq;
  return {
    valid: Boolean(r.valid ?? r.ok ?? false),
    checkedCount: asNumber(r.checkedCount ?? r.checked_count ?? r.checked ?? r.verified_count, 0),
    headHash: asString(r.headHash ?? r.head_hash ?? r.root_hash, ''),
    verifiedAt: asString(r.verifiedAt ?? r.verified_at, new Date().toISOString()),
    brokenEntryUuid:
      asOptionalString(r.brokenEntryUuid ?? r.broken_entry_uuid) ??
      (brokenSeq !== null && brokenSeq !== undefined ? `seq #${String(brokenSeq)}` : undefined),
    detail: asOptionalString(r.detail ?? r.message),
  };
}

export function normalizeTenantKey(raw: unknown): TenantEncryptionKey {
  const r = asRecord(raw);
  const stRaw = asString(r.state ?? r.status, 'active').toLowerCase();
  const state: TenantEncryptionKey['state'] =
    stRaw === 'active' || stRaw === 'rotated' || stRaw === 'shredded' ? stRaw : 'active';
  const kekUri = asOptionalString(r.kekUri ?? r.kek_uri);
  const dekFingerprint = asOptionalString(r.dekFingerprint ?? r.dek_fingerprint);
  const createdAt = asOptionalString(r.createdAt ?? r.created_at ?? r.create_date);
  const rotatedAt = asOptionalString(r.rotatedAt ?? r.rotated_at);
  const shreddedAt = asOptionalString(r.shreddedAt ?? r.shredded_at);
  return {
    id: asString(r.id ?? r.legacy_uuid ?? r.kid, 'tk-1'),
    kid: asString(r.kid ?? r.key_id, 't1-v1'),
    keyVersion: asNumber(r.keyVersion ?? r.key_version ?? r.version, 1),
    kekProvider: asString(r.kekProvider ?? r.kek_provider, 'local_kek'),
    ...(kekUri !== undefined ? { kekUri } : {}),
    ...(dekFingerprint !== undefined ? { dekFingerprint } : {}),
    state,
    ...(createdAt !== undefined ? { createdAt } : {}),
    ...(rotatedAt !== undefined ? { rotatedAt } : {}),
    ...(shreddedAt !== undefined ? { shreddedAt } : {}),
  };
}

export function normalizeTenantKeys(raw: unknown): TenantEncryptionKey[] {
  if (Array.isArray(raw)) {
    return raw.map(normalizeTenantKey);
  }
  const rec = asRecord(raw);
  const list = rec.keys ?? rec.data ?? rec.items;
  if (Array.isArray(list)) {
    return list.map(normalizeTenantKey);
  }
  if (rec.kid || rec.key_id) {
    return [normalizeTenantKey(rec)];
  }
  return [];
}

export function normalizeSecurityPolicy(raw: unknown): SecurityPolicySummary {
  const r = asRecord(raw);
  const allowRaw =
    r.ipAllowlist ??
    r.ip_allowlist ??
    r.allowedCidrs ??
    r.allowed_cidrs ??
    parseJsonSafe<string[]>(r.ip_allowlist_json, []);
  const ipAllowlist = asArray(allowRaw)
    .map((entry) => asString(entry, '').trim())
    .filter(Boolean);
  const ipAllowlistCount = asNumber(
    r.ipAllowlistCount ?? r.ip_allowlist_count,
    ipAllowlist.length,
  );
  const scimProvisionedUsersCount = asOptionalNumber(
    r.scimProvisionedUsersCount ?? r.scim_provisioned_users_count,
  );
  const updatedAt = asOptionalString(r.updatedAt ?? r.updated_at ?? r.write_date);
  return {
    ipAllowlist,
    ipAllowlistCount,
    sessionIdleTimeoutMinutes: asNumber(
      r.sessionIdleTimeoutMinutes ??
        r.session_idle_timeout_minutes ??
        r.sessionIdleTimeoutMin ??
        r.idle_timeout_minutes,
      30,
    ),
    mfaStepUpRequired: Boolean(
      r.mfaStepUpRequired ??
        r.mfa_step_up_required ??
        r.requireMfaStepUp ??
        r.require_mfa_step_up ??
        false,
    ),
    scimEnabled: Boolean(
      r.scimEnabled ?? r.scim_enabled ?? r.scimProvisioningEnabled ?? r.scim_provisioning_enabled ?? false,
    ),
    ...(scimProvisionedUsersCount !== undefined ? { scimProvisionedUsersCount } : {}),
    ...(r.dualControlRequired !== undefined || r.dual_control_required !== undefined
      ? { dualControlRequired: Boolean(r.dualControlRequired ?? r.dual_control_required) }
      : {}),
    ...(updatedAt !== undefined ? { updatedAt } : {}),
  };
}

export function normalizeSiemSinks(raw: unknown): SiemSinkRecord[] {
  const list = Array.isArray(raw)
    ? raw
    : asArray(asRecord(raw).sinks ?? asRecord(raw).data ?? asRecord(raw).items);
  return list.map((item, idx) => {
    const s = asRecord(item);
    const enabled = Boolean(s.enabled ?? s.active ?? s.status !== 'disabled');
    const stRaw = asString(s.status, enabled ? 'active' : 'disabled').toLowerCase();
    const status: SiemSinkRecord['status'] =
      stRaw === 'active' || stRaw === 'degraded' || stRaw === 'disabled'
        ? stRaw
        : enabled
          ? 'active'
          : 'disabled';
    const lastDeliveredAt = asOptionalString(s.lastDeliveredAt ?? s.last_delivered_at);
    return {
      id: asString(s.id ?? s.legacy_uuid, `siem-${idx + 1}`),
      name: asString(s.name, `SIEM Sink #${idx + 1}`),
      sinkType: asString(s.sinkType ?? s.sink_type ?? s.type, 'webhook'),
      endpoint: asString(s.endpoint ?? s.targetUrl ?? s.target_url, ''),
      enabled,
      status,
      ...(lastDeliveredAt !== undefined ? { lastDeliveredAt } : {}),
    };
  });
}

async function computeSha256Hex(content: string): Promise<string> {
  if (typeof crypto !== 'undefined' && crypto.subtle && typeof TextEncoder !== 'undefined') {
    const bytes = new TextEncoder().encode(content);
    const digest = await crypto.subtle.digest('SHA-256', bytes);
    return Array.from(new Uint8Array(digest), (b) => b.toString(16).padStart(2, '0')).join('');
  }
  return '';
}

async function normalizeAuditEvidenceBundle(
  raw: unknown,
  headerDigest?: string | null,
): Promise<AuditEvidenceBundle> {
  const exportedAtDefault = new Date().toISOString();
  const dateStamp = exportedAtDefault.slice(0, 10);

  if (typeof raw === 'string') {
    const lines = raw
      .split(/\r?\n/)
      .map((l) => l.trim())
      .filter(Boolean);
    const entries = lines.map((line) => parseJsonSafe<unknown>(line, { raw: line }));
    const bundleSha256 = (headerDigest && headerDigest.trim()) || (await computeSha256Hex(raw));
    return {
      bundleId: `bnd-${Date.now()}`,
      exportedAt: exportedAtDefault,
      entryCount: entries.length,
      chainValid: true,
      headHash: '',
      headSeq: entries.length,
      bundleSha256,
      format: 'jsonl',
      filename: `polo-audit-evidence-${dateStamp}.jsonl`,
      entries,
      jsonl: raw,
      certificate: {
        algorithm: 'SHA-256-HASH-CHAIN-V1',
        chainValid: true,
        headHash: '',
        headSeq: entries.length,
        entryCount: entries.length,
        bundleSha256,
        exportedAt: exportedAtDefault,
      },
    };
  }

  const r = asRecord(raw);
  const cert = asRecord(r.certificate ?? r.chain_certificate ?? r.verification);
  const entries = asArray(r.entries ?? r.logs ?? r.events ?? r.records);
  const jsonl = asOptionalString(r.jsonl ?? r.ndjson);
  const exportedAt = asString(r.exportedAt ?? r.exported_at ?? cert.exportedAt ?? cert.exported_at, exportedAtDefault);
  const headHash = asString(r.headHash ?? r.head_hash ?? cert.headHash ?? cert.head_hash, '');
  const headSeq = asNumber(r.headSeq ?? r.head_seq ?? cert.headSeq ?? cert.head_seq, entries.length);
  const entryCount = asNumber(
    r.entryCount ?? r.entry_count ?? r.count ?? cert.entryCount ?? cert.entry_count,
    entries.length,
  );
  const chainValid = Boolean(
    r.chainValid ?? r.chain_valid ?? cert.chainValid ?? cert.chain_valid ?? r.valid ?? true,
  );
  let bundleSha256 = asString(
    r.bundleSha256 ??
      r.bundle_sha256 ??
      cert.bundleSha256 ??
      cert.bundle_sha256 ??
      r.digest ??
      headerDigest,
    '',
  );
  if (!bundleSha256) {
    const canonical = jsonl ?? JSON.stringify({ headHash, headSeq, entryCount, entries });
    bundleSha256 = await computeSha256Hex(canonical);
  }
  const format: 'json' | 'jsonl' =
    asString(r.format, jsonl ? 'jsonl' : 'json').toLowerCase() === 'jsonl' ? 'jsonl' : 'json';
  const signature = asOptionalString(r.signature ?? cert.signature);
  const companyId = asOptionalNumber(r.companyId ?? r.company_id);

  return {
    bundleId: asString(r.bundleId ?? r.bundle_id, `bnd-${dateStamp}`),
    exportedAt,
    ...(companyId !== undefined ? { companyId } : {}),
    entryCount,
    chainValid,
    headHash,
    headSeq,
    bundleSha256,
    format,
    filename: asString(
      r.filename,
      `polo-audit-evidence-${exportedAt.slice(0, 10) || dateStamp}.${format}`,
    ),
    entries,
    ...(jsonl !== undefined ? { jsonl } : {}),
    certificate: {
      algorithm: asString(cert.algorithm, 'SHA-256-HASH-CHAIN-V1'),
      chainValid,
      headHash,
      headSeq,
      entryCount,
      bundleSha256,
      exportedAt,
      ...(signature !== undefined ? { signature } : {}),
    },
  };
}

export interface RealtimeMessage {
  type: 'presence' | 'lock' | 'notification' | 'rfp_event' | 'heartbeat';
  channel?: string;
  payload?: Record<string, unknown>;
}

/**
 * Connect to canonical `/api/realtime` WebSocket.
 * Automatically closes cleanly on unmount and never throws uncaught errors in headless tests.
 */
export function connectRealtimeSocket(
  onMessage: (msg: RealtimeMessage) => void,
  onStatusChange: (status: 'connecting' | 'connected' | 'offline') => void,
): () => void {
  if (isOfflinePreviewEnabled() || typeof window === 'undefined' || typeof WebSocket === 'undefined') {
    onStatusChange('offline');
    return () => {};
  }

  let closed = false;
  let socket: WebSocket | null = null;
  let retryTimer: number | null = null;
  let attempt = 0;

  const connect = () => {
    if (closed) return;
    onStatusChange('connecting');
    const protocol = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
    const wsUrl = `${protocol}//${window.location.host}/api/realtime`;
    try {
      socket = new WebSocket(wsUrl);
      socket.onopen = () => {
        attempt = 0;
        onStatusChange('connected');
      };
      socket.onmessage = (event) => {
        try {
          const parsed = JSON.parse(String(event.data)) as RealtimeMessage;
          onMessage(parsed);
        } catch {
          // Ignore non-JSON frames
        }
      };
      socket.onerror = () => {
        onStatusChange('offline');
      };
      socket.onclose = () => {
        if (closed) return;
        onStatusChange('offline');
        attempt += 1;
        const delayMs = Math.min(30_000, 1000 * 2 ** Math.min(attempt, 5));
        retryTimer = window.setTimeout(connect, delayMs);
      };
    } catch {
      onStatusChange('offline');
    }
  };

  connect();

  return () => {
    closed = true;
    if (retryTimer !== null) window.clearTimeout(retryTimer);
    if (socket) socket.close();
  };
}

export interface RfpSseEvent {
  stageKey: string;
  status: 'running' | 'completed' | 'awaiting_approval' | 'failed';
  message: string;
  timestamp: string;
  phase?: string;
  progressPct?: number;
  terminal?: boolean;
}

/**
 * Subscribe to live 10-stage RFP pipeline SSE stream:
 * `/api/v1/bid-workspaces/:workspaceId/rfp/:orchestrationId/stream`
 */
export function subscribeRfpStream(
  workspaceId: string,
  orchestrationId: string,
  onEvent: (event: RfpSseEvent) => void,
  onStatus: (status: 'streaming' | 'preview' | 'disconnected') => void,
): () => void {
  if (isOfflinePreviewEnabled() || typeof EventSource === 'undefined') {
    onStatus(isOfflinePreviewEnabled() ? 'preview' : 'disconnected');
    return () => {};
  }

  const url = `${API_BASE_URL}/bid-workspaces/${encodeURIComponent(workspaceId)}/rfp/${encodeURIComponent(orchestrationId)}/stream`;
  const source = new EventSource(url, { withCredentials: true });
  const handleFrame = (ev: Event) => {
    const msg = ev as MessageEvent<unknown>;
    try {
      const parsed = JSON.parse(String(msg.data)) as Partial<RfpSseEvent> & { phase?: string };
      const stageKey = parsed.stageKey ?? parsed.phase ?? '';
      onEvent({
        stageKey,
        status: (parsed.status ?? 'running') as RfpSseEvent['status'],
        message: parsed.message ?? '',
        timestamp: parsed.timestamp ?? new Date().toISOString(),
        ...(parsed.phase !== undefined ? { phase: parsed.phase } : {}),
        ...(parsed.progressPct !== undefined ? { progressPct: parsed.progressPct } : {}),
        ...(parsed.terminal !== undefined ? { terminal: parsed.terminal } : {}),
      });
    } catch {
      // Heartbeat or comment frame
    }
  };

  source.onopen = () => onStatus('streaming');
  source.addEventListener('rfp_status', handleFrame);
  source.onmessage = handleFrame;
  source.onerror = () => {
    onStatus('disconnected');
  };

  return () => {
    source.removeEventListener('rfp_status', handleFrame);
    source.onmessage = null;
    source.close();
  };
}

/* Domain-typed API surface matching /api/v1/* */
export const poloApi = {
  getDashboard: async (signal?: AbortSignal): Promise<DashboardSummary> => {
    const raw = await apiRequest<unknown>('/dashboard/executive', { signal }, () => PREVIEW_DASHBOARD);
    return normalizeDashboardSummary(raw);
  },

  getAccounts: async (signal?: AbortSignal): Promise<Account360[]> => {
    const raw = await apiRequest<unknown>('/accounts', { signal }, () => PREVIEW_ACCOUNTS);
    return normalizeAccounts(raw);
  },

  pinAccountOverride: (accountId: string, fieldKey: string, value: string) =>
    apiRequest<{ ok: boolean }>(
      `/accounts/${encodeURIComponent(accountId)}/overrides`,
      { method: 'POST', body: { fieldKey, value } },
      () => ({ ok: true }),
    ),

  getOpportunities: async (signal?: AbortSignal): Promise<OpportunityRecord[]> => {
    const raw = await apiRequest<unknown>('/opportunities', { signal }, () => PREVIEW_OPPORTUNITIES);
    return normalizeOpportunities(raw);
  },

  transitionOpportunityStage: (opportunityId: string, stageKey: StageKey) =>
    apiRequest<{ id: string; stageKey: StageKey }>(
      `/opportunities/${encodeURIComponent(opportunityId)}/stage`,
      { method: 'PATCH', body: { stageKey, stage: stageKey } },
      () => ({ id: opportunityId, stageKey }),
    ),

  getBidScore: async (opportunityId: string, signal?: AbortSignal): Promise<BidScoreRecord> => {
    const raw = await apiRequest<unknown>(
      `/opportunities/${encodeURIComponent(opportunityId)}/bid-score`,
      { signal },
      () => PREVIEW_BID_SCORE,
    );
    return normalizeBidScore(raw, opportunityId);
  },

  saveBidScore: (
    opportunityId: string,
    payload: { ratings: Record<string, number>; finalDecision: string; overrideRationale: string },
  ) =>
    apiRequest<{ ok: boolean; version: number }>(
      `/opportunities/${encodeURIComponent(opportunityId)}/bid-score`,
      { method: 'POST', body: payload },
      () => ({ ok: true, version: PREVIEW_BID_SCORE.version + 1 }),
    ),

  getRfpWorkspace: async (workspaceId: string, signal?: AbortSignal): Promise<RfpWorkspace> => {
    const raw = await apiRequest<unknown>(
      `/bid-workspaces/${encodeURIComponent(workspaceId)}`,
      { signal },
      () => PREVIEW_RFP_WORKSPACE,
    );
    return normalizeRfpWorkspace(raw, workspaceId);
  },

  decideBidFact: (
    factId: string,
    decision: 'accept' | 'dismiss',
    reason?: string,
    opts?: { keepalive?: boolean; idempotencyKey?: string },
  ) =>
    apiRequest<{ id: string; status: 'APPLIED' | 'DISMISSED' }>(
      `/bid-facts/${encodeURIComponent(factId)}/${decision}`,
      {
        method: 'POST',
        body: { reason, decision },
        keepalive: opts?.keepalive,
        idempotencyKey: opts?.idempotencyKey,
      },
      () => ({ id: factId, status: decision === 'accept' ? 'APPLIED' : 'DISMISSED' }),
    ),

  updateReviewIssue: (workspaceId: string, issueId: string, resolved: boolean) =>
    apiRequest<{ id: string; resolved: boolean }>(
      `/bid-workspaces/${encodeURIComponent(workspaceId)}/review-issues/${encodeURIComponent(issueId)}`,
      { method: 'PATCH', body: { resolved } },
      () => ({ id: issueId, resolved }),
    ),

  approveRfpGate: (workspaceId: string, gate: 'approve-drafting' | 'rfp-approve') =>
    apiRequest<{ ok: boolean; gate: string }>(
      `/bid-workspaces/${encodeURIComponent(workspaceId)}/gates/${gate}`,
      { method: 'POST', body: { approval_confirmed: true } },
      () => ({ ok: true, gate }),
    ),

  getKamWorkspace: async (signal?: AbortSignal): Promise<KamWorkspaceData> => {
    const raw = await apiRequest<unknown>('/kam/workspace', { signal }, () => PREVIEW_KAM);
    return normalizeKamWorkspace(raw);
  },

  transitionKamInitiative: (initiativeId: string, stage: KamInitiativeStage) =>
    apiRequest<{ id: string; stage: KamInitiativeStage }>(
      `/kam/initiatives/${encodeURIComponent(initiativeId)}/stage`,
      { method: 'PATCH', body: { stage } },
      () => ({ id: initiativeId, stage }),
    ),

  decideKamDraft: (draftId: string, action: 'approve' | 'reject') =>
    apiRequest<{ id: string; status: 'approved' | 'rejected' }>(
      `/kam/drafts/${encodeURIComponent(draftId)}/${action}`,
      { method: 'POST', body: {} },
      () => ({ id: draftId, status: action === 'approve' ? 'approved' : 'rejected' }),
    ),

  confirmKamHandoff: (handoffId: string, abcReferenceCode: string) =>
    apiRequest<{ id: string; status: 'confirmed'; abcReferenceCode: string }>(
      `/kam/handoffs/${encodeURIComponent(handoffId)}/confirm`,
      { method: 'POST', body: { abcReferenceCode } },
      () => ({ id: handoffId, status: 'confirmed', abcReferenceCode }),
    ),

  getSerumControlPlane: async (signal?: AbortSignal): Promise<SerumControlPlaneData> => {
    const raw = await apiRequest<unknown>('/serum/control-plane', { signal }, () => PREVIEW_SERUM);
    return normalizeSerumControlPlane(raw);
  },

  transitionSerumVersion: (
    versionId: string,
    action: 'validate' | 'approve' | 'publish' | 'rollback',
    reason?: string,
  ) =>
    apiRequest<{ id: string; action: string }>(
      `/serum/versions/${encodeURIComponent(versionId)}/${action}`,
      { method: 'POST', body: reason ? { reason } : {} },
      () => ({ id: versionId, action }),
    ),

  triggerGdprAction: (kind: 'erase' | 'export', payload: { email?: string; reason?: string }) =>
    apiRequest<{ jobId: string; status: string }>(
      `/admin/gdpr/${kind}`,
      { method: 'POST', body: payload },
      () => ({ jobId: `gdpr-${kind}-${Date.now()}`, status: 'queued' }),
    ),

  /* Enterprise Bank Governance Endpoints */
  getSystemPosture: async (signal?: AbortSignal): Promise<SystemPosture> => {
    const raw = await apiRequest<unknown>('/system/posture', { signal }, () => PREVIEW_SYSTEM_POSTURE);
    return normalizePosture(raw);
  },

  getApprovalRequests: async (signal?: AbortSignal): Promise<ApprovalRequestItem[]> => {
    const raw = await apiRequest<unknown>('/approvals', { signal }, () => PREVIEW_APPROVALS);
    return normalizeApprovalList(raw);
  },

  submitApprovalRequest: async (payload: {
    actionType: string;
    summary: string;
    reason: string;
    targetId?: string;
    payload?: Record<string, unknown>;
  }): Promise<ApprovalRequestItem> => {
    const raw = await apiRequest<unknown>(
      '/approvals',
      { method: 'POST', body: payload },
      () => ({
        id: `apr-${Date.now().toString().slice(-4)}`,
        actionType: payload.actionType,
        status: 'pending',
        summary: payload.summary,
        reason: payload.reason,
        makerUserId: PREVIEW_SYSTEM_POSTURE.currentUserId,
        makerName: PREVIEW_SYSTEM_POSTURE.currentUserName,
        payloadSha256: 'a8d42c19e0f5b1184c9d7e0213ab6c4f',
        payloadPreview: payload.payload,
        createdAt: new Date().toISOString(),
      }),
    );
    return normalizeApproval(raw);
  },

  decideApprovalRequest: (
    requestId: string,
    decision: 'approve' | 'reject',
    payload: { reason?: string; expectedPayloadSha256?: string },
  ) =>
    apiRequest<{ id: string; status: 'approved' | 'rejected' | 'executed' }>(
      `/approvals/${encodeURIComponent(requestId)}/${decision}`,
      { method: 'POST', body: payload },
      () => ({ id: requestId, status: decision === 'approve' ? 'approved' : 'rejected' }),
    ),

  verifyAuditChain: async (): Promise<AuditChainVerificationResult> => {
    const raw = await apiRequest<unknown>(
      '/audit-logs/verify-chain',
      { method: 'POST', body: {} },
      () => PREVIEW_AUDIT_CHAIN_RESULT,
    );
    return normalizeAuditChainResult(raw);
  },

  exportAuditBundle: async (signal?: AbortSignal): Promise<AuditEvidenceBundle> => {
    if (signal?.aborted) {
      throw new DOMException('The operation was aborted.', 'AbortError');
    }
    if (isOfflinePreviewEnabled()) {
      return PREVIEW_AUDIT_BUNDLE;
    }

    const url = `${API_BASE_URL}/audit-logs/export-bundle`;
    try {
      const response = await fetch(url, {
        method: 'GET',
        headers: { Accept: 'application/json, application/x-ndjson, text/plain' },
        credentials: 'include',
        signal,
      });

      if (!response.ok) {
        let errorPayload: { error?: string; message?: string; code?: string } | undefined;
        try {
          errorPayload = (await response.json()) as { error?: string; message?: string; code?: string };
        } catch {
          // Non-JSON error response
        }
        throw new ApiError(
          errorPayload?.message || errorPayload?.error || `HTTP ${response.status} ${response.statusText}`,
          response.status,
          errorPayload?.code,
          errorPayload,
        );
      }

      const contentType = (response.headers.get('Content-Type') || '').toLowerCase();
      const headerDigest =
        response.headers.get('X-Bundle-Sha256') ?? response.headers.get('X-Audit-Bundle-Sha256');
      if (contentType.includes('ndjson') || contentType.includes('text/plain')) {
        const text = await response.text();
        return normalizeAuditEvidenceBundle(text, headerDigest);
      }
      const parsed = unwrapEnvelope<unknown>(await response.json());
      return normalizeAuditEvidenceBundle(parsed, headerDigest);
    } catch (err) {
      if (err instanceof DOMException && err.name === 'AbortError') {
        throw err;
      }
      if (err instanceof ApiError) {
        throw err;
      }
      throw new ApiError(
        err instanceof Error ? err.message : 'Unable to export signed audit evidence bundle',
        0,
        'NETWORK_ERROR',
      );
    }
  },

  getTenantKeys: async (signal?: AbortSignal): Promise<TenantEncryptionKey[]> => {
    const raw = await apiRequest<unknown>('/tenant-keys', { signal }, () => PREVIEW_TENANT_KEYS);
    return normalizeTenantKeys(raw);
  },

  rotateTenantKey: async (payload?: {
    kekProvider?: string;
    kekUri?: string;
    reason?: string;
  }): Promise<TenantEncryptionKey> => {
    const raw = await apiRequest<unknown>(
      '/tenant-keys/rotate',
      { method: 'POST', body: payload ?? {} },
      () => ({
        id: `tk-${PREVIEW_TENANT_KEYS[0].keyVersion + 1}`,
        kid: `t1-v${PREVIEW_TENANT_KEYS[0].keyVersion + 1}`,
        keyVersion: PREVIEW_TENANT_KEYS[0].keyVersion + 1,
        kekProvider: payload?.kekProvider ?? PREVIEW_TENANT_KEYS[0].kekProvider,
        kekUri: payload?.kekUri ?? PREVIEW_TENANT_KEYS[0].kekUri,
        dekFingerprint: '9e21f4c70a8d55b3',
        state: 'active' as const,
        createdAt: new Date().toISOString(),
      }),
    );
    const rec = asRecord(raw);
    return normalizeTenantKey(rec.key ?? rec);
  },

  getSecurityPolicy: async (signal?: AbortSignal): Promise<SecurityPolicySummary> => {
    const raw = await apiRequest<unknown>(
      '/security/policy',
      { signal },
      () => PREVIEW_SECURITY_POLICY,
    );
    return normalizeSecurityPolicy(raw);
  },

  getSiemSinks: async (signal?: AbortSignal): Promise<SiemSinkRecord[]> => {
    const raw = await apiRequest<unknown>('/siem/sinks', { signal }, () => PREVIEW_SIEM_SINKS);
    return normalizeSiemSinks(raw);
  },

  getPublicBookingPage: (slug: string, signal?: AbortSignal) =>
    apiRequest<PublicBookingPageData>(
      `/book/${encodeURIComponent(slug)}`,
      { signal },
      () => ({ ...PREVIEW_BOOKING, slug }),
    ),

  submitPublicBooking: (
    slug: string,
    payload: { slotId: string; attendeeName: string; attendeeEmail: string; notes: string },
  ) =>
    apiRequest<{ bookingId: string; confirmed: boolean }>(
      `/book/${encodeURIComponent(slug)}`,
      { method: 'POST', body: payload },
      () => ({ bookingId: `BK-${Date.now().toString().slice(-5)}`, confirmed: true }),
    ),

  getPublicSignatureEnvelope: (token: string, signal?: AbortSignal) =>
    apiRequest<PublicSignatureEnvelope>(
      `/sign/${encodeURIComponent(token)}`,
      { signal },
      () => ({ ...PREVIEW_SIGNATURE, token }),
    ),

  submitPublicSignature: (
    token: string,
    payload: { typedName: string; consentAccepted: boolean; signatureDataUrl: string },
  ) =>
    apiRequest<{ signedAt: string; status: 'signed' }>(
      `/sign/${encodeURIComponent(token)}`,
      { method: 'POST', body: payload },
      () => ({ signedAt: new Date().toISOString(), status: 'signed' }),
    ),
};

/* ─── Stale-While-Revalidate (SWR) Cache, AbortSignal & Intent Prefetch ─── */
const DEFAULT_STALE_TIME_MS = 30_000;
const swrCache = new Map<string, { data: unknown; updatedAt: number }>();
const swrInFlight = new Map<string, Promise<unknown>>();
const swrListeners = new Map<string, Set<() => void>>();

export function getCachedQuery<T>(key: string): { data: T; updatedAt: number } | undefined {
  return swrCache.get(key) as { data: T; updatedAt: number } | undefined;
}

export function setCachedQuery<T>(key: string, data: T): void {
  swrCache.set(key, { data, updatedAt: Date.now() });
}

export function clearQueryCache(): void {
  swrCache.clear();
  swrInFlight.clear();
}

export function invalidateQueryCache(prefix?: string): void {
  for (const key of Array.from(swrCache.keys())) {
    if (!prefix || key.startsWith(prefix)) {
      const entry = swrCache.get(key);
      if (entry) {
        swrCache.set(key, { ...entry, updatedAt: 0 });
      }
      const subs = swrListeners.get(key);
      if (subs) {
        for (const fn of subs) fn();
      }
    }
  }
}

export function dispatchRealtimeInvalidation(msg: RealtimeMessage): void {
  if (msg.type === 'heartbeat') return;
  const channel = (msg.channel || '').toLowerCase();
  if (msg.type === 'rfp_event' || channel.includes('rfp')) {
    invalidateQueryCache('rfp:');
    invalidateQueryCache('dashboard');
  } else if (channel.includes('serum') || channel.includes('approval')) {
    invalidateQueryCache('serum');
    invalidateQueryCache('approvals');
  } else if (channel.includes('kam')) {
    invalidateQueryCache('kam');
  } else if (channel.includes('account')) {
    invalidateQueryCache('accounts');
  } else {
    invalidateQueryCache('pipeline');
    invalidateQueryCache('dashboard');
  }
}

export function prefetchQuery<T>(
  key: string,
  fetcher: (signal?: AbortSignal) => Promise<T>,
  staleTimeMs = DEFAULT_STALE_TIME_MS,
): void {
  const cached = swrCache.get(key);
  if (cached && Date.now() - cached.updatedAt < staleTimeMs) return;
  if (swrInFlight.has(key)) return;
  const req = fetcher()
    .then((data) => {
      swrCache.set(key, { data, updatedAt: Date.now() });
      return data;
    })
    .catch(() => undefined)
    .finally(() => {
      swrInFlight.delete(key);
    });
  swrInFlight.set(key, req);
}

export function prefetchRoute(routePath: string): void {
  switch (routePath) {
    case '/':
      prefetchQuery('dashboard', (s) => poloApi.getDashboard(s));
      break;
    case '/accounts':
      prefetchQuery('accounts', (s) => poloApi.getAccounts(s));
      break;
    case '/pipeline':
      prefetchQuery('pipeline', (s) => poloApi.getOpportunities(s));
      break;
    case '/bid-matrix':
      prefetchQuery('bid-score:default', (s) => poloApi.getBidScore('default', s));
      break;
    case '/rfp':
      prefetchQuery('rfp:default', (s) => poloApi.getRfpWorkspace('default', s));
      break;
    case '/kam':
      prefetchQuery('kam', (s) => poloApi.getKamWorkspace(s));
      break;
    case '/serum':
      prefetchQuery('serum', (s) => poloApi.getSerumControlPlane(s));
      prefetchQuery('approvals', (s) => poloApi.getApprovalRequests(s));
      break;
    default:
      break;
  }
}

export function usePoloQuery<T>(
  key: string,
  fetcher: (signal: AbortSignal) => Promise<T>,
  options: { staleTimeMs?: number } = {},
) {
  const staleTimeMs = options.staleTimeMs ?? DEFAULT_STALE_TIME_MS;
  const initialEntry = getCachedQuery<T>(key);
  const [data, setDataState] = useState<T | null>(() => initialEntry?.data ?? null);
  const [loading, setLoading] = useState<boolean>(() => !initialEntry);
  const [refreshing, setRefreshing] = useState<boolean>(false);
  const [error, setError] = useState<string | null>(null);
  const fetcherRef = useRef(fetcher);
  fetcherRef.current = fetcher;

  const setData = useCallback(
    (updater: React.SetStateAction<T | null>) => {
      setDataState((prev) => {
        const next =
          typeof updater === 'function' ? (updater as (p: T | null) => T | null)(prev) : updater;
        if (next !== null) {
          setCachedQuery(key, next);
        }
        return next;
      });
    },
    [key],
  );

  const execute = useCallback(
    async (signal: AbortSignal, force = false) => {
      const cached = getCachedQuery<T>(key);
      if (cached) {
        setDataState(cached.data);
        setLoading(false);
        if (!force && Date.now() - cached.updatedAt < staleTimeMs) {
          return;
        }
        setRefreshing(true);
      } else {
        setLoading(true);
      }
      setError(null);
      try {
        const result = await fetcherRef.current(signal);
        if (signal.aborted) return;
        setCachedQuery(key, result);
        setDataState(result);
      } catch (err) {
        if (signal.aborted || (err instanceof DOMException && err.name === 'AbortError')) {
          return;
        }
        setError(err instanceof Error ? err.message : 'Unable to load workspace data');
      } finally {
        if (!signal.aborted) {
          setLoading(false);
          setRefreshing(false);
        }
      }
    },
    [key, staleTimeMs],
  );

  useEffect(() => {
    const controller = new AbortController();
    void execute(controller.signal, false);

    let set = swrListeners.get(key);
    if (!set) {
      set = new Set();
      swrListeners.set(key, set);
    }
    const onInvalidate = () => {
      const nextCtrl = new AbortController();
      void execute(nextCtrl.signal, true);
    };
    set.add(onInvalidate);

    return () => {
      controller.abort();
      set?.delete(onInvalidate);
    };
  }, [key, execute]);

  const reload = useCallback(() => {
    const controller = new AbortController();
    return execute(controller.signal, true);
  }, [execute]);

  return { data, setData, loading, refreshing, error, reload };
}

export function odooDeepLink(model?: string, resId?: number): string {
  if (!model) return ODOO_BASE_URL;
  if (resId) {
    return `${ODOO_BASE_URL}/${encodeURIComponent(model)}/${resId}`;
  }
  return `${ODOO_BASE_URL}/${encodeURIComponent(model)}`;
}
