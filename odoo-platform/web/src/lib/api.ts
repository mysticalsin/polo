import { useCallback, useEffect, useRef, useState } from 'react';
import {
  PREVIEW_ACCOUNTS,
  PREVIEW_APPROVALS,
  PREVIEW_AUDIT_CHAIN_RESULT,
  PREVIEW_BID_SCORE,
  PREVIEW_BOOKING,
  PREVIEW_DASHBOARD,
  PREVIEW_KAM,
  PREVIEW_OPPORTUNITIES,
  PREVIEW_RFP_WORKSPACE,
  PREVIEW_SERUM,
  PREVIEW_SIGNATURE,
  PREVIEW_SYSTEM_POSTURE,
} from './previewData';
import type {
  Account360,
  ApprovalRequestItem,
  AuditChainVerificationResult,
  BidScoreRecord,
  DashboardSummary,
  DeploymentMode,
  KamInitiativeStage,
  KamWorkspaceData,
  OpportunityRecord,
  PublicBookingPageData,
  PublicSignatureEnvelope,
  RfpWorkspace,
  SerumControlPlaneData,
  StageKey,
  SystemPosture,
} from './types';

export const API_BASE_URL = (import.meta.env.VITE_API_BASE_URL as string | undefined) || '/api/v1';
export const ODOO_BASE_URL = (import.meta.env.VITE_ODOO_URL as string | undefined) || '/odoo';

/**
 * Fallback preview dataset is strictly opt-in via VITE_OFFLINE_PREVIEW=true.
 * In production/default mode, network or HTTP errors surface explicitly to the UI.
 */
export function isOfflinePreviewEnabled(): boolean {
  return String(import.meta.env.VITE_OFFLINE_PREVIEW ?? '').toLowerCase() === 'true';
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
  offlineFallback?: () => T,
): Promise<T> {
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
        errorPayload?.error || errorPayload?.message || `HTTP ${response.status} ${response.statusText}`,
        response.status,
        errorPayload?.code,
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
    if (isOfflinePreviewEnabled() && offlineFallback) {
      return offlineFallback();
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

/* ─── Payload Normalizers (Snake/Camel Parity Across Gateway & Odoo) ─── */
function normalizePosture(raw: unknown): SystemPosture {
  const r = (raw && typeof raw === 'object' ? raw : {}) as Record<string, unknown>;
  const modeRaw = String(r.deploymentMode ?? r.deployment_mode ?? 'saas_pooled');
  const deploymentMode: DeploymentMode =
    modeRaw === 'onprem_airgapped' || modeRaw === 'saas_silo' || modeRaw === 'saas_pooled'
      ? modeRaw
      : 'saas_pooled';
  const rlsEnforced = Boolean(r.rlsEnforced ?? r.rls_enforced ?? true);
  const externalEgressBlocked = Boolean(
    r.externalEgressBlocked ?? r.external_egress_blocked ?? deploymentMode === 'onprem_airgapped',
  );
  return {
    deploymentMode,
    rlsEnforced,
    isolationTier: String(
      r.isolationTier ??
        r.isolation_tier ??
        (deploymentMode === 'onprem_airgapped'
          ? 'Air-Gapped Sovereign'
          : deploymentMode === 'saas_silo'
            ? 'Dedicated Database'
            : 'Row-Level Security Enforced'),
    ),
    externalEgressBlocked,
    encryptionVersion: String(r.encryptionVersion ?? r.encryption_version ?? 'enc:v2'),
    tenantName: (r.tenantName ?? r.tenant_name ?? r.company_name) as string | undefined,
    currentUserId:
      typeof (r.currentUserId ?? r.current_user_id) === 'number'
        ? Number(r.currentUserId ?? r.current_user_id)
        : undefined,
    currentUserName: (r.currentUserName ?? r.current_user_name) as string | undefined,
  };
}

function normalizeApproval(raw: unknown): ApprovalRequestItem {
  const r = (raw && typeof raw === 'object' ? raw : {}) as Record<string, unknown>;
  return {
    id: String(r.id ?? ''),
    actionType: String(r.actionType ?? r.action_type ?? 'regulated.action'),
    status: (r.status ?? 'pending') as ApprovalRequestItem['status'],
    summary: String(r.summary ?? r.actionType ?? r.action_type ?? 'Pending Approval'),
    reason: String(r.reason ?? ''),
    makerUserId: Number(r.makerUserId ?? r.maker_user_id ?? 0),
    makerName: String(r.makerName ?? r.maker_name ?? `User #${r.makerUserId ?? r.maker_user_id ?? '?'}`),
    checkerUserId:
      r.checkerUserId !== undefined || r.checker_user_id !== undefined
        ? Number(r.checkerUserId ?? r.checker_user_id)
        : undefined,
    checkerName: (r.checkerName ?? r.checker_name) as string | undefined,
    payloadSha256: String(r.payloadSha256 ?? r.payload_sha256 ?? ''),
    payloadPreview: (r.payloadPreview ?? r.payload_preview ?? r.payload) as
      | Record<string, unknown>
      | undefined,
    createdAt: String(r.createdAt ?? r.created_at ?? new Date().toISOString()),
    expiresAt: (r.expiresAt ?? r.expires_at) as string | undefined,
  };
}

function normalizeAuditChainResult(raw: unknown): AuditChainVerificationResult {
  const r = (raw && typeof raw === 'object' ? raw : {}) as Record<string, unknown>;
  const brokenSeq = r.broken_at_seq;
  return {
    valid: Boolean(r.valid ?? r.ok ?? false),
    checkedCount: Number(r.checkedCount ?? r.checked_count ?? r.checked ?? r.verified_count ?? 0),
    headHash: String(r.headHash ?? r.head_hash ?? r.root_hash ?? ''),
    verifiedAt: String(r.verifiedAt ?? r.verified_at ?? new Date().toISOString()),
    brokenEntryUuid: (r.brokenEntryUuid ??
      r.broken_entry_uuid ??
      (brokenSeq !== null && brokenSeq !== undefined ? `seq #${String(brokenSeq)}` : undefined)) as
      | string
      | undefined,
    detail: (r.detail ?? r.message) as string | undefined,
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
  getDashboard: (signal?: AbortSignal) =>
    apiRequest<DashboardSummary>('/dashboard/executive', { signal }, () => PREVIEW_DASHBOARD),

  getAccounts: (signal?: AbortSignal) =>
    apiRequest<Account360[]>('/accounts', { signal }, () => PREVIEW_ACCOUNTS),

  pinAccountOverride: (accountId: string, fieldKey: string, value: string) =>
    apiRequest<{ ok: boolean }>(
      `/accounts/${encodeURIComponent(accountId)}/overrides`,
      { method: 'POST', body: { fieldKey, value } },
      () => ({ ok: true }),
    ),

  getOpportunities: (signal?: AbortSignal) =>
    apiRequest<OpportunityRecord[]>('/opportunities', { signal }, () => PREVIEW_OPPORTUNITIES),

  transitionOpportunityStage: (opportunityId: string, stageKey: StageKey) =>
    apiRequest<{ id: string; stageKey: StageKey }>(
      `/opportunities/${encodeURIComponent(opportunityId)}/stage`,
      { method: 'PATCH', body: { stageKey, stage: stageKey } },
      () => ({ id: opportunityId, stageKey }),
    ),

  getBidScore: (opportunityId: string, signal?: AbortSignal) =>
    apiRequest<BidScoreRecord>(
      `/opportunities/${encodeURIComponent(opportunityId)}/bid-score`,
      { signal },
      () => PREVIEW_BID_SCORE,
    ),

  saveBidScore: (
    opportunityId: string,
    payload: { ratings: Record<string, number>; finalDecision: string; overrideRationale: string },
  ) =>
    apiRequest<{ ok: boolean; version: number }>(
      `/opportunities/${encodeURIComponent(opportunityId)}/bid-score`,
      { method: 'POST', body: payload },
      () => ({ ok: true, version: PREVIEW_BID_SCORE.version + 1 }),
    ),

  getRfpWorkspace: (workspaceId: string, signal?: AbortSignal) =>
    apiRequest<RfpWorkspace>(
      `/bid-workspaces/${encodeURIComponent(workspaceId)}`,
      { signal },
      () => PREVIEW_RFP_WORKSPACE,
    ),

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

  getKamWorkspace: (signal?: AbortSignal) =>
    apiRequest<KamWorkspaceData>('/kam/workspace', { signal }, () => PREVIEW_KAM),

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

  getSerumControlPlane: (signal?: AbortSignal) =>
    apiRequest<SerumControlPlaneData>('/serum/control-plane', { signal }, () => PREVIEW_SERUM),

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
    const list = Array.isArray(raw)
      ? raw
      : raw && typeof raw === 'object' && Array.isArray((raw as Record<string, unknown>).requests)
        ? ((raw as Record<string, unknown>).requests as unknown[])
        : [];
    return list.map(normalizeApproval);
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
      prefetchQuery('bid-score:opp-142', (s) => poloApi.getBidScore('opp-142', s));
      break;
    case '/rfp':
      prefetchQuery('rfp:ws-142', (s) => poloApi.getRfpWorkspace('ws-142', s));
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
