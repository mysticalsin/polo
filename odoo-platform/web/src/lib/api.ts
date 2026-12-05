import {
  PREVIEW_ACCOUNTS,
  PREVIEW_BID_SCORE,
  PREVIEW_BOOKING,
  PREVIEW_DASHBOARD,
  PREVIEW_KAM,
  PREVIEW_OPPORTUNITIES,
  PREVIEW_RFP_WORKSPACE,
  PREVIEW_SERUM,
  PREVIEW_SIGNATURE,
} from './previewData';
import type {
  Account360,
  BidScoreRecord,
  DashboardSummary,
  KamInitiativeStage,
  KamWorkspaceData,
  OpportunityRecord,
  PublicBookingPageData,
  PublicSignatureEnvelope,
  RfpWorkspace,
  SerumControlPlaneData,
  StageKey,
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
}

const MUTATING_METHODS = new Set(['POST', 'PUT', 'PATCH', 'DELETE']);

/**
 * Unwraps Go polo-gateway `{ data: T, ... }` response envelopes while passing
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
    const response = await fetch(url, {
      method,
      headers,
      credentials: 'include',
      body: options.body !== undefined ? JSON.stringify(options.body) : undefined,
      signal: options.signal,
    });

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
    if (isOfflinePreviewEnabled() && offlineFallback) {
      return offlineFallback();
    }
    if (err instanceof ApiError) {
      throw err;
    }
    throw new ApiError(
      err instanceof Error ? err.message : 'Unable to reach polo-gateway API',
      0,
      'NETWORK_ERROR',
    );
  }
}

export interface RealtimeMessage {
  type: 'presence' | 'lock' | 'notification' | 'rfp_event' | 'heartbeat';
  channel?: string;
  payload?: Record<string, unknown>;
}

/**
 * Connect to canonical `/api/realtime` WebSocket on polo-gateway.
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
 * Subscribe to live 10-stage RFP pipeline SSE stream on polo-gateway:
 * `/api/v1/bid-workspaces/:workspaceId/rfp/:orchestrationId/stream`
 *
 * Attaches both the named `rfp_status` SSE listener (Go polo-gateway's canonical
 * `event: rfp_status` frame) and default `onmessage` for unnamed frames.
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

/* Domain-typed API surface matching polo-gateway /api/v1/* */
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

  decideBidFact: (factId: string, decision: 'accept' | 'dismiss', reason?: string) =>
    apiRequest<{ id: string; status: 'APPLIED' | 'DISMISSED' }>(
      `/bid-facts/${encodeURIComponent(factId)}/${decision}`,
      { method: 'POST', body: { reason, decision } },
      () => ({ id: factId, status: decision === 'accept' ? 'APPLIED' : 'DISMISSED' }),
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
  ) =>
    apiRequest<{ id: string; action: string }>(
      `/serum/versions/${encodeURIComponent(versionId)}/${action}`,
      { method: 'POST', body: {} },
      () => ({ id: versionId, action }),
    ),

  triggerGdprAction: (kind: 'erase' | 'export', payload: { email?: string; reason?: string }) =>
    apiRequest<{ jobId: string; status: string }>(
      `/admin/gdpr/${kind}`,
      { method: 'POST', body: payload },
      () => ({ jobId: `gdpr-${kind}-${Date.now()}`, status: 'queued' }),
    ),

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

export function odooDeepLink(model?: string, resId?: number): string {
  if (!model) return ODOO_BASE_URL;
  if (resId) {
    return `${ODOO_BASE_URL}/${encodeURIComponent(model)}/${resId}`;
  }
  return `${ODOO_BASE_URL}/${encodeURIComponent(model)}`;
}
