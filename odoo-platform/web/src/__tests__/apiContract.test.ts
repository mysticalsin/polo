import { afterEach, describe, expect, it, vi } from 'vitest';
import {
  apiRequest,
  poloApi,
  subscribeRfpStream,
  unwrapEnvelope,
  type RfpSseEvent,
} from '../lib/api';
import {
  PREVIEW_ACCOUNTS,
  PREVIEW_BOOKING,
  PREVIEW_DASHBOARD,
  PREVIEW_KAM,
  PREVIEW_OPPORTUNITIES,
  PREVIEW_SERUM,
  PREVIEW_SIGNATURE,
} from '../lib/previewData';

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json' },
  });
}

describe('Go polo-gateway contract alignment (envelopes, named SSE, routes & payloads)', () => {
  afterEach(() => {
    vi.restoreAllMocks();
    vi.unstubAllGlobals();
  });

  describe('unwrapEnvelope<T>', () => {
    it('unwraps {"data": [...]} and {"data": [...], "count": N} list envelopes', () => {
      const items = [{ id: 'acc-1' }, { id: 'acc-2' }];
      expect(unwrapEnvelope<typeof items>({ data: items })).toEqual(items);
      expect(unwrapEnvelope<typeof items>({ data: items, count: 2 })).toEqual(items);
    });

    it('unwraps {"data": {...}} object envelopes', () => {
      const summary = { currency: 'EUR', activeBidsCount: 4 };
      expect(unwrapEnvelope<typeof summary>({ data: summary })).toEqual(summary);
    });

    it('normalizes Go nil slice {"data": null, "count": 0} to an empty array', () => {
      expect(unwrapEnvelope<unknown[]>({ data: null, count: 0 })).toEqual([]);
    });

    it('passes bare arrays, bare objects, and null through unchanged', () => {
      const arr = [{ id: 'opp-1' }];
      const obj = { ok: true, id: 'opp-1' };
      expect(unwrapEnvelope<typeof arr>(arr)).toBe(arr);
      expect(unwrapEnvelope<typeof obj>(obj)).toBe(obj);
      expect(unwrapEnvelope<null>(null)).toBeNull();
    });

    it('unwraps {"data": [...]} automatically inside apiRequest for getAccounts and getOpportunities', async () => {
      const fetchMock = vi
        .fn()
        .mockResolvedValueOnce(jsonResponse({ data: PREVIEW_ACCOUNTS, count: PREVIEW_ACCOUNTS.length }))
        .mockResolvedValueOnce(
          jsonResponse({ data: PREVIEW_OPPORTUNITIES, count: PREVIEW_OPPORTUNITIES.length }),
        );
      vi.stubGlobal('fetch', fetchMock);

      const accounts = await poloApi.getAccounts();
      const opps = await poloApi.getOpportunities();

      expect(accounts).toEqual(PREVIEW_ACCOUNTS);
      expect(opps).toEqual(PREVIEW_OPPORTUNITIES);
      expect(fetchMock.mock.calls[0]?.[0]).toBe('/api/v1/accounts');
      expect(fetchMock.mock.calls[1]?.[0]).toBe('/api/v1/opportunities');
    });
  });

  describe('subscribeRfpStream named rfp_status & default SSE frames', () => {
    it('registers BOTH addEventListener("rfp_status") and onmessage and handles Go RFPEvent frames', () => {
      const listeners = new Map<string, Set<(ev: Event) => void>>();
      const closeSpy = vi.fn();

      class MockEventSource {
        static instances: MockEventSource[] = [];
        readonly url: string;
        readonly init?: EventSourceInit;
        onopen: ((this: EventSource, ev: Event) => unknown) | null = null;
        onmessage: ((this: EventSource, ev: MessageEvent) => unknown) | null = null;
        onerror: ((this: EventSource, ev: Event) => unknown) | null = null;

        constructor(url: string, init?: EventSourceInit) {
          this.url = url;
          this.init = init;
          MockEventSource.instances.push(this);
        }

        addEventListener(type: string, fn: (ev: Event) => void) {
          if (!listeners.has(type)) listeners.set(type, new Set());
          listeners.get(type)?.add(fn);
        }

        removeEventListener(type: string, fn: (ev: Event) => void) {
          listeners.get(type)?.delete(fn);
        }

        close() {
          closeSpy();
        }
      }

      vi.stubGlobal('EventSource', MockEventSource);

      const received: RfpSseEvent[] = [];
      const statuses: string[] = [];

      const unsubscribe = subscribeRfpStream(
        'ws-142',
        'orch-99',
        (ev) => received.push(ev),
        (status) => statuses.push(status),
      );

      expect(MockEventSource.instances).toHaveLength(1);
      const source = MockEventSource.instances[0];
      expect(source.url).toBe('/api/v1/bid-workspaces/ws-142/rfp/orch-99/stream');
      expect(source.init).toEqual({ withCredentials: true });
      expect(listeners.get('rfp_status')?.size).toBe(1);
      expect(typeof source.onmessage).toBe('function');

      source.onopen?.call(source as unknown as EventSource, new Event('open'));
      expect(statuses).toContain('streaming');

      // 1. Named `event: rfp_status` frame emitted by Go polo-gateway (uses `phase`)
      const goFrame = new MessageEvent('rfp_status', {
        data: JSON.stringify({
          orchestrationId: 'orch-99',
          workspaceId: 'ws-142',
          phase: 'qa_review',
          status: 'awaiting_approval',
          progressPct: 77,
          message: 'Gate 2 waiting for human reviewer',
          timestamp: '2026-12-04T20:00:00Z',
        }),
      });
      for (const fn of listeners.get('rfp_status') ?? []) {
        fn(goFrame);
      }

      // 2. Unnamed default SSE frame (uses `stageKey`)
      const defaultFrame = new MessageEvent('message', {
        data: JSON.stringify({
          stageKey: 'compliance_fill',
          status: 'completed',
          message: 'Matrix filled',
          timestamp: '2026-12-04T20:05:00Z',
        }),
      });
      source.onmessage?.call(source as unknown as EventSource, defaultFrame);

      // 3. Non-JSON heartbeat comment frame is ignored silently
      source.onmessage?.call(
        source as unknown as EventSource,
        new MessageEvent('message', { data: ': heartbeat 1733340000' }),
      );

      expect(received).toHaveLength(2);
      expect(received[0]).toMatchObject({
        stageKey: 'qa_review',
        phase: 'qa_review',
        status: 'awaiting_approval',
        progressPct: 77,
        message: 'Gate 2 waiting for human reviewer',
      });
      expect(received[1]).toMatchObject({
        stageKey: 'compliance_fill',
        status: 'completed',
        message: 'Matrix filled',
      });

      unsubscribe();
      expect(listeners.get('rfp_status')?.size).toBe(0);
      expect(source.onmessage).toBeNull();
      expect(closeSpy).toHaveBeenCalledTimes(1);
    });
  });

  describe('poloApi routes and mutation payloads', () => {
    it('routes public booking and signing calls to /api/v1/book/:slug and /api/v1/sign/:token', async () => {
      const fetchMock = vi
        .fn()
        .mockResolvedValueOnce(jsonResponse(PREVIEW_BOOKING))
        .mockResolvedValueOnce(jsonResponse({ bookingId: 'bk-1', confirmed: true }, 201))
        .mockResolvedValueOnce(jsonResponse(PREVIEW_SIGNATURE))
        .mockResolvedValueOnce(jsonResponse({ signedAt: '2026-12-04T21:00:00Z', status: 'signed' }));
      vi.stubGlobal('fetch', fetchMock);

      await poloApi.getPublicBookingPage('claire-moreau');
      await poloApi.submitPublicBooking('claire-moreau', {
        slotId: 'slot-1',
        attendeeName: 'Alex Buyer',
        attendeeEmail: 'alex@airbus.com',
        notes: 'Scoping call',
      });
      await poloApi.getPublicSignatureEnvelope('tok-abc-123');
      await poloApi.submitPublicSignature('tok-abc-123', {
        typedName: 'Alex Buyer',
        consentAccepted: true,
        signatureDataUrl: 'data:text/plain;charset=utf-8,Alex',
      });

      expect(fetchMock.mock.calls[0]?.[0]).toBe('/api/v1/book/claire-moreau');
      expect((fetchMock.mock.calls[0]?.[1] as RequestInit).method).toBe('GET');

      expect(fetchMock.mock.calls[1]?.[0]).toBe('/api/v1/book/claire-moreau');
      expect((fetchMock.mock.calls[1]?.[1] as RequestInit).method).toBe('POST');

      expect(fetchMock.mock.calls[2]?.[0]).toBe('/api/v1/sign/tok-abc-123');
      expect((fetchMock.mock.calls[2]?.[1] as RequestInit).method).toBe('GET');

      expect(fetchMock.mock.calls[3]?.[0]).toBe('/api/v1/sign/tok-abc-123');
      expect((fetchMock.mock.calls[3]?.[1] as RequestInit).method).toBe('POST');
    });

    it('matches Go polo-gateway paths & payloads for CRM, BidFact, RFP Gate, KAM, SERUM & GDPR', async () => {
      const fetchMock = vi.fn().mockImplementation(async (url: string) => {
        if (url === '/api/v1/dashboard/executive') return jsonResponse({ data: PREVIEW_DASHBOARD });
        if (url === '/api/v1/kam/workspace') return jsonResponse({ data: PREVIEW_KAM });
        if (url === '/api/v1/serum/control-plane') return jsonResponse({ data: PREVIEW_SERUM });
        return jsonResponse({ ok: true, id: 'rec-1', status: 'APPLIED', jobId: 'job-1' });
      });
      vi.stubGlobal('fetch', fetchMock);

      const dash = await poloApi.getDashboard();
      expect(dash.currency).toBe(PREVIEW_DASHBOARD.currency);

      await poloApi.pinAccountOverride('acc-1', 'annualRevenue', '12B EUR');
      await poloApi.transitionOpportunityStage('opp-142', 's4_negotiation');
      await poloApi.decideBidFact('bf-1', 'accept', 'Verified against ISO certificate');
      await poloApi.approveRfpGate('ws-142', 'rfp-approve');
      await poloApi.getKamWorkspace();
      await poloApi.transitionKamInitiative('kam-1', 'lead');
      await poloApi.decideKamDraft('draft-1', 'approve');
      await poloApi.confirmKamHandoff('hof-1', 'ABC-2026-0091');
      await poloApi.getSerumControlPlane();
      await poloApi.transitionSerumVersion('ver-1', 'publish');
      await poloApi.triggerGdprAction('erase', { email: 'user@client.eu', reason: 'Art 17 request verified' });
      await poloApi.triggerGdprAction('export', { reason: 'Art 20 portability export' });

      const calls = fetchMock.mock.calls.map(([u, init]) => ({
        url: u as string,
        method: (init as RequestInit).method,
        body: (init as RequestInit).body ? JSON.parse(String((init as RequestInit).body)) : undefined,
      }));

      expect(calls).toEqual([
        { url: '/api/v1/dashboard/executive', method: 'GET', body: undefined },
        {
          url: '/api/v1/accounts/acc-1/overrides',
          method: 'POST',
          body: { fieldKey: 'annualRevenue', value: '12B EUR' },
        },
        {
          url: '/api/v1/opportunities/opp-142/stage',
          method: 'PATCH',
          body: { stageKey: 's4_negotiation', stage: 's4_negotiation' },
        },
        {
          url: '/api/v1/bid-facts/bf-1/accept',
          method: 'POST',
          body: { reason: 'Verified against ISO certificate', decision: 'accept' },
        },
        {
          url: '/api/v1/bid-workspaces/ws-142/gates/rfp-approve',
          method: 'POST',
          body: { approval_confirmed: true },
        },
        { url: '/api/v1/kam/workspace', method: 'GET', body: undefined },
        {
          url: '/api/v1/kam/initiatives/kam-1/stage',
          method: 'PATCH',
          body: { stage: 'lead' },
        },
        { url: '/api/v1/kam/drafts/draft-1/approve', method: 'POST', body: {} },
        {
          url: '/api/v1/kam/handoffs/hof-1/confirm',
          method: 'POST',
          body: { abcReferenceCode: 'ABC-2026-0091' },
        },
        { url: '/api/v1/serum/control-plane', method: 'GET', body: undefined },
        { url: '/api/v1/serum/versions/ver-1/publish', method: 'POST', body: {} },
        {
          url: '/api/v1/admin/gdpr/erase',
          method: 'POST',
          body: { email: 'user@client.eu', reason: 'Art 17 request verified' },
        },
        {
          url: '/api/v1/admin/gdpr/export',
          method: 'POST',
          body: { reason: 'Art 20 portability export' },
        },
      ]);
    });

    it('still supports bare response objects via apiRequest without breaking', async () => {
      vi.stubGlobal('fetch', vi.fn().mockResolvedValue(jsonResponse({ id: 'opp-1', stageKey: 'closed_won' })));
      const res = await apiRequest<{ id: string; stageKey: string }>('/opportunities/opp-1/stage', {
        method: 'PATCH',
        body: { stageKey: 'closed_won', stage: 'closed_won' },
      });
      expect(res).toEqual({ id: 'opp-1', stageKey: 'closed_won' });
    });
  });
});
