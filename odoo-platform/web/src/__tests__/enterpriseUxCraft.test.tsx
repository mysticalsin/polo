import indexHtml from '../../index.html?raw';
import nginxConf from '../../nginx.conf?raw';
import themeInitJs from '../../public/theme-init.js?raw';
import securityHeadersConf from '../../security-headers.conf?raw';
import { act, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { AppRoutes } from '../App';
import { ToastProvider } from '../components/Toaster';
import { ApiError, isOfflinePreviewEnabled, poloApi } from '../lib/api';
import { I18nProvider } from '../lib/i18n';
import {
  PREVIEW_ACCOUNTS,
  PREVIEW_APPROVALS,
  PREVIEW_AUDIT_BUNDLE,
  PREVIEW_AUDIT_CHAIN_RESULT,
  PREVIEW_KAM,
  PREVIEW_RFP_WORKSPACE,
  PREVIEW_SECURITY_POLICY,
  PREVIEW_SERUM,
  PREVIEW_SIEM_SINKS,
  PREVIEW_SYSTEM_POSTURE,
  PREVIEW_TENANT_KEYS,
} from '../lib/previewData';
import { ThemeProvider } from '../lib/theme';
import { AccountsCockpitPage } from '../pages/AccountsCockpitPage';
import { KamCockpitPage } from '../pages/KamCockpitPage';
import { RfpWorkspacePage } from '../pages/RfpWorkspacePage';
import { FourEyesApprovalQueue, SerumGovernancePage } from '../pages/SerumGovernancePage';

function jsonRes(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json' },
  });
}

function renderWithProviders(ui: React.ReactElement, initialEntries = ['/']) {
  return render(
    <ThemeProvider initialTheme="light">
      <I18nProvider initialLocale="en">
        <ToastProvider>
          <MemoryRouter
            initialEntries={initialEntries}
            future={{ v7_startTransition: true, v7_relativeSplatPath: true }}
          >
            {ui}
          </MemoryRouter>
        </ToastProvider>
      </I18nProvider>
    </ThemeProvider>,
  );
}

describe('Enterprise Bank UX & Design-Engineering Craft Contracts', () => {
  afterEach(() => {
    vi.useRealTimers();
    vi.restoreAllMocks();
    vi.unstubAllGlobals();
    window.history.replaceState({}, '', '/');
  });

  it('enforces 4-Eyes Poka-Yoke: disables Approve when currentUserId === makerUserId and enables for independent Checker', () => {
    const onDecide = vi.fn();
    render(
      <FourEyesApprovalQueue
        approvals={PREVIEW_APPROVALS}
        currentUserId={101}
        onDecide={onDecide}
      />,
    );

    // apr-201 was initiated by user 101 -> Approve MUST be disabled with Separation of Duties notice
    const selfCard = screen.getByTestId('approval-card-apr-201');
    const selfApproveBtn = selfCard.querySelector('button:first-of-type') as HTMLButtonElement;
    expect(selfApproveBtn).toBeDisabled();
    expect(screen.getByTestId('sod-notice-apr-201')).toHaveTextContent(
      /Initiated by you — second authorized reviewer required \(Separation of Duties\)/i,
    );
    fireEvent.click(selfApproveBtn);
    expect(onDecide).not.toHaveBeenCalled();

    // apr-202 was initiated by user 204 -> user 101 is an independent Checker and CAN approve
    const peerCard = screen.getByTestId('approval-card-apr-202');
    const peerApproveBtn = peerCard.querySelector('button:first-of-type') as HTMLButtonElement;
    expect(peerApproveBtn).not.toBeDisabled();
    expect(screen.queryByTestId('sod-notice-apr-202')).not.toBeInTheDocument();
    fireEvent.click(peerApproveBtn);
    expect(onDecide).toHaveBeenCalledWith(PREVIEW_APPROVALS[1], 'approve', undefined);
  });

  it('renders API failures as danger role="alert" banners (never green success banners) on Accounts & KAM pages', async () => {
    // AccountsCockpitPage override failure
    vi.stubGlobal(
      'fetch',
      vi.fn().mockImplementation(async (url: string, init?: RequestInit) => {
        if (String(url).includes('/overrides') && init?.method === 'POST') {
          return jsonRes({ error: 'Field locked by compliance policy' }, 403);
        }
        return jsonRes({ data: PREVIEW_ACCOUNTS });
      }),
    );

    const { unmount } = renderWithProviders(<AccountsCockpitPage />);
    await waitFor(() => {
      expect(screen.getByRole('heading', { name: /Airbus Defence & Space SAS/i })).toBeInTheDocument();
    });

    const overrideButtons = screen.getAllByRole('button', { name: /Override/i });
    fireEvent.click(overrideButtons[0]);
    fireEvent.click(screen.getByRole('button', { name: /Pin Override/i }));

    await waitFor(() => {
      const alerts = screen.getAllByRole('alert');
      expect(alerts.some((el) => /Field locked by compliance policy/i.test(el.textContent || ''))).toBe(true);
      const inlineAlert = alerts.find((el) => el.getAttribute('data-feedback-tone') === 'error');
      expect(inlineAlert).toBeTruthy();
      expect(inlineAlert?.getAttribute('style')).toContain('var(--danger)');
      expect(inlineAlert?.getAttribute('style')).not.toContain('var(--success)');
    });
    unmount();

    // KamCockpitPage draft approval failure
    vi.stubGlobal(
      'fetch',
      vi.fn().mockImplementation(async (url: string, init?: RequestInit) => {
        if (String(url).includes('/kam/drafts/') && init?.method === 'POST') {
          return jsonRes({ error: 'Human reviewer privilege required' }, 403);
        }
        return jsonRes({ data: PREVIEW_KAM });
      }),
    );

    renderWithProviders(<KamCockpitPage />);
    await waitFor(() => {
      expect(screen.getByText(/Toulouse AI Architecture Sync/i)).toBeInTheDocument();
    });

    fireEvent.click(screen.getByRole('button', { name: /Approve & Commit/i }));

    await waitFor(() => {
      const alerts = screen.getAllByRole('alert');
      const inlineAlert = alerts.find((el) => el.getAttribute('data-feedback-tone') === 'error');
      expect(inlineAlert).toBeTruthy();
      expect(inlineAlert).toHaveTextContent(/Human reviewer privilege required/i);
      expect(inlineAlert?.getAttribute('style')).toContain('var(--danger)');
      expect(inlineAlert?.getAttribute('style')).not.toContain('var(--success)');
    });
  });

  it('buffers terminal dismissBidFact for 5s with Undo cancellation (0 RPC on Undo, 1 RPC on expiry)', async () => {
    const fetchMock = vi.fn().mockImplementation(async (url: string, init?: RequestInit) => {
      if (String(url).includes('/bid-facts/') && init?.method === 'POST') {
        return jsonRes({ id: 'bf-002', status: 'DISMISSED' });
      }
      return jsonRes({ data: PREVIEW_RFP_WORKSPACE });
    });
    vi.stubGlobal('fetch', fetchMock);

    renderWithProviders(<RfpWorkspacePage />, ['/rfp']);

    await waitFor(() => {
      expect(screen.getByTestId('bidfact-card-bf-001')).toBeInTheDocument();
    });

    // Switch to fake timers AFTER initial workspace load settles
    vi.useFakeTimers();

    // 1. Click Dismiss on bf-001 -> optimistically terminal, 0 dismiss RPC calls yet
    const card1 = screen.getByTestId('bidfact-card-bf-001');
    const dismissBtn1 = card1.querySelector('button:last-of-type') as HTMLButtonElement;
    fireEvent.click(dismissBtn1);

    expect(dismissBtn1).toBeDisabled();
    expect(dismissBtn1).toHaveTextContent(/Dismissed \(Terminal\)/i);
    const dismissCallsBeforeUndo = fetchMock.mock.calls.filter(([u]) =>
      String(u).includes('/bid-facts/bf-001/dismiss'),
    );
    expect(dismissCallsBeforeUndo).toHaveLength(0);

    // 2. Click "Undo Dismiss" within 5s -> restores PROPOSED and fires 0 dismiss RPCs even after 6s
    const undoBtn = screen.getByRole('button', { name: /Undo Dismiss/i });
    fireEvent.click(undoBtn);
    expect(dismissBtn1).not.toBeDisabled();

    await act(async () => {
      vi.advanceTimersByTime(6_000);
    });
    const dismissCallsAfterUndo = fetchMock.mock.calls.filter(([u]) =>
      String(u).includes('/bid-facts/bf-001/dismiss'),
    );
    expect(dismissCallsAfterUndo).toHaveLength(0);

    // 3. Click Dismiss on bf-002 and allow the 5s window to expire -> commits exactly 1 RPC
    const card2 = screen.getByTestId('bidfact-card-bf-002');
    const dismissBtn2 = card2.querySelector('button:last-of-type') as HTMLButtonElement;
    fireEvent.click(dismissBtn2);

    await act(async () => {
      vi.advanceTimersByTime(5_100);
    });

    const bf2Calls = fetchMock.mock.calls.filter(([u]) =>
      String(u).includes('/bid-facts/bf-002/dismiss'),
    );
    expect(bf2Calls).toHaveLength(1);
  });

  it('persists toggleIssueResolved via PATCH API and renders explicit Tier-D "No AI Processing Allowed" copy', async () => {
    const fetchMock = vi.fn().mockImplementation(async (url: string, init?: RequestInit) => {
      if (String(url).includes('/review-issues/ri-1') && init?.method === 'PATCH') {
        return jsonRes({ id: 'ri-1', resolved: true });
      }
      return jsonRes({ data: PREVIEW_RFP_WORKSPACE });
    });
    vi.stubGlobal('fetch', fetchMock);

    renderWithProviders(<RfpWorkspacePage />, ['/rfp']);

    await waitFor(() => {
      expect(screen.getByTestId('nda-tier-d-warning')).toBeInTheDocument();
    });

    // Tier-D banner must explicitly state "No AI Processing Allowed"
    expect(screen.getByTestId('nda-tier-d-warning')).toHaveTextContent(/No AI Processing Allowed/i);

    // Toggle review issue persists via PATCH
    fireEvent.click(screen.getByRole('button', { name: /Mark Resolved/i }));
    await waitFor(() => {
      const patchCall = fetchMock.mock.calls.find(
        ([u, init]) =>
          String(u).includes('/bid-workspaces/ws-142/review-issues/ri-1') &&
          (init as RequestInit)?.method === 'PATCH',
      );
      expect(patchCall).toBeTruthy();
      expect(JSON.parse(String((patchCall?.[1] as RequestInit).body))).toEqual({ resolved: true });
    });
  });

  it('routes GDPR Art. 17 through 4-Eyes, gates 1-Eye Rollback with >=15-char reason, verifies Audit Chain, and eliminates internal jargon', async () => {
    const fetchMock = vi.fn().mockImplementation(async (url: string, init?: RequestInit) => {
      const u = String(url);
      if (u.includes('/serum/control-plane')) return jsonRes({ data: PREVIEW_SERUM });
      if (u.includes('/system/posture')) return jsonRes({ data: PREVIEW_SYSTEM_POSTURE });
      if (u.includes('/approvals') && (!init?.method || init.method === 'GET')) {
        return jsonRes({ data: PREVIEW_APPROVALS });
      }
      if (u.includes('/approvals') && init?.method === 'POST') {
        return jsonRes({
          id: 'apr-999',
          actionType: 'gdpr.erasure',
          status: 'pending',
          summary: 'GDPR Art. 17 Subject Erasure (person@bank.eu)',
          reason: 'DPO Ticket #GDPR-2026-900 verified erasure request',
          makerUserId: 101,
          makerName: 'Claire Moreau',
          payloadSha256: 'deadbeef12345678',
          createdAt: '2026-12-25T10:00:00Z',
        });
      }
      if (u.includes('/audit-logs/verify-chain')) {
        return jsonRes({ data: PREVIEW_AUDIT_CHAIN_RESULT });
      }
      if (u.includes('/rollback')) {
        return jsonRes({ id: 'sv-1', action: 'rollback' });
      }
      return jsonRes({ ok: true });
    });
    vi.stubGlobal('fetch', fetchMock);

    renderWithProviders(<SerumGovernancePage />, ['/serum']);

    await waitFor(() => {
      expect(screen.getByTestId('four-eyes-approval-queue')).toBeInTheDocument();
    });

    // Zero leaked internal ticket/implementation jargon
    expect(document.body.textContent).not.toMatch(/SEC-05|NULL tombstones|polo-gateway/i);

    // 1. Verify Audit Chain trigger
    fireEvent.click(screen.getByRole('button', { name: /Verify Audit Chain/i }));
    await waitFor(() => {
      expect(screen.getByTestId('audit-chain-result')).toHaveTextContent(
        /Cryptographic Audit Chain Verified · 1482 Immutable Entries/i,
      );
    });

    // 2. GDPR Art. 17 submits to /api/v1/approvals (4-Eyes) instead of immediate destructive erase
    fireEvent.change(screen.getByPlaceholderText(/subject@company\.eu/i), {
      target: { value: 'person@bank.eu' },
    });
    fireEvent.change(screen.getByPlaceholderText(/DPO Ticket/i), {
      target: { value: 'DPO Ticket #GDPR-2026-900 verified erasure request' },
    });
    fireEvent.click(screen.getByRole('button', { name: /Submit Art\. 17 Erasure for 4-Eyes Approval/i }));

    await waitFor(() => {
      const approvalPost = fetchMock.mock.calls.find(
        ([u, init]) => String(u).endsWith('/approvals') && (init as RequestInit)?.method === 'POST',
      );
      expect(approvalPost).toBeTruthy();
      expect(JSON.parse(String((approvalPost?.[1] as RequestInit).body)).actionType).toBe('gdpr.erasure');
    });

    // 3. 1-Eye Emergency Rollback requires confirmation dialog with >=15-char reason
    fireEvent.click(screen.getByRole('button', { name: /Emergency Rollback/i }));
    const confirmBtn = screen.getByRole('button', { name: /Execute Emergency Rollback/i });
    expect(confirmBtn).toBeDisabled();

    const reasonInput = screen.getByLabelText(/Incident \/ Audit Reason/i);
    fireEvent.change(reasonInput, { target: { value: 'INC-2026-991 Latency spike rollback' } });
    expect(confirmBtn).not.toBeDisabled();
    fireEvent.click(confirmBtn);

    await waitFor(() => {
      const rollbackCall = fetchMock.mock.calls.find(([u]) => String(u).includes('/rollback'));
      expect(rollbackCall).toBeTruthy();
    });
  });

  it('enforces strict CSP without inline script in web/index.html and preserves Nginx security headers across all locations', () => {
    // index.html has external /theme-init.js and zero inline script bodies
    expect(indexHtml).toContain('<script src="/theme-init.js"></script>');
    expect(indexHtml).not.toMatch(/<script(?![^>]*\bsrc=)[^>]*>/i);
    expect(themeInitJs).toContain('polo-theme');

    // Strict CSP script-src 'self' with zero unsafe-inline on script-src
    expect(securityHeadersConf).toContain("script-src 'self'");
    expect(securityHeadersConf).not.toMatch(/script-src[^;]*unsafe-inline/i);

    // Every location block in nginx.conf re-includes /etc/nginx/security-headers.conf
    const locationBlocks = nginxConf.match(/location\s+[^{]+\{[^}]+\}/g) || [];
    expect(locationBlocks.length).toBeGreaterThanOrEqual(4);
    for (const block of locationBlocks) {
      expect(block).toContain('include /etc/nginx/security-headers.conf;');
    }
  });

  it('supports instant Cmd+K ArrowDown/Enter navigation and inspectable Deployment Posture popover', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn().mockImplementation(async (url: string) => {
        const u = String(url);
        if (u.includes('/system/posture')) {
          return jsonRes({
            deploymentMode: 'onprem_airgapped',
            rlsEnforced: true,
            externalEgressBlocked: true,
            encryptionVersion: 'enc:v2',
          });
        }
        if (u.includes('/accounts')) return jsonRes({ data: PREVIEW_ACCOUNTS });
        return jsonRes({
          currency: 'EUR',
          weightedPipelineMicros: '1000000000',
          totalPipelineMicros: '2000000000',
          winRatePct: 40,
          activeBidsCount: 2,
          pendingHumanGates: 1,
          freshnessUpdatedAt: '2026-12-25T10:00:00Z',
          serumStatus: 'healthy',
          serumEnvironment: 'production',
          stageBreakdown: [],
          recentActivity: [],
        });
      }),
    );

    renderWithProviders(<AppRoutes />, ['/']);

    await waitFor(() => {
      expect(screen.getByTestId('deployment-posture-pill')).toHaveTextContent(
        /Air-Gapped On-Prem · Zero Egress/i,
      );
    });

    // Open posture popover and inspect isolation posture
    fireEvent.click(screen.getByTestId('deployment-posture-pill'));
    expect(screen.getByText(/Blocked \(Zero Egress\)/i)).toBeInTheDocument();

    // Open ⌘K instantaneously, ArrowDown to Accounts 360°, hit Enter -> navigates to /accounts
    fireEvent.keyDown(window, { key: 'k', metaKey: true });
    const searchInput = screen.getByPlaceholderText(/Search deals, accounts/i);
    fireEvent.keyDown(searchInput, { key: 'ArrowDown' });
    fireEvent.keyDown(searchInput, { key: 'Enter' });

    await waitFor(() => {
      expect(screen.getByRole('heading', { name: /Account 360° Cockpit/i })).toBeInTheDocument();
    });
  });

  it('parses getApprovalRequests from BOTH live Go Gateway {"data": [...]} and {"requests": [...]} envelopes', async () => {
    const fetchMock = vi
      .fn()
      .mockResolvedValueOnce(
        jsonRes({
          data: [
            {
              id: 42,
              action_type: 'gdpr.erasure',
              target_model: 'res.partner',
              status: 'pending',
              reason: 'DPO Ticket #2026-42 erasure mandate',
              maker_user_id: 101,
              maker_name: 'Claire Moreau',
              checker_user_id: null,
              payload_sha256: 'abc123def456',
              payload_json: '{"email":"subject@bank.eu"}',
              created_at: '2026-12-25T10:00:00Z',
            },
          ],
          count: 1,
          currentUserId: 101,
        }),
      )
      .mockResolvedValueOnce(
        jsonRes({
          requests: [
            {
              id: 'apr-legacy-9',
              actionType: 'serum.publish_prod',
              summary: 'Promote Model Router v13',
              status: 'pending',
              reason: 'Validated sovereign fallback policy',
              makerUserId: 204,
              makerName: 'Nadia Benali',
              payloadSha256: '998877665544',
              createdAt: '2026-12-25T11:00:00Z',
            },
          ],
        }),
      );
    vi.stubGlobal('fetch', fetchMock);

    const fromDataEnvelope = await poloApi.getApprovalRequests();
    expect(fromDataEnvelope).toHaveLength(1);
    expect(fromDataEnvelope[0]).toMatchObject({
      id: '42',
      actionType: 'gdpr.erasure',
      makerUserId: 101,
      makerName: 'Claire Moreau',
      payloadSha256: 'abc123def456',
      payloadPreview: { email: 'subject@bank.eu' },
    });
    expect(fromDataEnvelope[0].checkerUserId).toBeUndefined();

    const fromRequestsEnvelope = await poloApi.getApprovalRequests();
    expect(fromRequestsEnvelope).toHaveLength(1);
    expect(fromRequestsEnvelope[0]).toMatchObject({
      id: 'apr-legacy-9',
      actionType: 'serum.publish_prod',
      summary: 'Promote Model Router v13',
      makerUserId: 204,
    });
  });

  it('honors live mode (surfaces real API errors with zero silent fake fallbacks) and supports opt-in ?preview=1 offline mode', async () => {
    expect(isOfflinePreviewEnabled()).toBe(false);

    // 1. Live HTTP 500 error MUST throw ApiError and render honest role="alert" with Retry (NEVER Airbus/BNP fake data)
    vi.stubGlobal(
      'fetch',
      vi.fn().mockImplementation(async () =>
        jsonRes({ error: 'database_unavailable', message: 'PostgreSQL pool exhausted' }, 500),
      ),
    );

    await expect(poloApi.getAccounts()).rejects.toThrow(ApiError);

    const { unmount } = renderWithProviders(<AccountsCockpitPage />, ['/accounts']);
    await waitFor(() => {
      const alert = screen.getByRole('alert');
      expect(alert).toHaveTextContent(/PostgreSQL pool exhausted/i);
      expect(screen.getByRole('button', { name: /Retry/i })).toBeInTheDocument();
    });
    expect(screen.queryByText(/Airbus Defence & Space SAS/i)).not.toBeInTheDocument();
    unmount();

    // 2. Live network error MUST also throw ApiError (never silently return PREVIEW_OPPORTUNITIES)
    vi.stubGlobal('fetch', vi.fn().mockRejectedValue(new TypeError('Failed to fetch')));
    await expect(poloApi.getOpportunities()).rejects.toThrow(/Failed to fetch/i);

    // 3. Explicit opt-in `?preview=1` returns offline preview immediately with zero network calls
    window.history.replaceState({}, '', '/?preview=1');
    expect(isOfflinePreviewEnabled()).toBe(true);
    const previewFetchSpy = vi.fn();
    vi.stubGlobal('fetch', previewFetchSpy);
    const previewAccounts = await poloApi.getAccounts();
    expect(previewAccounts).toEqual(PREVIEW_ACCOUNTS);
    expect(previewFetchSpy).not.toHaveBeenCalled();
  });

  it('normalizes sparse snake_case live Go Gateway payloads across all 7 workspace endpoints without TypeError', async () => {
    const fetchMock = vi.fn().mockImplementation(async (url: string) => {
      const u = String(url);
      if (u.includes('/dashboard/executive')) {
        return jsonRes({ currency: 'EUR', activeBidsCount: 0, stageBreakdown: null, recentActivity: null });
      }
      if (u.includes('/accounts')) {
        return jsonRes({
          data: [
            {
              id: 77,
              legacy_uuid: 'acc-live-77',
              name: 'Société Générale CIB',
              website: 'https://wholesale.banking.societegenerale.com',
              country_id: [75, 'France'],
              country_code: 'FR',
              account_tier: false,
              kam_status: false,
            },
          ],
          count: 1,
        });
      }
      if (u.includes('/opportunities/opp-99/bid-score')) {
        return jsonRes({ data: [] });
      }
      if (u.includes('/opportunities')) {
        return jsonRes({
          data: [
            {
              id: 99,
              legacy_uuid: 'opp-live-99',
              opp_code: 'OPP-0099',
              name: 'Core Treasury Modernization',
              partner_id: [77, 'Société Générale CIB'],
              stage_key: 's2_sent',
              probability: 45,
              expected_revenue: 500000,
              value_micros: false,
            },
          ],
          count: 1,
        });
      }
      if (u.includes('/bid-workspaces/ws-live')) {
        return jsonRes({
          workspace: {
            id: 14,
            name: 'SG Treasury RFP',
            lead_id: [99, 'OPP-0099'],
            status: 'in_progress',
          },
          requirements: [],
        });
      }
      if (u.includes('/kam/workspace')) {
        return jsonRes({
          accounts: [
            {
              id: 77,
              name: 'Société Générale CIB',
              account_tier: 'key',
              kam_owner_model: 'presales_driven',
              director_sponsor_id: false,
            },
          ],
          initiatives: null,
          drafts: null,
          handoffs: null,
          prospections: null,
        });
      }
      if (u.includes('/serum/control-plane')) {
        return jsonRes({
          activeEnvironment: 'production',
          versions: [
            {
              id: 3,
              config_key: 'agents',
              version_number: 2,
              status: 'published',
              config_json: '{"maxConcurrency":4}',
              change_reason: 'Initial prod policy',
              write_date: '2026-12-25',
            },
          ],
          invocations: null,
          connectors: [{ id: 1, connector_key: 'gmail', passed: true, tested_at: '2026-12-24T12:00:00Z' }],
          mcpTools: [{ name: 'opportunities.list', scope: 'read', group: 'Core & Presales', serumEnabled: true }],
        });
      }
      return jsonRes({});
    });
    vi.stubGlobal('fetch', fetchMock);

    const dash = await poloApi.getDashboard();
    expect(dash.stageBreakdown).toEqual([]);
    expect(dash.recentActivity).toEqual([]);

    const accounts = await poloApi.getAccounts();
    expect(accounts[0]).toMatchObject({
      id: '77',
      odooPartnerId: 77,
      name: 'Société Générale CIB',
      accountTier: 'standard',
      kamStatus: 'identified',
      provenanceFields: [],
      contracts: [],
      governanceMeetings: [],
      crossSell: [],
      signals: [],
    });

    const opps = await poloApi.getOpportunities();
    expect(opps[0]).toMatchObject({
      oppCode: 'OPP-0099',
      accountName: 'Société Générale CIB',
      valueMicros: '500000000000',
      winProbabilityMl: 45,
      decisionUnit: [],
      competitors: [],
    });

    const score = await poloApi.getBidScore('opp-99');
    expect(score.opportunityId).toBe('opp-99');
    expect(score.memosHistory).toEqual([]);

    const ws = await poloApi.getRfpWorkspace('ws-live');
    expect(ws.pipelineStages).toHaveLength(10);
    expect(ws.reviewIssues).toEqual([]);
    expect(ws.bidFacts).toEqual([]);

    const kam = await poloApi.getKamWorkspace();
    expect(kam.accounts).toHaveLength(1);
    expect(kam.initiatives).toEqual([]);
    expect(kam.drafts).toEqual([]);
    expect(kam.handoffs).toEqual([]);
    expect(kam.prospections).toEqual([]);

    const serum = await poloApi.getSerumControlPlane();
    expect(serum.versions[0]).toMatchObject({
      surface: 'agents',
      version: 2,
      configJson: { maxConcurrency: 4 },
    });
    expect(serum.invocations).toEqual([]);
    expect(serum.connectors[0].within30Days).toBe(true);
  });

  it('triggers Signed Audit Evidence Bundle download, rotates BYOK DEK via confirmation dialog, and displays IAM & SIEM posture in SerumGovernancePage', async () => {
    const createObjectUrlSpy = vi.fn().mockReturnValue('blob:polo-audit-bundle-test');
    const revokeObjectUrlSpy = vi.fn();
    Object.defineProperty(URL, 'createObjectURL', {
      value: createObjectUrlSpy,
      configurable: true,
      writable: true,
    });
    Object.defineProperty(URL, 'revokeObjectURL', {
      value: revokeObjectUrlSpy,
      configurable: true,
      writable: true,
    });
    const anchorClickSpy = vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(() => {});

    const fetchMock = vi.fn().mockImplementation(async (url: string, init?: RequestInit) => {
      const u = String(url);
      if (u.includes('/serum/control-plane')) return jsonRes({ data: PREVIEW_SERUM });
      if (u.includes('/system/posture')) {
        return jsonRes({ ...PREVIEW_SYSTEM_POSTURE, isAdmin: true });
      }
      if (u.includes('/approvals')) return jsonRes({ data: PREVIEW_APPROVALS });
      if (u.includes('/tenant-keys/rotate') && init?.method === 'POST') {
        return jsonRes({
          data: {
            id: 'tk-4',
            kid: 't1-v4',
            key_version: 4,
            kek_provider: 'vault_transit',
            dek_fingerprint: 'aa11bb22cc33dd44',
            state: 'active',
          },
        });
      }
      if (u.includes('/tenant-keys')) {
        return jsonRes({ data: PREVIEW_TENANT_KEYS });
      }
      if (u.includes('/security/policy')) {
        return jsonRes({ data: PREVIEW_SECURITY_POLICY });
      }
      if (u.includes('/siem/sinks')) {
        return jsonRes({ data: PREVIEW_SIEM_SINKS });
      }
      if (u.includes('/audit-logs/export-bundle')) {
        return jsonRes({ data: PREVIEW_AUDIT_BUNDLE });
      }
      return jsonRes({ ok: true });
    });
    vi.stubGlobal('fetch', fetchMock);

    renderWithProviders(<SerumGovernancePage />, ['/serum']);

    // 1. Verify BYOK Tenant Encryption Keys + Enterprise IAM & SIEM Posture strip render live data
    await waitFor(() => {
      expect(screen.getByTestId('byok-active-kid')).toHaveTextContent('t1-v3');
      expect(screen.getByTestId('byok-kek-provider')).toHaveTextContent(/HashiCorp Vault Transit/i);
      expect(screen.getByTestId('byok-key-version')).toHaveTextContent(/v3/i);
      expect(screen.getByTestId('posture-ip-allowlist')).toHaveTextContent(/3 CIDR Rules/i);
      expect(screen.getByTestId('posture-session-timeout')).toHaveTextContent(/15 min/i);
      expect(screen.getByTestId('posture-mfa-status')).toHaveTextContent(/Enforced/i);
      expect(screen.getByTestId('posture-scim-status')).toHaveTextContent(/Active/i);
      expect(screen.getByTestId('posture-siem-sinks')).toHaveTextContent(/2 Active/i);
    });

    // 2. Download Signed Audit Evidence Bundle triggers GET /api/v1/audit-logs/export-bundle & Blob download
    fireEvent.click(screen.getByTestId('download-audit-bundle-btn'));
    await waitFor(() => {
      expect(screen.getByTestId('audit-bundle-digest')).toHaveTextContent(
        new RegExp(PREVIEW_AUDIT_BUNDLE.bundleSha256.slice(0, 16), 'i'),
      );
    });
    expect(createObjectUrlSpy).toHaveBeenCalledTimes(1);
    expect(anchorClickSpy).toHaveBeenCalledTimes(1);
    expect(revokeObjectUrlSpy).toHaveBeenCalledWith('blob:polo-audit-bundle-test');

    // 3. Rotate DEK opens confirmation dialog, enforces >=15-char reason, calls POST /api/v1/tenant-keys/rotate
    fireEvent.click(screen.getByTestId('rotate-dek-btn'));
    const confirmRotateBtn = screen.getByRole('button', { name: /Confirm DEK Rotation/i });
    expect(confirmRotateBtn).toBeDisabled();
    fireEvent.change(screen.getByLabelText(/Incident \/ Audit Reason/i), {
      target: { value: 'CHG-2026-4410 Quarterly BYOK key rotation' },
    });
    expect(confirmRotateBtn).not.toBeDisabled();
    fireEvent.click(confirmRotateBtn);

    await waitFor(() => {
      expect(screen.getByTestId('byok-active-kid')).toHaveTextContent('t1-v4');
      expect(screen.getByTestId('byok-key-version')).toHaveTextContent(/v4/i);
    });
    const rotateCall = fetchMock.mock.calls.find(
      ([u, init]) => String(u).includes('/tenant-keys/rotate') && (init as RequestInit)?.method === 'POST',
    );
    expect(rotateCall).toBeTruthy();
  });
});
