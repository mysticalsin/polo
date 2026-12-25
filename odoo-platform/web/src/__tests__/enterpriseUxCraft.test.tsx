import indexHtml from '../../index.html?raw';
import nginxConf from '../../nginx.conf?raw';
import themeInitJs from '../../public/theme-init.js?raw';
import securityHeadersConf from '../../security-headers.conf?raw';
import { act, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { AppRoutes } from '../App';
import { ToastProvider } from '../components/Toaster';
import { I18nProvider } from '../lib/i18n';
import {
  PREVIEW_ACCOUNTS,
  PREVIEW_APPROVALS,
  PREVIEW_AUDIT_CHAIN_RESULT,
  PREVIEW_KAM,
  PREVIEW_RFP_WORKSPACE,
  PREVIEW_SERUM,
  PREVIEW_SYSTEM_POSTURE,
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
});
