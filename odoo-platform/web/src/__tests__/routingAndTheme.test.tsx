import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { AppRoutes } from '../App';
import { ToastProvider } from '../components/Toaster';
import { ApiError, apiRequest } from '../lib/api';
import { I18nProvider, LOCALE_STORAGE_KEY } from '../lib/i18n';
import {
  PREVIEW_BOOKING,
  PREVIEW_DASHBOARD,
  PREVIEW_SIGNATURE,
  PREVIEW_SYSTEM_POSTURE,
} from '../lib/previewData';
import { THEME_STORAGE_KEY, ThemeProvider } from '../lib/theme';

function renderAppAt(initialPath: string) {
  return render(
    <ThemeProvider initialTheme="light">
      <I18nProvider initialLocale="en">
        <ToastProvider>
          <MemoryRouter
            initialEntries={[initialPath]}
            future={{ v7_startTransition: true, v7_relativeSplatPath: true }}
          >
            <AppRoutes />
          </MemoryRouter>
        </ToastProvider>
      </I18nProvider>
    </ThemeProvider>,
  );
}

describe('Shell-less public routing, theme persistence, RTL locale switching & fail-loud API', () => {
  beforeEach(() => {
    window.localStorage.clear();
    document.documentElement.setAttribute('data-theme', 'light');
    document.documentElement.setAttribute('dir', 'ltr');
    document.documentElement.setAttribute('lang', 'en');
  });

  afterEach(() => {
    vi.restoreAllMocks();
  });

  it('renders /book/:slug strictly shell-less without AppShell or navigation rail', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn().mockResolvedValue(
        new Response(JSON.stringify(PREVIEW_BOOKING), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        }),
      ),
    );

    renderAppAt('/book/claire-moreau-discovery');

    expect(screen.getByTestId('public-booking-page')).toBeInTheDocument();
    expect(screen.queryByTestId('polo-app-shell')).not.toBeInTheDocument();
    expect(screen.queryByRole('navigation', { name: /Primary Workspace Navigation/i })).not.toBeInTheDocument();

    await waitFor(() => {
      expect(screen.getByText(/30-Min Architecture & RFP Scoping Call/i)).toBeInTheDocument();
    });
  });

  it('renders /sign/:token strictly shell-less without AppShell or navigation rail', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn().mockResolvedValue(
        new Response(JSON.stringify(PREVIEW_SIGNATURE), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        }),
      ),
    );

    renderAppAt('/sign/demo-envelope-token');

    expect(screen.getByTestId('public-sign-page')).toBeInTheDocument();
    expect(screen.queryByTestId('polo-app-shell')).not.toBeInTheDocument();
    expect(screen.queryByRole('navigation', { name: /Primary Workspace Navigation/i })).not.toBeInTheDocument();

    await waitFor(() => {
      expect(screen.getByText(/Mutual Non-Disclosure Agreement/i)).toBeInTheDocument();
    });
  });

  it('switches light/dark theme and Arabic RTL locale cleanly inside AppShell', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn().mockImplementation(async (url: string) => {
        if (String(url).includes('/system/posture')) {
          return new Response(JSON.stringify(PREVIEW_SYSTEM_POSTURE), {
            status: 200,
            headers: { 'Content-Type': 'application/json' },
          });
        }
        return new Response(JSON.stringify(PREVIEW_DASHBOARD), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        });
      }),
    );

    renderAppAt('/');

    expect(screen.getByTestId('polo-app-shell')).toBeInTheDocument();
    await waitFor(() => {
      expect(screen.getByText(/^Weighted Pipeline$/i)).toBeInTheDocument();
    });

    // Toggle light -> dark theme
    const themeBtn = screen.getByRole('button', { name: /Switch to dark theme/i });
    fireEvent.click(themeBtn);
    expect(document.documentElement.getAttribute('data-theme')).toBe('dark');
    expect(window.localStorage.getItem(THEME_STORAGE_KEY)).toBe('dark');

    // Switch locale en -> ar (RTL)
    const localeSelect = screen.getByLabelText('Language');
    fireEvent.change(localeSelect, { target: { value: 'ar' } });
    expect(document.documentElement.getAttribute('lang')).toBe('ar');
    expect(document.documentElement.getAttribute('dir')).toBe('rtl');
    expect(window.localStorage.getItem(LOCALE_STORAGE_KEY)).toBe('ar');

    // Switch back ar -> fr (LTR)
    fireEvent.change(localeSelect, { target: { value: 'fr' } });
    expect(document.documentElement.getAttribute('lang')).toBe('fr');
    expect(document.documentElement.getAttribute('dir')).toBe('ltr');
  });

  it('fails loud on HTTP 503 instead of returning silent fake data when VITE_OFFLINE_PREVIEW is false', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn().mockResolvedValue(
        new Response(JSON.stringify({ error: 'SERUM policy cache unavailable' }), {
          status: 503,
          headers: { 'Content-Type': 'application/json' },
        }),
      ),
    );

    await expect(
      apiRequest('/dashboard/executive', {}, () => PREVIEW_DASHBOARD),
    ).rejects.toThrow(ApiError);
  });

  it('attaches automatic Idempotency-Key header on mutating POST/PATCH requests', async () => {
    const fetchMock = vi.fn().mockResolvedValue(
      new Response(JSON.stringify({ ok: true }), {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      }),
    );
    vi.stubGlobal('fetch', fetchMock);

    await apiRequest('/opportunities/opp-142/stage', {
      method: 'PATCH',
      body: { stageKey: 'closed_won' },
    });

    expect(fetchMock).toHaveBeenCalledTimes(1);
    const [, init] = fetchMock.mock.calls[0] as [string, RequestInit];
    const headers = init.headers as Record<string, string>;
    expect(headers['Idempotency-Key']).toMatch(
      /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i,
    );
  });
});
