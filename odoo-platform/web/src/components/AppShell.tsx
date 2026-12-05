import React, { useEffect, useMemo, useState } from 'react';
import { NavLink, useLocation, useNavigate } from 'react-router-dom';
import {
  Briefcase,
  Building2,
  Command,
  ExternalLink,
  FileSearch,
  Globe,
  Kanban,
  LayoutDashboard,
  Moon,
  Scale,
  Search,
  ShieldCheck,
  Sun,
  Wifi,
  WifiOff,
  X,
} from 'lucide-react';
import { connectRealtimeSocket, isOfflinePreviewEnabled, odooDeepLink } from '../lib/api';
import { SUPPORTED_LOCALES, useI18n, type SupportedLocale } from '../lib/i18n';
import { useTheme } from '../lib/theme';

interface NavItem {
  to: string;
  labelKey:
    | 'nav.dashboard'
    | 'nav.accounts'
    | 'nav.pipeline'
    | 'nav.bidMatrix'
    | 'nav.rfp'
    | 'nav.kam'
    | 'nav.serum';
  icon: React.ComponentType<{ className?: string }>;
  keywords: string;
}

const NAV_ITEMS: readonly NavItem[] = [
  { to: '/', labelKey: 'nav.dashboard', icon: LayoutDashboard, keywords: 'kpi executive dashboard home' },
  { to: '/accounts', labelKey: 'nav.accounts', icon: Building2, keywords: 'account 360 partner msa governance signals' },
  { to: '/pipeline', labelKey: 'nav.pipeline', icon: Kanban, keywords: 'opportunities kanban deals opp stages' },
  { to: '/bid-matrix', labelKey: 'nav.bidMatrix', icon: Scale, keywords: 'bid no bid matrix go score memos' },
  { to: '/rfp', labelKey: 'nav.rfp', icon: FileSearch, keywords: 'rfp workspace bidfact sse gates compliance nda' },
  { to: '/kam', labelKey: 'nav.kam', icon: Briefcase, keywords: 'kam key account initiatives drafts handoff abc' },
  { to: '/serum', labelKey: 'nav.serum', icon: ShieldCheck, keywords: 'serum ai governance mcp tools gdpr connectors' },
];

const ODOO_SHORTCUTS = [
  { label: 'Odoo CRM Pipeline', href: odooDeepLink('crm.lead') },
  { label: 'Contacts & Companies', href: odooDeepLink('res.partner') },
  { label: 'Customer Success Kanban', href: odooDeepLink('polo.cs.subscription') },
  { label: 'Service Desk Cases', href: odooDeepLink('polo.service.case') },
  { label: 'Calendar & Bookings', href: odooDeepLink('calendar.event') },
  { label: 'GDPR Art. 17/20 Console', href: odooDeepLink('polo.gdpr.erasure.log') },
];

export const AppShell: React.FC<{ children: React.ReactNode }> = ({ children }) => {
  const { theme, toggleTheme } = useTheme();
  const { locale, setLocale, t } = useI18n();
  const navigate = useNavigate();
  const location = useLocation();

  const [paletteOpen, setPaletteOpen] = useState(false);
  const [paletteQuery, setPaletteQuery] = useState('');
  const [odooMenuOpen, setOdooMenuOpen] = useState(false);
  const [wsStatus, setWsStatus] = useState<'connecting' | 'connected' | 'offline'>('offline');

  useEffect(() => {
    return connectRealtimeSocket(
      () => {},
      (status) => setWsStatus(status),
    );
  }, []);

  useEffect(() => {
    const onKeyDown = (event: KeyboardEvent) => {
      if ((event.metaKey || event.ctrlKey) && event.key.toLowerCase() === 'k') {
        event.preventDefault();
        setPaletteOpen((prev) => !prev);
      } else if (event.key === 'Escape') {
        setPaletteOpen(false);
        setOdooMenuOpen(false);
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, []);

  const currentNav = useMemo(
    () =>
      NAV_ITEMS.find((item) =>
        item.to === '/' ? location.pathname === '/' : location.pathname.startsWith(item.to),
      ) ?? NAV_ITEMS[0],
    [location.pathname],
  );

  const filteredCommands = useMemo(() => {
    const q = paletteQuery.trim().toLowerCase();
    const internal = NAV_ITEMS.map((item) => ({
      id: item.to,
      label: t(item.labelKey),
      section: 'Pre-Sales Cockpit',
      keywords: `${t(item.labelKey)} ${item.keywords}`.toLowerCase(),
      action: () => {
        navigate(item.to);
        setPaletteOpen(false);
        setPaletteQuery('');
      },
    }));
    const external = ODOO_SHORTCUTS.map((s) => ({
      id: s.href,
      label: s.label,
      section: 'Odoo 18 Back-Office',
      keywords: `odoo ${s.label}`.toLowerCase(),
      action: () => {
        window.open(s.href, '_blank', 'noopener,noreferrer');
        setPaletteOpen(false);
        setPaletteQuery('');
      },
    }));
    const all = [...internal, ...external];
    if (!q) return all;
    return all.filter((item) => item.keywords.includes(q));
  }, [paletteQuery, t, navigate]);

  const offlinePreview = isOfflinePreviewEnabled();

  return (
    <div
      data-testid="polo-app-shell"
      className="min-h-screen flex"
      style={{ backgroundColor: 'var(--surface-page)', color: 'var(--fg-primary)' }}
    >
      {/* 56px Signature Apple-HIG Navigation Rail */}
      <nav
        aria-label="Primary Workspace Navigation"
        className="w-[56px] shrink-0 border-e flex flex-col items-center py-3 gap-2 sticky top-0 h-screen z-30"
        style={{
          backgroundColor: 'var(--surface-sidebar)',
          borderColor: 'var(--border-default)',
        }}
      >
        <button
          type="button"
          onClick={() => navigate('/')}
          title="Polo PreSales Cockpit"
          aria-label="Polo PreSales Home"
          className="h-9 w-9 rounded-lg flex items-center justify-center font-bold text-sm mb-2"
          style={{
            backgroundColor: 'var(--brand-primary)',
            color: 'var(--fg-on-brand)',
          }}
        >
          P
        </button>

        <div className="flex flex-col items-center gap-1.5 flex-1">
          {NAV_ITEMS.map((item) => {
            const Icon = item.icon;
            const label = t(item.labelKey);
            return (
              <NavLink
                key={item.to}
                to={item.to}
                end={item.to === '/'}
                title={label}
                aria-label={label}
                className="h-10 w-10 rounded-lg flex items-center justify-center transition-colors"
                style={({ isActive }) => ({
                  backgroundColor: isActive ? 'var(--sidebar-active)' : 'transparent',
                  color: isActive ? 'var(--brand-primary)' : 'var(--sidebar-fg)',
                })}
              >
                <Icon className="h-[18px] w-[18px]" aria-hidden="true" />
              </NavLink>
            );
          })}
        </div>

        <a
          href={odooDeepLink()}
          target="_blank"
          rel="noreferrer"
          title={t('nav.odooBackOffice')}
          aria-label={t('nav.odooBackOffice')}
          className="h-10 w-10 rounded-lg flex items-center justify-center border"
          style={{
            borderColor: 'var(--border-default)',
            color: 'var(--fg-secondary)',
          }}
        >
          <ExternalLink className="h-4 w-4" aria-hidden="true" />
        </a>
      </nav>

      {/* Main Column */}
      <div className="flex-1 min-w-0 flex flex-col">
        {/* Centered Header / Topbar (56px) */}
        <header
          className="h-[56px] sticky top-0 z-20 border-b px-4 sm:px-6 flex items-center justify-between gap-3"
          style={{
            backgroundColor: 'var(--surface-card)',
            borderColor: 'var(--border-default)',
          }}
        >
          <div className="flex items-center gap-3 min-w-0">
            <span className="text-sm font-semibold truncate">{t(currentNav.labelKey)}</span>
            <span
              className="hidden md:inline-flex items-center gap-1.5 text-[11px] px-2 py-0.5 rounded-full"
              style={{
                backgroundColor:
                  wsStatus === 'connected' ? 'var(--success-tint)' : 'var(--tag-gray-bg)',
                color: wsStatus === 'connected' ? 'var(--success)' : 'var(--fg-secondary)',
              }}
              title="Realtime WebSocket (/api/realtime)"
            >
              {wsStatus === 'connected' ? (
                <Wifi className="h-3 w-3" aria-hidden="true" />
              ) : (
                <WifiOff className="h-3 w-3" aria-hidden="true" />
              )}
              <span>
                {offlinePreview ? 'Offline Preview' : wsStatus === 'connected' ? 'Realtime Live' : 'REST Ready'}
              </span>
            </span>
          </div>

          {/* Center ⌘K Trigger */}
          <button
            type="button"
            onClick={() => setPaletteOpen(true)}
            aria-label={t('topbar.commandPalette')}
            className="polo-input hidden sm:flex items-center justify-between gap-3 px-3 py-1.5 w-full max-w-md text-xs text-start"
          >
            <span className="flex items-center gap-2 truncate" style={{ color: 'var(--fg-secondary)' }}>
              <Search className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
              <span className="truncate">{t('topbar.searchPlaceholder')}</span>
            </span>
            <kbd
              className="px-1.5 py-0.5 rounded text-[10px] font-mono shrink-0"
              style={{
                backgroundColor: 'var(--surface-sunken)',
                color: 'var(--fg-secondary)',
              }}
            >
              ⌘K
            </kbd>
          </button>

          {/* Right Utilities: Locale, Theme, Odoo Switcher */}
          <div className="flex items-center gap-2 shrink-0">
            <label className="inline-flex items-center gap-1 text-xs">
              <Globe className="h-3.5 w-3.5" style={{ color: 'var(--fg-secondary)' }} aria-hidden="true" />
              <span className="sr-only">Language</span>
              <select
                aria-label="Language"
                value={locale}
                onChange={(e) => setLocale(e.target.value as SupportedLocale)}
                className="polo-input text-xs py-1 px-2"
              >
                {SUPPORTED_LOCALES.map((loc) => (
                  <option key={loc.code} value={loc.code}>
                    {loc.nativeLabel}
                  </option>
                ))}
              </select>
            </label>

            <button
              type="button"
              onClick={toggleTheme}
              aria-label={theme === 'dark' ? t('topbar.themeLight') : t('topbar.themeDark')}
              title={theme === 'dark' ? t('topbar.themeLight') : t('topbar.themeDark')}
              className="polo-btn-secondary p-2 inline-flex items-center justify-center"
            >
              {theme === 'dark' ? (
                <Sun className="h-4 w-4" aria-hidden="true" />
              ) : (
                <Moon className="h-4 w-4" aria-hidden="true" />
              )}
            </button>

            <div className="relative">
              <button
                type="button"
                onClick={() => setOdooMenuOpen((prev) => !prev)}
                aria-expanded={odooMenuOpen}
                className="polo-btn-secondary px-2.5 py-1.5 text-xs inline-flex items-center gap-1.5"
              >
                <span>{t('topbar.openOdoo')}</span>
                <ExternalLink className="h-3 w-3" aria-hidden="true" />
              </button>
              {odooMenuOpen && (
                <div
                  role="menu"
                  className="absolute end-0 mt-2 w-60 rounded-lg border py-1 z-40"
                  style={{
                    backgroundColor: 'var(--surface-card)',
                    borderColor: 'var(--border-default)',
                    boxShadow: 'var(--shadow-md)',
                  }}
                >
                  <div
                    className="px-3 py-1.5 text-[11px] font-semibold uppercase tracking-wider"
                    style={{ color: 'var(--fg-tertiary)' }}
                  >
                    Odoo 18 Community Web Client
                  </div>
                  {ODOO_SHORTCUTS.map((link) => (
                    <a
                      key={link.href}
                      href={link.href}
                      target="_blank"
                      rel="noreferrer"
                      role="menuitem"
                      onClick={() => setOdooMenuOpen(false)}
                      className="flex items-center justify-between px-3 py-2 text-xs hover:underline"
                      style={{ color: 'var(--fg-primary)' }}
                    >
                      <span>{link.label}</span>
                      <ExternalLink className="h-3 w-3 opacity-60" aria-hidden="true" />
                    </a>
                  ))}
                </div>
              )}
            </div>
          </div>
        </header>

        {/* Main Centered Content Canvas */}
        <main className="flex-1 w-full max-w-[1440px] mx-auto px-4 sm:px-6 lg:px-8 py-6">
          {children}
        </main>
      </div>

      {/* ⌘K Global Command Palette */}
      {paletteOpen && (
        <div
          role="dialog"
          aria-modal="true"
          aria-label={t('topbar.commandPalette')}
          className="fixed inset-0 z-50 flex items-start justify-center pt-20 px-4"
        >
          <div
            className="fixed inset-0"
            style={{ backgroundColor: 'var(--surface-overlay)' }}
            onClick={() => setPaletteOpen(false)}
            aria-hidden="true"
          />
          <div
            className="relative z-10 w-full max-w-lg rounded-xl border overflow-hidden"
            style={{
              backgroundColor: 'var(--surface-card)',
              borderColor: 'var(--border-default)',
              boxShadow: 'var(--shadow-lg)',
            }}
          >
            <div
              className="flex items-center gap-2 px-4 py-3 border-b"
              style={{ borderColor: 'var(--border-default)' }}
            >
              <Command className="h-4 w-4" style={{ color: 'var(--brand-primary)' }} aria-hidden="true" />
              <input
                type="text"
                autoFocus
                value={paletteQuery}
                onChange={(e) => setPaletteQuery(e.target.value)}
                placeholder={t('topbar.searchPlaceholder')}
                className="flex-1 bg-transparent text-sm outline-none"
                style={{ color: 'var(--fg-primary)' }}
              />
              <button
                type="button"
                onClick={() => setPaletteOpen(false)}
                aria-label="Close command palette"
                className="p-1 rounded"
                style={{ color: 'var(--fg-secondary)' }}
              >
                <X className="h-4 w-4" aria-hidden="true" />
              </button>
            </div>
            <div className="max-h-80 overflow-y-auto p-2 space-y-1">
              {filteredCommands.length === 0 ? (
                <div className="p-6 text-center text-xs" style={{ color: 'var(--fg-secondary)' }}>
                  No matching workspaces or Odoo modules.
                </div>
              ) : (
                filteredCommands.map((cmd) => (
                  <button
                    key={cmd.id}
                    type="button"
                    onClick={cmd.action}
                    className="w-full flex items-center justify-between px-3 py-2.5 rounded-lg text-xs text-start hover:opacity-90"
                    style={{ backgroundColor: 'var(--surface-soft)', color: 'var(--fg-primary)' }}
                  >
                    <span className="font-medium">{cmd.label}</span>
                    <span className="text-[11px]" style={{ color: 'var(--fg-secondary)' }}>
                      {cmd.section}
                    </span>
                  </button>
                ))
              )}
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
