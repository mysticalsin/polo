import React, { useEffect, useMemo, useRef, useState } from 'react';
import { NavLink, useLocation, useNavigate } from 'react-router-dom';
import {
  Briefcase,
  Building2,
  Command,
  Database,
  ExternalLink,
  FileSearch,
  Globe,
  Kanban,
  LayoutDashboard,
  Lock,
  Moon,
  Scale,
  Search,
  ShieldCheck,
  Sun,
  Wifi,
  WifiOff,
  X,
} from 'lucide-react';
import {
  connectRealtimeSocket,
  dispatchRealtimeInvalidation,
  isOfflinePreviewEnabled,
  odooDeepLink,
  poloApi,
  prefetchRoute,
} from '../lib/api';
import { SUPPORTED_LOCALES, useI18n, type SupportedLocale } from '../lib/i18n';
import { useTheme } from '../lib/theme';
import type { DeploymentMode, SystemPosture } from '../lib/types';
import { useToast } from './Toaster';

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
  { to: '/serum', labelKey: 'nav.serum', icon: ShieldCheck, keywords: 'serum ai governance mcp tools gdpr approvals audit chain' },
];

const ODOO_SHORTCUTS = [
  { label: 'Odoo CRM Pipeline', href: odooDeepLink('crm.lead') },
  { label: 'Contacts & Companies', href: odooDeepLink('res.partner') },
  { label: 'Customer Success Kanban', href: odooDeepLink('polo.cs.subscription') },
  { label: 'Service Desk Cases', href: odooDeepLink('polo.service.case') },
  { label: 'Calendar & Bookings', href: odooDeepLink('calendar.event') },
  { label: 'GDPR Erasure & Export Log', href: odooDeepLink('polo.gdpr.erasure.log') },
];

const DEPLOYMENT_MODE_META: Record<
  DeploymentMode,
  { label: string; bg: string; fg: string; border: string; icon: React.ComponentType<{ className?: string }> }
> = {
  onprem_airgapped: {
    label: 'Air-Gapped On-Prem · Zero Egress',
    bg: 'var(--brand-primary-tint)',
    fg: 'var(--brand-fg)',
    border: 'var(--brand-fg)',
    icon: ShieldCheck,
  },
  saas_silo: {
    label: 'SaaS Silo · Dedicated DB',
    bg: 'var(--info-tint)',
    fg: 'var(--info)',
    border: 'var(--info)',
    icon: Database,
  },
  saas_pooled: {
    label: 'SaaS Pooled · RLS Enforced',
    bg: 'var(--tag-gray-bg)',
    fg: 'var(--fg-primary)',
    border: 'var(--border-default)',
    icon: Lock,
  },
};

export const AppShell: React.FC<{ children: React.ReactNode }> = ({ children }) => {
  const { theme, toggleTheme } = useTheme();
  const { locale, setLocale, t } = useI18n();
  const toast = useToast();
  const navigate = useNavigate();
  const location = useLocation();

  const [paletteOpen, setPaletteOpen] = useState(false);
  const [paletteQuery, setPaletteQuery] = useState('');
  const [paletteIndex, setPaletteIndex] = useState(0);
  const [odooMenuOpen, setOdooMenuOpen] = useState(false);
  const [postureOpen, setPostureOpen] = useState(false);
  const [wsStatus, setWsStatus] = useState<'connecting' | 'connected' | 'offline'>('offline');
  const [posture, setPosture] = useState<SystemPosture>({
    deploymentMode: 'saas_pooled',
    rlsEnforced: true,
    isolationTier: 'Row-Level Security Enforced',
    externalEgressBlocked: false,
    encryptionVersion: 'enc:v2',
  });
  const [verifyingChain, setVerifyingChain] = useState(false);

  const odooMenuRef = useRef<HTMLDivElement | null>(null);
  const postureMenuRef = useRef<HTMLDivElement | null>(null);
  const paletteInputRef = useRef<HTMLInputElement | null>(null);
  const prevFocusRef = useRef<HTMLElement | null>(null);

  const shortcutLabel = useMemo(() => {
    if (typeof navigator !== 'undefined' && /Mac|iPhone|iPad/i.test(navigator.platform || '')) {
      return '⌘K';
    }
    return 'Ctrl K';
  }, []);

  // Wire live WebSocket messages to surgical SWR cache invalidation
  useEffect(() => {
    return connectRealtimeSocket(
      (msg) => dispatchRealtimeInvalidation(msg),
      (status) => setWsStatus(status),
    );
  }, []);

  // Load Tenant Isolation & Deployment Posture with graceful fallback
  useEffect(() => {
    const controller = new AbortController();
    poloApi
      .getSystemPosture(controller.signal)
      .then((res) => {
        if (!controller.signal.aborted && res?.deploymentMode) {
          setPosture(res);
        }
      })
      .catch(() => {
        // Keep safe default posture indicator if endpoint unavailable
      });
    return () => controller.abort();
  }, []);

  // Outside-click dismissal for origin-aware popovers
  useEffect(() => {
    if (!odooMenuOpen && !postureOpen) return;
    const onPointerDown = (event: PointerEvent) => {
      const target = event.target as Node;
      if (odooMenuOpen && odooMenuRef.current && !odooMenuRef.current.contains(target)) {
        setOdooMenuOpen(false);
      }
      if (postureOpen && postureMenuRef.current && !postureMenuRef.current.contains(target)) {
        setPostureOpen(false);
      }
    };
    document.addEventListener('pointerdown', onPointerDown);
    return () => document.removeEventListener('pointerdown', onPointerDown);
  }, [odooMenuOpen, postureOpen]);

  const openPalette = () => {
    prevFocusRef.current = document.activeElement as HTMLElement | null;
    setPaletteQuery('');
    setPaletteIndex(0);
    setPaletteOpen(true);
    queueMicrotask(() => paletteInputRef.current?.focus());
  };

  const closePalette = () => {
    setPaletteOpen(false);
    setPaletteQuery('');
    setPaletteIndex(0);
    prevFocusRef.current?.focus?.();
  };

  useEffect(() => {
    const onKeyDown = (event: KeyboardEvent) => {
      if ((event.metaKey || event.ctrlKey) && event.key.toLowerCase() === 'k') {
        event.preventDefault();
        setPaletteOpen((prev) => {
          if (prev) {
            prevFocusRef.current?.focus?.();
            return false;
          }
          prevFocusRef.current = document.activeElement as HTMLElement | null;
          setPaletteQuery('');
          setPaletteIndex(0);
          queueMicrotask(() => paletteInputRef.current?.focus());
          return true;
        });
      } else if (event.key === 'Escape') {
        setOdooMenuOpen(false);
        setPostureOpen(false);
        setPaletteOpen((prev) => {
          if (prev) prevFocusRef.current?.focus?.();
          return false;
        });
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, []);

  const handleQuickVerifyChain = async () => {
    setVerifyingChain(true);
    try {
      const res = await poloApi.verifyAuditChain();
      if (res.valid) {
        toast.success(
          `Audit chain verified (${res.checkedCount} immutable entries · Head ${res.headHash.slice(0, 12)}).`,
        );
      } else {
        toast.error(
          `Audit chain break detected at ${res.brokenEntryUuid || 'unknown entry'}. ${res.detail || ''}`,
        );
      }
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Unable to verify audit chain');
    } finally {
      setVerifyingChain(false);
    }
  };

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
        closePalette();
      },
    }));
    const governance = [
      {
        id: 'cmd:verify-chain',
        label: 'Verify Cryptographic Audit Chain',
        section: 'Governance',
        keywords: 'verify audit chain integrity hash governance'.toLowerCase(),
        action: () => {
          closePalette();
          void handleQuickVerifyChain();
        },
      },
      {
        id: 'cmd:4eyes-queue',
        label: 'Open 4-Eyes Approval Queue',
        section: 'Governance',
        keywords: '4-eyes maker checker approval queue governance'.toLowerCase(),
        action: () => {
          navigate('/serum');
          closePalette();
        },
      },
    ];
    const external = ODOO_SHORTCUTS.map((s) => ({
      id: s.href,
      label: s.label,
      section: 'Odoo 18 Back-Office',
      keywords: `odoo ${s.label}`.toLowerCase(),
      action: () => {
        window.open(s.href, '_blank', 'noopener,noreferrer');
        closePalette();
      },
    }));
    const all = [...internal, ...governance, ...external];
    if (!q) return all;
    return all.filter((item) => item.keywords.includes(q));
  }, [paletteQuery, t, navigate]);

  const onPaletteKeyDown = (event: React.KeyboardEvent<HTMLInputElement>) => {
    if (event.key === 'ArrowDown') {
      event.preventDefault();
      if (filteredCommands.length > 0) {
        setPaletteIndex((prev) => (prev + 1) % filteredCommands.length);
      }
    } else if (event.key === 'ArrowUp') {
      event.preventDefault();
      if (filteredCommands.length > 0) {
        setPaletteIndex((prev) => (prev - 1 + filteredCommands.length) % filteredCommands.length);
      }
    } else if (event.key === 'Enter') {
      event.preventDefault();
      const target = filteredCommands[paletteIndex];
      if (target) target.action();
    } else if (event.key === 'Escape') {
      event.preventDefault();
      closePalette();
    }
  };

  const offlinePreview = isOfflinePreviewEnabled();
  const modeMeta = DEPLOYMENT_MODE_META[posture.deploymentMode] ?? DEPLOYMENT_MODE_META.saas_pooled;
  const ModeIcon = modeMeta.icon;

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
          className="polo-pressable h-9 w-9 rounded-lg flex items-center justify-center font-bold text-sm mb-2"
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
                onMouseEnter={() => prefetchRoute(item.to)}
                onFocus={() => prefetchRoute(item.to)}
                className="polo-nav-link polo-pressable h-10 w-10 rounded-lg flex items-center justify-center"
                style={({ isActive }) => ({
                  backgroundColor: isActive ? 'var(--sidebar-active)' : 'transparent',
                  color: isActive ? 'var(--brand-fg)' : 'var(--sidebar-fg)',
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
          className="polo-pressable h-10 w-10 rounded-lg flex items-center justify-center border"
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
          <div className="flex items-center gap-2.5 min-w-0">
            <span className="text-sm font-semibold truncate">{t(currentNav.labelKey)}</span>

            {/* Tenant Isolation & Deployment Posture Pill + Origin-Anchored Popover */}
            <div className="relative hidden lg:block" ref={postureMenuRef}>
              <button
                type="button"
                data-testid="deployment-posture-pill"
                aria-expanded={postureOpen}
                aria-haspopup="dialog"
                onClick={() => setPostureOpen((prev) => !prev)}
                className="polo-pressable inline-flex items-center gap-1.5 text-[11px] font-semibold px-2.5 py-1 rounded-full border whitespace-nowrap"
                style={{
                  backgroundColor: modeMeta.bg,
                  color: modeMeta.fg,
                  borderColor: modeMeta.border,
                }}
              >
                <ModeIcon className="h-3 w-3 shrink-0" aria-hidden="true" />
                <span>{modeMeta.label}</span>
              </button>

              {postureOpen && (
                <div
                  role="dialog"
                  aria-label="Tenant isolation and deployment posture"
                  className="polo-popover polo-popover-start absolute start-0 mt-2 w-72 rounded-xl border p-4 z-40 space-y-3 text-xs"
                  style={{
                    backgroundColor: 'var(--surface-card)',
                    borderColor: 'var(--border-default)',
                    boxShadow: 'var(--shadow-lg)',
                  }}
                >
                  <div className="flex items-center justify-between">
                    <span className="font-semibold">Security &amp; Isolation Posture</span>
                    <span className="font-mono text-[11px] polo-brand-text">{posture.encryptionVersion}</span>
                  </div>
                  <dl className="space-y-1.5 text-[11px]">
                    <div className="flex justify-between gap-2">
                      <dt style={{ color: 'var(--fg-secondary)' }}>Deployment</dt>
                      <dd className="font-medium m-0">{modeMeta.label}</dd>
                    </div>
                    <div className="flex justify-between gap-2">
                      <dt style={{ color: 'var(--fg-secondary)' }}>Database RLS</dt>
                      <dd className="font-medium m-0">
                        {posture.rlsEnforced ? 'FORCE RLS Active' : 'Company Domain'}
                      </dd>
                    </div>
                    <div className="flex justify-between gap-2">
                      <dt style={{ color: 'var(--fg-secondary)' }}>External Egress</dt>
                      <dd className="font-medium m-0">
                        {posture.externalEgressBlocked ? 'Blocked (Zero Egress)' : 'Policy-Gated'}
                      </dd>
                    </div>
                  </dl>
                  <div
                    className="pt-2.5 border-t flex items-center gap-2"
                    style={{ borderColor: 'var(--border-subtle)' }}
                  >
                    <button
                      type="button"
                      disabled={verifyingChain}
                      onClick={() => void handleQuickVerifyChain()}
                      className="polo-btn-primary flex-1 px-2.5 py-1.5 text-[11px]"
                    >
                      {verifyingChain ? 'Verifying...' : 'Verify Audit Chain'}
                    </button>
                    <button
                      type="button"
                      onClick={() => {
                        setPostureOpen(false);
                        navigate('/serum');
                      }}
                      className="polo-btn-secondary px-2.5 py-1.5 text-[11px]"
                    >
                      4-Eyes Queue
                    </button>
                  </div>
                </div>
              )}
            </div>

            <span
              className="hidden xl:inline-flex items-center gap-1.5 text-[11px] px-2 py-0.5 rounded-full"
              style={{
                backgroundColor:
                  wsStatus === 'connected' ? 'var(--success-tint)' : 'var(--tag-gray-bg)',
                color: wsStatus === 'connected' ? 'var(--success)' : 'var(--fg-secondary)',
              }}
              title="Live update stream"
            >
              {wsStatus === 'connected' ? (
                <Wifi className="h-3 w-3" aria-hidden="true" />
              ) : (
                <WifiOff className="h-3 w-3" aria-hidden="true" />
              )}
              <span>
                {offlinePreview ? 'Offline Preview' : wsStatus === 'connected' ? 'Live Sync' : 'Ready'}
              </span>
            </span>
          </div>

          {/* Center ⌘K Trigger */}
          <button
            type="button"
            onClick={openPalette}
            aria-label={t('topbar.commandPalette')}
            className="polo-input polo-pressable hidden sm:flex items-center justify-between gap-3 px-3 py-1.5 w-full max-w-md text-xs text-start"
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
              {shortcutLabel}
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

            <div className="relative" ref={odooMenuRef}>
              <button
                type="button"
                onClick={() => setOdooMenuOpen((prev) => !prev)}
                aria-expanded={odooMenuOpen}
                aria-haspopup="menu"
                className="polo-btn-secondary px-2.5 py-1.5 text-xs inline-flex items-center gap-1.5"
              >
                <span>{t('topbar.openOdoo')}</span>
                <ExternalLink className="h-3 w-3" aria-hidden="true" />
              </button>
              {odooMenuOpen && (
                <div
                  role="menu"
                  className="polo-popover absolute end-0 mt-2 w-60 rounded-lg border py-1 z-40"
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
                    Odoo 18 Web Client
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

      {/* 0ms Instant ⌘K Global Command Palette (Zero Open/Close Animation + Roving Arrow/Enter Nav) */}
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
            onClick={closePalette}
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
              <Command className="h-4 w-4" style={{ color: 'var(--brand-fg)' }} aria-hidden="true" />
              <input
                ref={paletteInputRef}
                type="text"
                autoFocus
                value={paletteQuery}
                onChange={(e) => {
                  setPaletteQuery(e.target.value);
                  setPaletteIndex(0);
                }}
                onKeyDown={onPaletteKeyDown}
                placeholder={t('topbar.searchPlaceholder')}
                className="flex-1 bg-transparent text-sm outline-none"
                style={{ color: 'var(--fg-primary)' }}
              />
              <button
                type="button"
                onClick={closePalette}
                aria-label="Close command palette"
                className="polo-pressable p-1 rounded"
                style={{ color: 'var(--fg-secondary)' }}
              >
                <X className="h-4 w-4" aria-hidden="true" />
              </button>
            </div>
            <div className="max-h-80 overflow-y-auto p-2 space-y-1" role="listbox">
              {filteredCommands.length === 0 ? (
                <div className="p-6 text-center text-xs" style={{ color: 'var(--fg-secondary)' }}>
                  No matching workspaces, actions, or Odoo modules.
                </div>
              ) : (
                filteredCommands.map((cmd, index) => {
                  const selected = index === paletteIndex;
                  return (
                    <button
                      key={cmd.id}
                      type="button"
                      role="option"
                      aria-selected={selected}
                      onMouseEnter={() => setPaletteIndex(index)}
                      onClick={cmd.action}
                      className="w-full flex items-center justify-between px-3 py-2.5 rounded-lg text-xs text-start"
                      style={{
                        backgroundColor: selected ? 'var(--brand-primary-tint)' : 'var(--surface-soft)',
                        color: selected ? 'var(--brand-fg)' : 'var(--fg-primary)',
                      }}
                    >
                      <span className="font-medium">{cmd.label}</span>
                      <span className="text-[11px]" style={{ color: 'var(--fg-secondary)' }}>
                        {cmd.section}
                      </span>
                    </button>
                  );
                })
              )}
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
