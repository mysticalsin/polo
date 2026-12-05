import React from 'react';
import { AlertTriangle, CheckCircle2, Database, Globe, Inbox, RefreshCw, ShieldAlert, ShieldCheck } from 'lucide-react';
import type { NdaTier, ProvenanceSource } from '../lib/types';

export type BadgeTone = 'brand' | 'success' | 'warning' | 'danger' | 'info' | 'neutral';

const TONE_STYLES: Record<BadgeTone, React.CSSProperties> = {
  brand: { backgroundColor: 'var(--brand-primary-tint)', color: 'var(--brand-primary)' },
  success: { backgroundColor: 'var(--success-tint)', color: 'var(--success)' },
  warning: { backgroundColor: 'var(--warning-tint)', color: 'var(--warning)' },
  danger: { backgroundColor: 'var(--danger-tint)', color: 'var(--danger)' },
  info: { backgroundColor: 'var(--info-tint)', color: 'var(--info)' },
  neutral: { backgroundColor: 'var(--tag-gray-bg)', color: 'var(--tag-gray-fg)' },
};

export const StatusBadge: React.FC<{
  tone?: BadgeTone;
  children: React.ReactNode;
  className?: string;
}> = ({ tone = 'neutral', children, className = '' }) => (
  <span
    style={TONE_STYLES[tone]}
    className={`inline-flex items-center gap-1 rounded-full px-2.5 py-0.5 text-[11px] font-semibold tracking-tight whitespace-nowrap ${className}`}
  >
    {children}
  </span>
);

export const ProvenanceBadge: React.FC<{
  source: ProvenanceSource;
  provider?: string;
  confidenceBps?: number;
}> = ({ source, provider, confidenceBps }) => {
  if (source === 'override') {
    return (
      <StatusBadge tone="brand">
        <ShieldCheck className="h-3 w-3" aria-hidden="true" />
        <span>Human Override (Verified)</span>
      </StatusBadge>
    );
  }
  if (source === 'internal') {
    return (
      <StatusBadge tone="success">
        <Database className="h-3 w-3" aria-hidden="true" />
        <span>Internal · Odoo Golden Record</span>
      </StatusBadge>
    );
  }
  const conf = confidenceBps ? ` · ${Math.round(confidenceBps / 100)}%` : '';
  return (
    <StatusBadge tone="info">
      <Globe className="h-3 w-3" aria-hidden="true" />
      <span>External · {provider || 'Enrichment'}{conf}</span>
    </StatusBadge>
  );
};

export const NdaTierBadge: React.FC<{ tier: NdaTier }> = ({ tier }) => {
  if (tier === 'D') {
    return (
      <StatusBadge tone="danger">
        <ShieldAlert className="h-3.5 w-3.5" aria-hidden="true" />
        <span>NDA Tier-D · External AI Blocked</span>
      </StatusBadge>
    );
  }
  if (tier === 'C') {
    return (
      <StatusBadge tone="warning">
        <AlertTriangle className="h-3 w-3" aria-hidden="true" />
        <span>NDA Tier-C · Restricted</span>
      </StatusBadge>
    );
  }
  return (
    <StatusBadge tone="neutral">
      <CheckCircle2 className="h-3 w-3" aria-hidden="true" />
      <span>NDA Tier-{tier}</span>
    </StatusBadge>
  );
};

export const LoadingState: React.FC<{ label?: string; rows?: number }> = ({
  label = 'Loading workspace data...',
  rows = 4,
}) => (
  <div role="status" aria-live="polite" className="polo-card p-6 space-y-4">
    <div className="flex items-center gap-2 text-sm" style={{ color: 'var(--fg-secondary)' }}>
      <RefreshCw className="h-4 w-4 animate-spin" aria-hidden="true" />
      <span>{label}</span>
    </div>
    <div className="space-y-3" aria-hidden="true">
      {Array.from({ length: rows }).map((_, i) => (
        <div
          key={i}
          className="h-10 rounded-md animate-pulse"
          style={{ backgroundColor: 'var(--surface-sunken)' }}
        />
      ))}
    </div>
  </div>
);

export const ErrorState: React.FC<{
  title?: string;
  message: string;
  onRetry?: () => void;
}> = ({ title = 'Unable to load live data from polo-gateway', message, onRetry }) => (
  <div
    role="alert"
    className="polo-card p-6 flex flex-col sm:flex-row items-start sm:items-center justify-between gap-4"
    style={{ borderColor: 'var(--danger)', backgroundColor: 'var(--danger-tint)' }}
  >
    <div className="flex items-start gap-3">
      <AlertTriangle className="h-5 w-5 shrink-0 mt-0.5" style={{ color: 'var(--danger)' }} aria-hidden="true" />
      <div>
        <h3 className="text-sm font-semibold" style={{ color: 'var(--danger)' }}>
          {title}
        </h3>
        <p className="text-xs mt-1" style={{ color: 'var(--fg-primary)' }}>
          {message}
        </p>
      </div>
    </div>
    {onRetry && (
      <button
        type="button"
        onClick={onRetry}
        className="polo-btn-secondary px-3 py-2 text-xs inline-flex items-center gap-1.5 shrink-0"
      >
        <RefreshCw className="h-3.5 w-3.5" aria-hidden="true" />
        Retry
      </button>
    )}
  </div>
);

export const EmptyState: React.FC<{
  title: string;
  description: string;
  action?: React.ReactNode;
}> = ({ title, description, action }) => (
  <div className="polo-card p-10 text-center flex flex-col items-center justify-center gap-3">
    <div
      className="h-11 w-11 rounded-full flex items-center justify-center"
      style={{ backgroundColor: 'var(--surface-sunken)', color: 'var(--fg-secondary)' }}
    >
      <Inbox className="h-5 w-5" aria-hidden="true" />
    </div>
    <div>
      <h3 className="text-sm font-semibold" style={{ color: 'var(--fg-primary)' }}>
        {title}
      </h3>
      <p className="text-xs mt-1 max-w-md" style={{ color: 'var(--fg-secondary)' }}>
        {description}
      </p>
    </div>
    {action}
  </div>
);
