import React from 'react';
import { Link } from 'react-router-dom';
import {
  Activity,
  ArrowUpRight,
  Clock,
  ExternalLink,
  Layers,
  ShieldCheck,
  Target,
  TrendingUp,
} from 'lucide-react';
import { odooDeepLink, poloApi, usePoloQuery } from '../lib/api';
import { useI18n } from '../lib/i18n';
import { formatMicros, toBigIntMicros } from '../lib/micros';
import { ErrorState, LoadingState, StatusBadge } from '../components/StateViews';

export const DashboardPage: React.FC = () => {
  const { t, locale } = useI18n();
  const { data, loading, error, reload } = usePoloQuery('dashboard', (signal) =>
    poloApi.getDashboard(signal),
  );

  if (loading && !data) return <LoadingState label={t('common.loading')} variant="dashboard" />;
  if (error || !data) {
    return (
      <ErrorState
        message={error || 'Dashboard summary unavailable'}
        onRetry={() => void reload()}
      />
    );
  }

  const maxStageMicros = data.stageBreakdown.reduce(
    (max, item) => {
      const val = toBigIntMicros(item.valueMicros);
      return val > max ? val : max;
    },
    1n,
  );

  const serumTone =
    data.serumStatus === 'healthy'
      ? 'success'
      : data.serumStatus === 'degraded'
        ? 'warning'
        : 'danger';

  return (
    <div className="space-y-6">
      {/* Centered Header + Freshness Ribbon + Governance Badge */}
      <div className="flex flex-col md:flex-row md:items-end justify-between gap-4">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight">{t('dashboard.title')}</h1>
          <p className="text-sm mt-1" style={{ color: 'var(--fg-secondary)' }}>
            {t('dashboard.subtitle')}
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <StatusBadge tone="neutral" className="tabular-nums">
            <Clock className="h-3 w-3" aria-hidden="true" />
            <span>Updated {new Date(data.freshnessUpdatedAt).toLocaleTimeString()}</span>
          </StatusBadge>
          <Link to="/serum" className="no-underline">
            <StatusBadge tone={serumTone}>
              <ShieldCheck className="h-3.5 w-3.5" aria-hidden="true" />
              <span>
                AI Governance ({data.serumEnvironment}): {data.serumStatus.toUpperCase()}
              </span>
            </StatusBadge>
          </Link>
          <a
            href={odooDeepLink('crm.lead')}
            target="_blank"
            rel="noreferrer"
            className="polo-btn-secondary px-3 py-1.5 text-xs inline-flex items-center gap-1.5"
          >
            <span>Open Odoo Analytics</span>
            <ExternalLink className="h-3.5 w-3.5" aria-hidden="true" />
          </a>
        </div>
      </div>

      {/* Executive KPI Strip */}
      <section aria-label="Executive KPIs" className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-4">
        <div className="polo-card p-5 space-y-2">
          <div className="flex items-center justify-between text-xs" style={{ color: 'var(--fg-secondary)' }}>
            <span>Weighted Pipeline</span>
            <TrendingUp className="h-4 w-4 polo-brand-text" aria-hidden="true" />
          </div>
          <div className="text-2xl font-semibold tabular-nums">
            {formatMicros(data.weightedPipelineMicros, { currency: data.currency, locale })}
          </div>
          <div className="text-xs tabular-nums" style={{ color: 'var(--fg-secondary)' }}>
            Gross: {formatMicros(data.totalPipelineMicros, { currency: data.currency, locale })}
          </div>
        </div>

        <div className="polo-card p-5 space-y-2">
          <div className="flex items-center justify-between text-xs" style={{ color: 'var(--fg-secondary)' }}>
            <span>Trailing Win Rate</span>
            <Target className="h-4 w-4 polo-brand-text" aria-hidden="true" />
          </div>
          <div className="text-2xl font-semibold tabular-nums">{data.winRatePct.toFixed(1)}%</div>
          <div className="text-xs" style={{ color: 'var(--success)' }}>
            Calibrated from historical bid outcomes
          </div>
        </div>

        <div className="polo-card p-5 space-y-2">
          <div className="flex items-center justify-between text-xs" style={{ color: 'var(--fg-secondary)' }}>
            <span>Active Bids in Flight</span>
            <Layers className="h-4 w-4 polo-brand-text" aria-hidden="true" />
          </div>
          <div className="text-2xl font-semibold tabular-nums">{data.activeBidsCount}</div>
          <Link to="/pipeline" className="text-xs inline-flex items-center gap-1 polo-brand-text hover:underline">
            <span>Open Pipeline Board</span>
            <ArrowUpRight className="h-3.5 w-3.5" aria-hidden="true" />
          </Link>
        </div>

        <div className="polo-card p-5 space-y-2">
          <div className="flex items-center justify-between text-xs" style={{ color: 'var(--fg-secondary)' }}>
            <span>Pending Human Approval Gates</span>
            <Activity className="h-4 w-4" style={{ color: 'var(--warning)' }} aria-hidden="true" />
          </div>
          <div className="text-2xl font-semibold tabular-nums">{data.pendingHumanGates}</div>
          <Link to="/rfp" className="text-xs inline-flex items-center gap-1 polo-brand-text hover:underline">
            <span>Review Bid Claims &amp; Gates</span>
            <ArrowUpRight className="h-3.5 w-3.5" aria-hidden="true" />
          </Link>
        </div>
      </section>

      {/* Pipeline Chart + Recent Activity */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        <section className="polo-card p-5 lg:col-span-2 space-y-4" aria-label="Pipeline Stage Breakdown">
          <div className="flex items-center justify-between">
            <div>
              <h2 className="text-sm font-semibold">Pipeline Distribution by Stage</h2>
              <p className="text-xs" style={{ color: 'var(--fg-secondary)' }}>
                Gross vs. probability-weighted deal volume across stages
              </p>
            </div>
            <Link to="/pipeline" className="polo-btn-secondary px-2.5 py-1 text-xs">
              View All Deals
            </Link>
          </div>

          <div className="space-y-3">
            {data.stageBreakdown.map((row) => {
              const gross = toBigIntMicros(row.valueMicros);
              const weighted = toBigIntMicros(row.weightedMicros);
              const grossRatio = Math.max(0.04, Math.min(1, Number((gross * 1000n) / maxStageMicros) / 1000));
              const weightedRatio = Math.max(0.02, Math.min(1, Number((weighted * 1000n) / maxStageMicros) / 1000));
              return (
                <div key={row.stageKey} className="space-y-1">
                  <div className="flex items-center justify-between text-xs gap-2">
                    <span className="font-medium">
                      {row.label}{' '}
                      <span className="tabular-nums" style={{ color: 'var(--fg-tertiary)' }}>
                        ({row.count})
                      </span>
                    </span>
                    <span className="tabular-nums font-medium">
                      {formatMicros(row.weightedMicros, { currency: data.currency, locale, compact: true })}{' '}
                      <span style={{ color: 'var(--fg-tertiary)' }}>
                        / {formatMicros(row.valueMicros, { currency: data.currency, locale, compact: true })}
                      </span>
                    </span>
                  </div>
                  <div
                    className="h-3 rounded-full overflow-hidden relative"
                    style={{ backgroundColor: 'var(--surface-sunken)' }}
                  >
                    <div
                      className="polo-progress-fill rounded-full opacity-30 absolute inset-0"
                      style={{
                        transform: `scaleX(${grossRatio})`,
                        backgroundColor: 'var(--brand-primary)',
                      }}
                    />
                    <div
                      className="polo-progress-fill rounded-full absolute inset-0"
                      style={{
                        transform: `scaleX(${weightedRatio})`,
                        backgroundColor: 'var(--brand-primary)',
                      }}
                    />
                  </div>
                </div>
              );
            })}
          </div>
        </section>

        <section className="polo-card p-5 space-y-4" aria-label="Recent Pre-Sales Activity">
          <h2 className="text-sm font-semibold">Recent Governed Activity</h2>
          <ol className="space-y-3">
            {data.recentActivity.map((item) => (
              <li
                key={item.id}
                className="pb-3 border-b last:border-b-0 last:pb-0 space-y-1"
                style={{ borderColor: 'var(--border-subtle)' }}
              >
                <div className="flex items-center justify-between gap-2">
                  <span className="text-xs font-semibold">{item.actor}</span>
                  <span className="text-[11px] tabular-nums" style={{ color: 'var(--fg-tertiary)' }}>
                    {item.occurredAt}
                  </span>
                </div>
                <p className="text-xs" style={{ color: 'var(--fg-secondary)' }}>
                  {item.action}
                </p>
                <span className="text-[11px] font-medium polo-brand-text">{item.target}</span>
              </li>
            ))}
          </ol>
        </section>
      </div>
    </div>
  );
};
