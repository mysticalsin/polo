import React, { useCallback, useEffect, useMemo, useState } from 'react';
import {
  CheckCircle2,
  Download,
  Plug,
  RotateCcw,
  ShieldAlert,
  ShieldCheck,
  Terminal,
  Trash2,
} from 'lucide-react';
import { poloApi } from '../lib/api';
import { useI18n } from '../lib/i18n';
import { formatMicros } from '../lib/micros';
import type { SerumControlPlaneData, SerumSurfaceKey } from '../lib/types';
import { DataTable, type DataTableColumn } from '../components/DataTable';
import { ErrorState, LoadingState, StatusBadge } from '../components/StateViews';

const SERUM_SURFACES: ReadonlyArray<{ key: SerumSurfaceKey; label: string }> = [
  { key: 'agents', label: '1. Agents' },
  { key: 'loops', label: '2. Loops' },
  { key: 'model_router', label: '3. Model Router' },
  { key: 'tools', label: '4. Tools' },
  { key: 'connectors', label: '5. Connectors' },
  { key: 'prompt_library', label: '6. Prompt Library' },
  { key: 'evals_quality_gates', label: '7. Evals & Gates' },
  { key: 'dust_mcp_gateway', label: '8. Dust MCP Gateway' },
];

export const SerumGovernancePage: React.FC = () => {
  const { t, locale } = useI18n();
  const [data, setData] = useState<SerumControlPlaneData | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [activeSurface, setActiveSurface] = useState<SerumSurfaceKey>('agents');
  const [mcpScopeFilter, setMcpScopeFilter] = useState<'all' | 'read' | 'write' | 'kam'>('all');
  const [gdprEmail, setGdprEmail] = useState('');
  const [gdprReason, setGdprReason] = useState('');
  const [banner, setBanner] = useState<{ ok: boolean; text: string } | null>(null);
  const [busy, setBusy] = useState(false);

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await poloApi.getSerumControlPlane();
      setData(res);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to load SERUM control plane');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  const handleLifecycle = async (
    versionId: string,
    action: 'validate' | 'approve' | 'publish' | 'rollback',
  ) => {
    setBusy(true);
    setBanner(null);
    try {
      await poloApi.transitionSerumVersion(versionId, action);
      const nextStatusMap = {
        validate: 'validated',
        approve: 'approved',
        publish: 'published',
        rollback: 'rolled_back',
      } as const;
      setData((prev) =>
        prev
          ? {
              ...prev,
              versions: prev.versions.map((v) =>
                v.id === versionId ? { ...v, status: nextStatusMap[action] } : v,
              ),
            }
          : prev,
      );
      setBanner({
        ok: true,
        text: `SERUM config ${versionId} transitioned via ${action.toUpperCase()} (Redis cache invalidation dispatched).`,
      });
    } catch (err) {
      setBanner({ ok: false, text: err instanceof Error ? err.message : 'SERUM transition failed' });
    } finally {
      setBusy(false);
    }
  };

  const handleGdpr = async (kind: 'erase' | 'export') => {
    if (kind === 'erase' && (!gdprEmail.trim() || gdprReason.trim().length < 10)) {
      setBanner({
        ok: false,
        text: 'GDPR Art. 17 erasure requires a subject email and >= 10-char audit justification.',
      });
      return;
    }
    setBusy(true);
    setBanner(null);
    try {
      const res = await poloApi.triggerGdprAction(kind, {
        email: gdprEmail.trim() || undefined,
        reason: gdprReason.trim() || 'Tenant Art. 20 portability export',
      });
      setBanner({
        ok: true,
        text:
          kind === 'erase'
            ? `GDPR Art. 17 subject erasure logged (Job ${res.jobId}; NULL tombstones enforced).`
            : `GDPR Art. 20 streaming NDJSON.gz tenant export queued (Job ${res.jobId}).`,
      });
      if (kind === 'erase') {
        setGdprEmail('');
        setGdprReason('');
      }
    } catch (err) {
      setBanner({ ok: false, text: err instanceof Error ? err.message : 'GDPR trigger failed' });
    } finally {
      setBusy(false);
    }
  };

  const filteredTools = useMemo(() => {
    if (!data) return [];
    if (mcpScopeFilter === 'all') return data.mcpTools;
    return data.mcpTools.filter((tool) => tool.scope === mcpScopeFilter);
  }, [data, mcpScopeFilter]);

  if (loading) return <LoadingState label={t('common.loading')} />;
  if (error || !data) {
    return <ErrorState message={error || 'SERUM control plane unavailable'} onRetry={() => void load()} />;
  }

  const currentVersion = data.versions.find((v) => v.surface === activeSurface);

  const invocationCols: DataTableColumn<SerumControlPlaneData['invocations'][number]>[] = [
    {
      key: 'occurredAt',
      header: 'Timestamp',
      render: (r) => <span className="font-mono text-[11px]">{r.occurredAt}</span>,
    },
    {
      key: 'agentKey',
      header: 'Agent / Model',
      render: (r) => (
        <div>
          <div className="font-semibold">{r.agentKey}</div>
          <div className="text-[11px]" style={{ color: 'var(--fg-secondary)' }}>
            {r.provider} · {r.model}
          </div>
        </div>
      ),
    },
    {
      key: 'hashes',
      header: 'SHA-256 Audit Hashes',
      render: (r) => (
        <div className="font-mono text-[11px]" style={{ color: 'var(--fg-secondary)' }}>
          P: {r.promptSha256}… · R: {r.responseSha256}…
        </div>
      ),
    },
    {
      key: 'scrubbedSnippet',
      header: 'PII-Scrubbed Art. 50 Snippet',
      render: (r) => <span className="text-xs">{r.scrubbedSnippet}</span>,
    },
    {
      key: 'costMicros',
      header: 'Cost',
      align: 'end',
      render: (r) => (
        <span className="tabular-nums font-medium">
          {formatMicros(r.costMicros, { currency: 'EUR', locale, maximumFractionDigits: 4 })}
        </span>
      ),
    },
  ];

  return (
    <div className="space-y-6">
      <div className="flex flex-col md:flex-row md:items-end justify-between gap-4">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight">{t('serum.title')}</h1>
          <p className="text-sm mt-1" style={{ color: 'var(--fg-secondary)' }}>
            8 Policy Surfaces (Draft → Validate → Approve → Publish → Rollback) · EU AI Act Art. 50 · 34-Tool MCP Explorer · GDPR Art. 17/20
          </p>
        </div>
        <StatusBadge tone="brand">
          <ShieldCheck className="h-3.5 w-3.5" aria-hidden="true" />
          <span>Active Env: {data.activeEnvironment.toUpperCase()} (Fail-Closed)</span>
        </StatusBadge>
      </div>

      {banner && (
        <div
          role={banner.ok ? 'status' : 'alert'}
          className="px-4 py-3 rounded-lg text-xs font-medium"
          style={{
            backgroundColor: banner.ok ? 'var(--success-tint)' : 'var(--danger-tint)',
            color: banner.ok ? 'var(--success)' : 'var(--danger)',
          }}
        >
          {banner.text}
        </div>
      )}

      {/* 8 SERUM Control Plane Surfaces */}
      <section className="polo-card p-5 space-y-4" aria-label="SERUM 8 Control Plane Surfaces">
        <div className="flex flex-wrap gap-1.5" role="tablist" aria-label="SERUM surfaces">
          {SERUM_SURFACES.map((surface) => {
            const active = activeSurface === surface.key;
            const ver = data.versions.find((v) => v.surface === surface.key);
            return (
              <button
                key={surface.key}
                type="button"
                role="tab"
                aria-selected={active}
                onClick={() => setActiveSurface(surface.key)}
                className="px-3 py-1.5 rounded-lg text-xs font-medium border transition-colors inline-flex items-center gap-1.5"
                style={{
                  backgroundColor: active ? 'var(--brand-primary)' : 'var(--surface-soft)',
                  color: active ? 'var(--fg-on-brand)' : 'var(--fg-primary)',
                  borderColor: active ? 'var(--brand-primary)' : 'var(--border-default)',
                }}
              >
                <span>{surface.label}</span>
                {ver && <span className="opacity-75 text-[10px]">v{ver.version}</span>}
              </button>
            );
          })}
        </div>

        {currentVersion && (
          <div className="p-4 rounded-xl border space-y-4" style={{ borderColor: 'var(--border-default)', backgroundColor: 'var(--surface-soft)' }}>
            <div className="flex flex-wrap items-start justify-between gap-3">
              <div>
                <div className="flex items-center gap-2">
                  <h2 className="text-sm font-semibold">
                    {SERUM_SURFACES.find((s) => s.key === currentVersion.surface)?.label} · v{currentVersion.version}
                  </h2>
                  <StatusBadge
                    tone={
                      currentVersion.status === 'published'
                        ? 'success'
                        : currentVersion.status === 'rolled_back'
                          ? 'danger'
                          : 'warning'
                    }
                  >
                    {currentVersion.status.toUpperCase()}
                  </StatusBadge>
                </div>
                <p className="text-xs mt-1" style={{ color: 'var(--fg-secondary)' }}>
                  {currentVersion.summary} · Updated by {currentVersion.updatedBy} ({currentVersion.updatedAt})
                </p>
              </div>
              <div className="flex flex-wrap gap-2">
                <button
                  type="button"
                  disabled={busy}
                  onClick={() => void handleLifecycle(currentVersion.id, 'validate')}
                  className="polo-btn-secondary px-2.5 py-1.5 text-xs"
                >
                  Validate
                </button>
                <button
                  type="button"
                  disabled={busy}
                  onClick={() => void handleLifecycle(currentVersion.id, 'approve')}
                  className="polo-btn-secondary px-2.5 py-1.5 text-xs"
                >
                  Approve
                </button>
                <button
                  type="button"
                  disabled={busy}
                  onClick={() => void handleLifecycle(currentVersion.id, 'publish')}
                  className="polo-btn-primary px-2.5 py-1.5 text-xs"
                >
                  Publish
                </button>
                <button
                  type="button"
                  disabled={busy}
                  onClick={() => void handleLifecycle(currentVersion.id, 'rollback')}
                  className="polo-btn-secondary px-2.5 py-1.5 text-xs inline-flex items-center gap-1"
                >
                  <RotateCcw className="h-3 w-3" aria-hidden="true" />
                  <span>Rollback</span>
                </button>
              </div>
            </div>

            <pre
              className="p-3 rounded-lg overflow-x-auto text-xs font-mono m-0"
              style={{ backgroundColor: 'var(--surface-sunken)' }}
            >
              {JSON.stringify(currentVersion.configJson, null, 2)}
            </pre>
          </div>
        )}
      </section>

      {/* EU AI Act Art. 50 Invocations */}
      <section className="space-y-2" aria-label="EU AI Act Art. 50 Invocations">
        <h2 className="text-sm font-semibold">EU AI Act Art. 50 Transparency & Invocation Ledger (90-day Retention)</h2>
        <DataTable
          rows={data.invocations}
          columns={invocationCols}
          getRowKey={(r) => r.id}
          searchableText={(r) => `${r.agentKey} ${r.provider} ${r.model} ${r.scrubbedSnippet}`}
          searchPlaceholder="Filter AI invocations..."
        />
      </section>

      {/* 34-Tool MCP Explorer */}
      <section className="polo-card p-5 space-y-4" aria-label="34-Tool MCP Explorer">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h2 className="text-sm font-semibold inline-flex items-center gap-2">
              <Terminal className="h-4 w-4 polo-brand-text" aria-hidden="true" />
              <span>34-Tool MCP Registry Explorer (Non-Hierarchical Scopes)</span>
            </h2>
            <p className="text-xs" style={{ color: 'var(--fg-secondary)' }}>
              Total registered tools: {data.mcpTools.length} · Verified SEC-05 fix: <code>sales_toolkits_list → read</code>
            </p>
          </div>
          <div className="flex items-center gap-1.5">
            {(['all', 'read', 'write', 'kam'] as const).map((sc) => (
              <button
                key={sc}
                type="button"
                onClick={() => setMcpScopeFilter(sc)}
                className="px-2.5 py-1 rounded-full text-xs font-medium border"
                style={{
                  backgroundColor: mcpScopeFilter === sc ? 'var(--brand-primary-tint)' : 'transparent',
                  color: mcpScopeFilter === sc ? 'var(--brand-primary)' : 'var(--fg-secondary)',
                  borderColor: mcpScopeFilter === sc ? 'var(--brand-primary)' : 'var(--border-default)',
                }}
              >
                {sc.toUpperCase()}
              </button>
            ))}
          </div>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-2.5 max-h-80 overflow-y-auto pe-1">
          {filteredTools.map((tool) => (
            <div
              key={tool.name}
              className="p-3 rounded-lg border space-y-1 text-xs"
              style={{ borderColor: 'var(--border-subtle)', backgroundColor: 'var(--surface-soft)' }}
            >
              <div className="flex items-center justify-between gap-2">
                <code className="font-mono font-semibold">{tool.name}</code>
                <StatusBadge
                  tone={tool.scope === 'read' ? 'success' : tool.scope === 'write' ? 'warning' : 'brand'}
                >
                  {tool.scope}
                </StatusBadge>
              </div>
              <p className="text-[11px]" style={{ color: 'var(--fg-secondary)' }}>
                {tool.description}
              </p>
            </div>
          ))}
        </div>
      </section>

      {/* Connectors Hub + GDPR Art. 17/20 Admin */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <section className="polo-card p-5 space-y-3" aria-label="Connectors Hub">
          <h2 className="text-sm font-semibold inline-flex items-center gap-2">
            <Plug className="h-4 w-4 polo-brand-text" aria-hidden="true" />
            <span>Connectors Hub (&lt; 30-Day Test Evidence Gate)</span>
          </h2>
          <div className="space-y-2">
            {data.connectors.map((c) => (
              <div
                key={c.id}
                className="p-3 rounded-lg border flex items-center justify-between gap-2 text-xs"
                style={{ borderColor: 'var(--border-subtle)', backgroundColor: 'var(--surface-soft)' }}
              >
                <div>
                  <div className="font-semibold">{c.name}</div>
                  <div className="text-[11px]" style={{ color: 'var(--fg-secondary)' }}>
                    {c.category} · Last passing test: {c.lastPassingTestAt}
                  </div>
                </div>
                <StatusBadge tone={c.within30Days ? 'success' : 'warning'}>
                  {c.within30Days ? (
                    <CheckCircle2 className="h-3 w-3" aria-hidden="true" />
                  ) : (
                    <ShieldAlert className="h-3 w-3" aria-hidden="true" />
                  )}
                  <span>{c.within30Days ? 'Verified <30d' : 'Retest Required'}</span>
                </StatusBadge>
              </div>
            ))}
          </div>
        </section>

        <section className="polo-card p-5 space-y-4" aria-label="GDPR Art. 17 & Art. 20 Admin">
          <h2 className="text-sm font-semibold">GDPR Art. 17 (Erasure) & Art. 20 (Portability Export)</h2>
          <div className="space-y-2.5 text-xs">
            <label className="block space-y-1">
              <span className="font-medium">Data Subject Email (Art. 17 Erasure)</span>
              <input
                type="email"
                value={gdprEmail}
                onChange={(e) => setGdprEmail(e.target.value)}
                placeholder="subject@company.eu"
                className="polo-input w-full px-3 py-1.5"
              />
            </label>
            <label className="block space-y-1">
              <span className="font-medium">Legal / Ticket Justification</span>
              <input
                type="text"
                value={gdprReason}
                onChange={(e) => setGdprReason(e.target.value)}
                placeholder="DPO Ticket #GDPR-2026-104 — Right to erasure verified"
                className="polo-input w-full px-3 py-1.5"
              />
            </label>
            <div className="flex flex-wrap gap-2 pt-2">
              <button
                type="button"
                disabled={busy}
                onClick={() => void handleGdpr('erase')}
                className="polo-btn-secondary px-3 py-2 text-xs inline-flex items-center gap-1.5"
                style={{ color: 'var(--danger)', borderColor: 'var(--danger)' }}
              >
                <Trash2 className="h-3.5 w-3.5" aria-hidden="true" />
                <span>Execute Art. 17 Erasure</span>
              </button>
              <button
                type="button"
                disabled={busy}
                onClick={() => void handleGdpr('export')}
                className="polo-btn-primary px-3 py-2 text-xs inline-flex items-center gap-1.5"
              >
                <Download className="h-3.5 w-3.5" aria-hidden="true" />
                <span>Trigger Art. 20 Tenant Export (NDJSON.gz)</span>
              </button>
            </div>
          </div>
        </section>
      </div>
    </div>
  );
};
