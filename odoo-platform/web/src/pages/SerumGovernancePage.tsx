import React, { useMemo, useState } from 'react';
import {
  AlertTriangle,
  Check,
  CheckCircle2,
  Download,
  Lock,
  Plug,
  RotateCcw,
  ShieldAlert,
  ShieldCheck,
  Terminal,
  Trash2,
  X,
} from 'lucide-react';
import { poloApi, usePoloQuery } from '../lib/api';
import { useI18n } from '../lib/i18n';
import { formatMicros } from '../lib/micros';
import type {
  ApprovalRequestItem,
  AuditChainVerificationResult,
  SerumControlPlaneData,
  SerumSurfaceKey,
} from '../lib/types';
import { ConfirmDialog } from '../components/ConfirmDialog';
import { DataTable, type DataTableColumn } from '../components/DataTable';
import { EmptyState, ErrorState, LoadingState, StatusBadge } from '../components/StateViews';
import { useToast } from '../components/Toaster';

const SERUM_SURFACES: ReadonlyArray<{ key: SerumSurfaceKey; label: string }> = [
  { key: 'agents', label: 'Agents' },
  { key: 'loops', label: 'Loops' },
  { key: 'model_router', label: 'Model Router' },
  { key: 'tools', label: 'Tools' },
  { key: 'connectors', label: 'Connectors' },
  { key: 'prompt_library', label: 'Prompt Library' },
  { key: 'evals_quality_gates', label: 'Evals & Gates' },
  { key: 'dust_mcp_gateway', label: 'MCP Gateway' },
];

export interface FourEyesApprovalQueueProps {
  approvals: readonly ApprovalRequestItem[];
  currentUserId?: number;
  busyId?: string | null;
  onDecide: (
    request: ApprovalRequestItem,
    decision: 'approve' | 'reject',
    reason?: string,
  ) => Promise<void> | void;
}

/**
 * Bank-grade 4-Eyes Maker-Checker Approval Queue with Separation-of-Duties Poka-Yoke:
 * strictly disables Approve when `currentUserId === req.makerUserId`.
 */
export const FourEyesApprovalQueue: React.FC<FourEyesApprovalQueueProps> = ({
  approvals,
  currentUserId,
  busyId = null,
  onDecide,
}) => {
  const [notesById, setNotesById] = useState<Record<string, string>>({});

  if (approvals.length === 0) {
    return (
      <EmptyState
        title="No dual-control approvals pending"
        description="Regulated actions such as GDPR Art. 17 erasure, production AI policy publication, and high-value overrides appear here for independent second-reviewer sign-off."
      />
    );
  }

  return (
    <div className="space-y-3" data-testid="four-eyes-approval-queue">
      {approvals.map((req) => {
        const isSelfInitiated =
          currentUserId !== undefined && Number(req.makerUserId) === Number(currentUserId);
        const isPending = req.status === 'pending';
        const isBusy = busyId === req.id;

        return (
          <article
            key={req.id}
            data-testid={`approval-card-${req.id}`}
            className="polo-subpanel p-4 space-y-2.5 text-xs"
          >
            <div className="flex flex-wrap items-start justify-between gap-2">
              <div className="space-y-0.5">
                <div className="flex flex-wrap items-center gap-2">
                  <span className="font-semibold">{req.summary}</span>
                  <StatusBadge tone="neutral">{req.actionType}</StatusBadge>
                </div>
                <div className="text-[11px] tabular-nums" style={{ color: 'var(--fg-secondary)' }}>
                  Maker: <strong>{req.makerName}</strong> · Submitted {req.createdAt.slice(0, 10)}
                  {req.payloadSha256 && (
                    <>
                      {' '}
                      · Digest <span className="font-mono">{req.payloadSha256.slice(0, 12)}</span>
                    </>
                  )}
                </div>
              </div>
              <StatusBadge
                tone={
                  req.status === 'approved' || req.status === 'executed'
                    ? 'success'
                    : req.status === 'rejected' || req.status === 'expired'
                      ? 'danger'
                      : 'warning'
                }
              >
                {req.status.toUpperCase()}
              </StatusBadge>
            </div>

            {req.reason && <p style={{ color: 'var(--fg-primary)' }}>{req.reason}</p>}

            {isPending && (
              <div className="space-y-2 pt-1">
                <input
                  type="text"
                  value={notesById[req.id] ?? ''}
                  onChange={(e) => setNotesById((prev) => ({ ...prev, [req.id]: e.target.value }))}
                  placeholder="Optional checker attestation note..."
                  aria-label={`Checker note for ${req.summary}`}
                  className="polo-input w-full px-2.5 py-1.5 text-xs"
                />
                <div className="flex flex-wrap items-center gap-2">
                  <button
                    type="button"
                    disabled={isSelfInitiated || isBusy}
                    onClick={() => void onDecide(req, 'approve', notesById[req.id])}
                    className="polo-btn-primary px-3 py-1.5 text-xs inline-flex items-center gap-1"
                  >
                    <Check className="h-3.5 w-3.5" aria-hidden="true" />
                    <span>Approve as Checker</span>
                  </button>
                  <button
                    type="button"
                    disabled={isBusy}
                    onClick={() => void onDecide(req, 'reject', notesById[req.id])}
                    className="polo-btn-secondary px-3 py-1.5 text-xs inline-flex items-center gap-1"
                  >
                    <X className="h-3.5 w-3.5" aria-hidden="true" />
                    <span>Reject Request</span>
                  </button>
                </div>
                {isSelfInitiated && (
                  <div
                    role="note"
                    data-testid={`sod-notice-${req.id}`}
                    className="px-3 py-2 rounded-md text-[11px] font-medium flex items-center gap-1.5 border"
                    style={{
                      backgroundColor: 'var(--warning-tint)',
                      color: 'var(--warning)',
                      borderColor: 'var(--warning)',
                    }}
                  >
                    <Lock className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                    <span>
                      Initiated by you — second authorized reviewer required (Separation of Duties)
                    </span>
                  </div>
                )}
              </div>
            )}
          </article>
        );
      })}
    </div>
  );
};

export const SerumGovernancePage: React.FC = () => {
  const { t, locale } = useI18n();
  const toast = useToast();

  const { data, setData, loading, error, reload } = usePoloQuery('serum', (signal) =>
    poloApi.getSerumControlPlane(signal),
  );
  const {
    data: approvalsData,
    setData: setApprovalsData,
  } = usePoloQuery('approvals', (signal) => poloApi.getApprovalRequests(signal));
  const { data: posture } = usePoloQuery('posture', (signal) => poloApi.getSystemPosture(signal));

  const approvals = approvalsData ?? [];

  const [activeSurface, setActiveSurface] = useState<SerumSurfaceKey>('agents');
  const [mcpScopeFilter, setMcpScopeFilter] = useState<'all' | 'read' | 'write' | 'kam'>('all');
  const [gdprEmail, setGdprEmail] = useState('');
  const [gdprReason, setGdprReason] = useState('');
  const [banner, setBanner] = useState<{ ok: boolean; text: string } | null>(null);
  const [busy, setBusy] = useState(false);
  const [busyApprovalId, setBusyApprovalId] = useState<string | null>(null);
  const [rollbackTargetId, setRollbackTargetId] = useState<string | null>(null);
  const [verifyingChain, setVerifyingChain] = useState(false);
  const [chainResult, setChainResult] = useState<AuditChainVerificationResult | null>(null);

  const handleLifecycle = async (
    versionId: string,
    action: 'validate' | 'approve' | 'rollback',
    reason?: string,
  ) => {
    setBusy(true);
    setBanner(null);
    try {
      await poloApi.transitionSerumVersion(versionId, action, reason);
      const nextStatusMap = {
        validate: 'validated',
        approve: 'approved',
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
      const msg =
        action === 'rollback'
          ? `Emergency rollback executed for policy ${versionId}; active caches invalidated immediately.`
          : `Policy ${versionId} moved to ${nextStatusMap[action]}.`;
      setBanner({ ok: true, text: msg });
      toast.success(msg);
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Policy transition failed';
      setBanner({ ok: false, text: msg });
      toast.error(msg);
    } finally {
      setBusy(false);
    }
  };

  const handleSubmitPublishForFourEyes = async (versionId: string, surfaceLabel: string, version: number) => {
    setBusy(true);
    setBanner(null);
    try {
      const created = await poloApi.submitApprovalRequest({
        actionType: 'serum.publish_prod',
        summary: `Publish ${surfaceLabel} v${version} to Production`,
        reason: `Production promotion of validated ${surfaceLabel} policy version v${version}.`,
        targetId: versionId,
        payload: { versionId, surface: activeSurface, version },
      });
      setApprovalsData((prev) => [created, ...(prev ?? [])]);
      const msg = `Submitted ${surfaceLabel} v${version} publication to the 4-Eyes Approval Queue.`;
      setBanner({ ok: true, text: msg });
      toast.success(msg);
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Unable to submit 4-Eyes publication request';
      setBanner({ ok: false, text: msg });
      toast.error(msg);
    } finally {
      setBusy(false);
    }
  };

  const handleDecideApproval = async (
    req: ApprovalRequestItem,
    decision: 'approve' | 'reject',
    reason?: string,
  ) => {
    if (
      decision === 'approve' &&
      posture?.currentUserId !== undefined &&
      Number(req.makerUserId) === Number(posture.currentUserId)
    ) {
      toast.warning('Initiated by you — second authorized reviewer required (Separation of Duties).');
      return;
    }
    setBusyApprovalId(req.id);
    setBanner(null);
    try {
      const res = await poloApi.decideApprovalRequest(req.id, decision, {
        reason: reason?.trim() || undefined,
        expectedPayloadSha256: req.payloadSha256,
      });
      setApprovalsData((prev) =>
        (prev ?? []).map((item) => (item.id === req.id ? { ...item, status: res.status } : item)),
      );
      const msg =
        decision === 'approve'
          ? `Approved "${req.summary}" under 4-Eyes dual control.`
          : `Rejected "${req.summary}" and logged to the immutable audit trail.`;
      setBanner({ ok: true, text: msg });
      toast.success(msg);
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Unable to record approval decision';
      setBanner({ ok: false, text: msg });
      toast.error(msg);
    } finally {
      setBusyApprovalId(null);
    }
  };

  const handleVerifyAuditChain = async () => {
    setVerifyingChain(true);
    setBanner(null);
    try {
      const res = await poloApi.verifyAuditChain();
      setChainResult(res);
      if (res.valid) {
        toast.success(`Cryptographic audit chain verified across ${res.checkedCount} entries.`);
      } else {
        toast.error(
          `Audit chain break detected at entry ${res.brokenEntryUuid || 'unknown'}. Immediate forensic review required.`,
        );
      }
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Unable to verify cryptographic audit chain';
      setBanner({ ok: false, text: msg });
      toast.error(msg);
    } finally {
      setVerifyingChain(false);
    }
  };

  const handleGdprSubmit = async (kind: 'erase' | 'export') => {
    if (kind === 'erase') {
      if (!gdprEmail.trim() || gdprReason.trim().length < 15) {
        const msg = 'GDPR Art. 17 erasure requires a subject email and at least 15 characters of legal justification.';
        setBanner({ ok: false, text: msg });
        toast.error(msg);
        return;
      }
      setBusy(true);
      setBanner(null);
      try {
        const created = await poloApi.submitApprovalRequest({
          actionType: 'gdpr.erasure',
          summary: `GDPR Art. 17 Subject Erasure (${gdprEmail.trim()})`,
          reason: gdprReason.trim(),
          payload: { email: gdprEmail.trim(), reason: gdprReason.trim() },
        });
        setApprovalsData((prev) => [created, ...(prev ?? [])]);
        setGdprEmail('');
        setGdprReason('');
        const msg = 'Submitted GDPR Art. 17 erasure to the 4-Eyes Approval Queue for DPO / Checker sign-off.';
        setBanner({ ok: true, text: msg });
        toast.success(msg);
      } catch (err) {
        const msg = err instanceof Error ? err.message : 'Unable to submit erasure approval request';
        setBanner({ ok: false, text: msg });
        toast.error(msg);
      } finally {
        setBusy(false);
      }
      return;
    }

    setBusy(true);
    setBanner(null);
    try {
      const res = await poloApi.triggerGdprAction('export', {
        email: gdprEmail.trim() || undefined,
        reason: gdprReason.trim() || 'Tenant Art. 20 portability export',
      });
      const msg = `GDPR Art. 20 tenant portability archive queued (Job ${res.jobId}).`;
      setBanner({ ok: true, text: msg });
      toast.success(msg);
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Unable to queue portability export';
      setBanner({ ok: false, text: msg });
      toast.error(msg);
    } finally {
      setBusy(false);
    }
  };

  const filteredTools = useMemo(() => {
    if (!data) return [];
    if (mcpScopeFilter === 'all') return data.mcpTools;
    return data.mcpTools.filter((tool) => tool.scope === mcpScopeFilter);
  }, [data, mcpScopeFilter]);

  if (loading && !data) return <LoadingState label={t('common.loading')} variant="cards" />;
  if (error || !data) {
    return (
      <ErrorState
        message={error || 'AI governance control plane unavailable'}
        onRetry={() => void reload()}
      />
    );
  }

  const currentVersion = data.versions.find((v) => v.surface === activeSurface);
  const currentSurfaceLabel =
    SERUM_SURFACES.find((s) => s.key === activeSurface)?.label ?? activeSurface;

  const invocationCols: DataTableColumn<SerumControlPlaneData['invocations'][number]>[] = [
    {
      key: 'occurredAt',
      header: 'Timestamp',
      render: (r) => <span className="font-mono text-[11px] tabular-nums">{r.occurredAt}</span>,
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
      header: 'SHA-256 Audit Digests',
      render: (r) => (
        <div className="font-mono text-[11px]" style={{ color: 'var(--fg-secondary)' }}>
          P: {r.promptSha256}… · R: {r.responseSha256}…
        </div>
      ),
    },
    {
      key: 'scrubbedSnippet',
      header: 'PII-Redacted Art. 50 Summary',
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

  const pendingApprovalCount = approvals.filter((a) => a.status === 'pending').length;

  return (
    <div className="space-y-6">
      <div className="flex flex-col md:flex-row md:items-end justify-between gap-4">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight">{t('serum.title')}</h1>
          <p className="text-sm mt-1" style={{ color: 'var(--fg-secondary)' }}>
            Policy lifecycle governance, 4-Eyes dual control, cryptographic audit integrity &amp; GDPR compliance
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <StatusBadge tone="brand">
            <ShieldCheck className="h-3.5 w-3.5" aria-hidden="true" />
            <span>Environment: {data.activeEnvironment.toUpperCase()}</span>
          </StatusBadge>
          <button
            type="button"
            disabled={verifyingChain}
            onClick={() => void handleVerifyAuditChain()}
            className="polo-btn-primary px-3 py-1.5 text-xs inline-flex items-center gap-1.5"
          >
            <ShieldCheck className="h-3.5 w-3.5" aria-hidden="true" />
            <span>{verifyingChain ? 'Verifying Chain...' : 'Verify Audit Chain'}</span>
          </button>
        </div>
      </div>

      {/* Cryptographic Audit Chain Verification Result */}
      {chainResult && (
        <div
          role={chainResult.valid ? 'status' : 'alert'}
          data-testid="audit-chain-result"
          className="p-4 rounded-xl border flex flex-wrap items-center justify-between gap-3 text-xs"
          style={{
            backgroundColor: chainResult.valid ? 'var(--success-tint)' : 'var(--danger-tint)',
            borderColor: chainResult.valid ? 'var(--success)' : 'var(--danger)',
            color: chainResult.valid ? 'var(--success)' : 'var(--danger)',
          }}
        >
          <div className="flex items-start gap-2.5">
            {chainResult.valid ? (
              <CheckCircle2 className="h-4 w-4 shrink-0 mt-0.5" aria-hidden="true" />
            ) : (
              <AlertTriangle className="h-4 w-4 shrink-0 mt-0.5" aria-hidden="true" />
            )}
            <div className="space-y-0.5">
              <div className="font-semibold tabular-nums">
                {chainResult.valid
                  ? `Cryptographic Audit Chain Verified · ${chainResult.checkedCount} Immutable Entries`
                  : `Audit Chain Tampering Detected at ${chainResult.brokenEntryUuid || 'Unknown Entry'}`}
              </div>
              <div className="font-mono text-[11px] tabular-nums">
                Head SHA-256: {chainResult.headHash.slice(0, 18)} · Verified {chainResult.verifiedAt}
              </div>
              {chainResult.detail && <div>{chainResult.detail}</div>}
            </div>
          </div>
        </div>
      )}

      {banner && (
        <div
          role={banner.ok ? 'status' : 'alert'}
          className="px-4 py-3 rounded-lg text-xs font-medium border"
          style={{
            backgroundColor: banner.ok ? 'var(--success-tint)' : 'var(--danger-tint)',
            color: banner.ok ? 'var(--success)' : 'var(--danger)',
            borderColor: banner.ok ? 'var(--success)' : 'var(--danger)',
          }}
        >
          {banner.text}
        </div>
      )}

      {/* 4-Eyes Maker-Checker Approval Queue */}
      <section className="polo-card p-5 space-y-4" aria-label="4-Eyes Maker-Checker Approval Queue">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h2 className="text-sm font-semibold inline-flex items-center gap-2">
              <Lock className="h-4 w-4 polo-brand-text" aria-hidden="true" />
              <span>4-Eyes Maker-Checker Approval Queue</span>
            </h2>
            <p className="text-xs mt-0.5" style={{ color: 'var(--fg-secondary)' }}>
              Separation of Duties strictly prevents makers from approving their own regulated requests.
            </p>
          </div>
          <StatusBadge tone={pendingApprovalCount > 0 ? 'warning' : 'success'} className="tabular-nums">
            {pendingApprovalCount} Pending
          </StatusBadge>
        </div>
        <FourEyesApprovalQueue
          approvals={approvals}
          currentUserId={posture?.currentUserId}
          busyId={busyApprovalId}
          onDecide={handleDecideApproval}
        />
      </section>

      {/* Policy Surfaces (Concentric Subpanel + Zero Decorative Numbers) */}
      <section className="polo-card p-5 space-y-4" aria-label="AI Governance Policy Surfaces">
        <div className="flex flex-wrap gap-1.5" role="tablist" aria-label="Policy surfaces">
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
                className="polo-pressable px-3 py-1.5 rounded-lg text-xs font-medium border inline-flex items-center gap-1.5"
                style={{
                  backgroundColor: active ? 'var(--brand-primary)' : 'var(--surface-soft)',
                  color: active ? 'var(--fg-on-brand)' : 'var(--fg-primary)',
                  borderColor: active ? 'var(--brand-primary)' : 'var(--border-default)',
                }}
              >
                <span>{surface.label}</span>
                {ver && <span className="opacity-75 text-[10px] tabular-nums">v{ver.version}</span>}
              </button>
            );
          })}
        </div>

        {currentVersion && (
          <div className="polo-subpanel p-4 space-y-4">
            <div className="flex flex-wrap items-start justify-between gap-3">
              <div>
                <div className="flex items-center gap-2">
                  <h2 className="text-sm font-semibold tabular-nums">
                    {currentSurfaceLabel} · v{currentVersion.version}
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
                <p className="text-xs mt-1 tabular-nums" style={{ color: 'var(--fg-secondary)' }}>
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
                  Mark Approved
                </button>
                <button
                  type="button"
                  disabled={busy}
                  onClick={() =>
                    void handleSubmitPublishForFourEyes(
                      currentVersion.id,
                      currentSurfaceLabel,
                      currentVersion.version,
                    )
                  }
                  className="polo-btn-primary px-2.5 py-1.5 text-xs"
                >
                  Submit for 4-Eyes Approval
                </button>
                <button
                  type="button"
                  disabled={busy}
                  onClick={() => setRollbackTargetId(currentVersion.id)}
                  className="polo-btn-secondary px-2.5 py-1.5 text-xs inline-flex items-center gap-1"
                  style={{ color: 'var(--danger)', borderColor: 'var(--danger)' }}
                >
                  <RotateCcw className="h-3 w-3" aria-hidden="true" />
                  <span>Emergency Rollback</span>
                </button>
              </div>
            </div>

            <pre
              className="p-3 rounded-md overflow-x-auto text-xs font-mono m-0"
              style={{ backgroundColor: 'var(--surface-sunken)' }}
            >
              {JSON.stringify(currentVersion.configJson, null, 2)}
            </pre>
          </div>
        )}
      </section>

      {/* EU AI Act Art. 50 Invocations */}
      <section className="space-y-2" aria-label="EU AI Act Art. 50 Invocations">
        <h2 className="text-sm font-semibold">EU AI Act Art. 50 Transparency &amp; Invocation Ledger (90-day Retention)</h2>
        <DataTable
          rows={data.invocations}
          columns={invocationCols}
          getRowKey={(r) => r.id}
          searchableText={(r) => `${r.agentKey} ${r.provider} ${r.model} ${r.scrubbedSnippet}`}
          searchPlaceholder="Filter AI invocations..."
        />
      </section>

      {/* 34-Tool MCP Registry Explorer */}
      <section className="polo-card p-5 space-y-4" aria-label="MCP Tool Registry">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h2 className="text-sm font-semibold inline-flex items-center gap-2">
              <Terminal className="h-4 w-4 polo-brand-text" aria-hidden="true" />
              <span>Authorized MCP Tool Registry (Non-Hierarchical Scopes)</span>
            </h2>
            <p className="text-xs tabular-nums" style={{ color: 'var(--fg-secondary)' }}>
              {data.mcpTools.length} registered tools across read, write, and KAM scopes
            </p>
          </div>
          <div className="flex items-center gap-1.5">
            {(['all', 'read', 'write', 'kam'] as const).map((sc) => (
              <button
                key={sc}
                type="button"
                onClick={() => setMcpScopeFilter(sc)}
                aria-pressed={mcpScopeFilter === sc}
                className="polo-pressable px-2.5 py-1 rounded-full text-xs font-medium border"
                style={{
                  backgroundColor: mcpScopeFilter === sc ? 'var(--brand-primary-tint)' : 'transparent',
                  color: mcpScopeFilter === sc ? 'var(--brand-fg)' : 'var(--fg-secondary)',
                  borderColor: mcpScopeFilter === sc ? 'var(--brand-fg)' : 'var(--border-default)',
                }}
              >
                {sc.toUpperCase()}
              </button>
            ))}
          </div>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-2.5 max-h-80 overflow-y-auto pe-1">
          {filteredTools.map((tool) => (
            <div key={tool.name} className="polo-subpanel p-3 space-y-1 text-xs">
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

      {/* Connectors Hub + GDPR Art. 17 (4-Eyes) & Art. 20 */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <section className="polo-card p-5 space-y-3" aria-label="Connectors Hub">
          <h2 className="text-sm font-semibold inline-flex items-center gap-2">
            <Plug className="h-4 w-4 polo-brand-text" aria-hidden="true" />
            <span>Connectors Hub (&lt; 30-Day Verification Gate)</span>
          </h2>
          {data.connectors.length === 0 ? (
            <p className="text-xs" style={{ color: 'var(--fg-secondary)' }}>
              No external connectors configured.
            </p>
          ) : (
            <div className="space-y-2">
              {data.connectors.map((c) => (
                <div key={c.id} className="polo-subpanel p-3 flex items-center justify-between gap-2 text-xs">
                  <div>
                    <div className="font-semibold">{c.name}</div>
                    <div className="text-[11px] tabular-nums" style={{ color: 'var(--fg-secondary)' }}>
                      {c.category} · Last passing check: {c.lastPassingTestAt}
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
          )}
        </section>

        <section className="polo-card p-5 space-y-4" aria-label="GDPR Art. 17 & Art. 20 Compliance">
          <div>
            <h2 className="text-sm font-semibold">GDPR Art. 17 (Erasure) &amp; Art. 20 (Portability)</h2>
            <p className="text-[11px] mt-0.5" style={{ color: 'var(--fg-secondary)' }}>
              Erasure requests route to the 4-Eyes Approval Queue for independent DPO / Checker execution.
            </p>
          </div>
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
              <span className="font-medium">Legal / Ticket Justification (min 15 chars)</span>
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
                onClick={() => void handleGdprSubmit('erase')}
                className="polo-btn-secondary px-3 py-2 text-xs inline-flex items-center gap-1.5"
                style={{ color: 'var(--danger)', borderColor: 'var(--danger)' }}
              >
                <Trash2 className="h-3.5 w-3.5" aria-hidden="true" />
                <span>Submit Art. 17 Erasure for 4-Eyes Approval</span>
              </button>
              <button
                type="button"
                disabled={busy}
                onClick={() => void handleGdprSubmit('export')}
                className="polo-btn-primary px-3 py-2 text-xs inline-flex items-center gap-1.5"
              >
                <Download className="h-3.5 w-3.5" aria-hidden="true" />
                <span>Export Tenant Archive (Art. 20)</span>
              </button>
            </div>
          </div>
        </section>
      </div>

      {/* 1-Eye Emergency Brake Confirmation Modal (SERUM Emergency Rollback) */}
      <ConfirmDialog
        open={Boolean(rollbackTargetId)}
        title="Execute Emergency Policy Rollback"
        description="This 1-Eye incident brake immediately reverts the active production AI policy to the previous published version and records a high-severity audit alert."
        confirmLabel="Execute Emergency Rollback"
        requireReasonMinChars={15}
        reasonPlaceholder="e.g. INC-2026-0881 — Elevated latency on model router, reverting immediately..."
        busy={busy}
        onCancel={() => setRollbackTargetId(null)}
        onConfirm={async (reason) => {
          if (!rollbackTargetId) return;
          const target = rollbackTargetId;
          setRollbackTargetId(null);
          await handleLifecycle(target, 'rollback', reason);
        }}
      />
    </div>
  );
};
