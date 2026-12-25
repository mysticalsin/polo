import React, { useCallback, useEffect, useRef, useState } from 'react';
import { useSearchParams } from 'react-router-dom';
import {
  AlertTriangle,
  Check,
  CheckCircle2,
  FileCheck,
  Quote,
  Radio,
  ShieldAlert,
  ShieldCheck,
  X,
} from 'lucide-react';
import {
  generateIdempotencyKey,
  poloApi,
  subscribeRfpStream,
  usePoloQuery,
} from '../lib/api';
import { EVIDENCE_WEIGHTS } from '../lib/bidMath';
import { useI18n } from '../lib/i18n';
import type { BidFactItem } from '../lib/types';
import { ErrorState, LoadingState, NdaTierBadge, StatusBadge } from '../components/StateViews';
import { useToast } from '../components/Toaster';

const DISMISS_UNDO_WINDOW_MS = 5_000;

export interface BidFactStripProps {
  facts: readonly BidFactItem[];
  onDecide: (factId: string, decision: 'accept' | 'dismiss') => Promise<void> | void;
  busyFactId?: string | null;
}

export const BidFactComplianceStrip: React.FC<BidFactStripProps> = ({
  facts,
  onDecide,
  busyFactId = null,
}) => {
  if (facts.length === 0) {
    return (
      <div className="polo-card p-6 text-xs" style={{ color: 'var(--fg-secondary)' }}>
        No BidFacts proposed for this workspace yet.
      </div>
    );
  }

  return (
    <div className="space-y-4" data-testid="bidfact-compliance-strip">
      {facts.map((fact) => {
        const bandTone =
          fact.band === 'VERIFIED' ? 'success' : fact.band === 'PROBABLE' ? 'info' : 'warning';
        const statusTone =
          fact.status === 'APPLIED'
            ? 'success'
            : fact.status === 'DISMISSED'
              ? 'danger'
              : fact.status === 'SUPERSEDED'
                ? 'neutral'
                : 'brand';
        const isTerminalDismissed = fact.status === 'DISMISSED';
        const isBusy = busyFactId === fact.id;

        return (
          <article
            key={fact.id}
            data-testid={`bidfact-card-${fact.id}`}
            className="polo-card p-4 space-y-3"
          >
            <div className="flex flex-wrap items-start justify-between gap-3">
              <div className="space-y-1">
                <div className="flex flex-wrap items-center gap-2">
                  <span className="font-mono text-xs font-semibold polo-brand-text">
                    {fact.requirementCode}
                  </span>
                  <StatusBadge tone={bandTone} className="tabular-nums">
                    {fact.band} ({(fact.scoreBps / 100).toFixed(0)}%)
                  </StatusBadge>
                  <StatusBadge tone={statusTone}>{fact.status}</StatusBadge>
                  <StatusBadge tone="neutral">{fact.verdict}</StatusBadge>
                </div>
                <h3 className="text-sm font-semibold">{fact.requirementTitle}</h3>
              </div>

              <div className="flex items-center gap-2 shrink-0">
                <button
                  type="button"
                  disabled={isBusy || isTerminalDismissed || fact.status === 'APPLIED'}
                  onClick={() => void onDecide(fact.id, 'accept')}
                  className="polo-btn-primary px-3 py-1.5 text-xs inline-flex items-center gap-1"
                >
                  <Check className="h-3.5 w-3.5" aria-hidden="true" />
                  <span>{fact.status === 'APPLIED' ? 'Accepted' : 'Accept'}</span>
                </button>
                <button
                  type="button"
                  disabled={isBusy || isTerminalDismissed}
                  onClick={() => void onDecide(fact.id, 'dismiss')}
                  className="polo-btn-secondary px-3 py-1.5 text-xs inline-flex items-center gap-1"
                >
                  <X className="h-3.5 w-3.5" aria-hidden="true" />
                  <span>{isTerminalDismissed ? 'Dismissed (Terminal)' : 'Dismiss'}</span>
                </button>
              </div>
            </div>

            <p className="text-xs leading-relaxed">{fact.claim}</p>

            {/* Evidence Kinds Pills */}
            <div className="flex flex-wrap items-center gap-1.5" aria-label="Evidence kinds">
              {fact.evidenceKinds.map((kind) => {
                const meta = EVIDENCE_WEIGHTS[kind];
                const isContradiction = kind === 'contradiction';
                return (
                  <StatusBadge key={kind} tone={isContradiction ? 'danger' : meta?.primary ? 'brand' : 'neutral'}>
                    <span className="font-mono">{kind}</span>
                  </StatusBadge>
                );
              })}
            </div>

            <p className="text-[11px]" style={{ color: 'var(--fg-secondary)' }}>
              <strong>Rationale:</strong> {fact.rationale} · Proposed by:{' '}
              <span className="font-mono">{fact.producedByAgentKey}</span>
            </p>

            {/* Verbatim Source Quote Citations (full subtle border — zero one-sided accent strip) */}
            <div className="space-y-2 pt-2 border-t" style={{ borderColor: 'var(--border-subtle)' }}>
              {fact.citations.map((cit) => (
                <blockquote key={cit.id} className="polo-subpanel m-0 p-3 text-xs space-y-1">
                  <div className="flex flex-wrap items-center justify-between gap-2 text-[11px]">
                    <span className="font-semibold inline-flex items-center gap-1">
                      <Quote className="h-3 w-3 polo-brand-text" aria-hidden="true" />
                      {cit.documentName} · {cit.locator}
                    </span>
                    {cit.verifiedVerbatim && (
                      <span className="inline-flex items-center gap-1" style={{ color: 'var(--success)' }}>
                        <CheckCircle2 className="h-3 w-3" aria-hidden="true" />
                        Verbatim Verified
                      </span>
                    )}
                  </div>
                  <p className="italic" style={{ color: 'var(--fg-secondary)' }}>
                    “{cit.quote}”
                  </p>
                </blockquote>
              ))}
            </div>
          </article>
        );
      })}
    </div>
  );
};

interface PendingDismissal {
  timerId: number;
  previousStatus: BidFactItem['status'];
  toastId: string;
  idempotencyKey: string;
}

export const RfpWorkspacePage: React.FC = () => {
  const { t } = useI18n();
  const toast = useToast();
  const [searchParams] = useSearchParams();
  const workspaceId = searchParams.get('ws') || 'default';

  const {
    data: workspace,
    setData: setWorkspace,
    loading,
    error,
    reload,
  } = usePoloQuery(`rfp:${workspaceId}`, (signal) => poloApi.getRfpWorkspace(workspaceId, signal));

  const [streamStatus, setStreamStatus] = useState<'streaming' | 'preview' | 'disconnected'>('disconnected');
  const [busyFactId, setBusyFactId] = useState<string | null>(null);
  const [busyIssueId, setBusyIssueId] = useState<string | null>(null);
  const [gateBusy, setGateBusy] = useState<'gate1' | 'gate2' | null>(null);
  const [banner, setBanner] = useState<{ tone: 'success' | 'danger'; text: string } | null>(null);

  const pendingDismissalsRef = useRef<Map<string, PendingDismissal>>(new Map());
  const mountedRef = useRef(true);

  const commitDismissal = useCallback(
    async (factId: string, useKeepalive = false) => {
      const pending = pendingDismissalsRef.current.get(factId);
      if (!pending) return;
      window.clearTimeout(pending.timerId);
      pendingDismissalsRef.current.delete(factId);
      toast.dismiss(pending.toastId);

      if (mountedRef.current) setBusyFactId(factId);
      try {
        const res = await poloApi.decideBidFact(factId, 'dismiss', undefined, {
          keepalive: useKeepalive,
          idempotencyKey: pending.idempotencyKey,
        });
        if (!mountedRef.current) return;
        setWorkspace((prev) =>
          prev
            ? {
                ...prev,
                bidFacts: prev.bidFacts.map((f) =>
                  f.id === factId
                    ? {
                        ...f,
                        status: res.status,
                        decidedBy: 'Current Reviewer',
                        decidedAt: new Date().toISOString(),
                      }
                    : f,
                ),
              }
            : prev,
        );
        setBanner({
          tone: 'success',
          text: `Claim ${factId} permanently dismissed and blocked from re-proposal.`,
        });
      } catch (err) {
        if (!mountedRef.current) return;
        setWorkspace((prev) =>
          prev
            ? {
                ...prev,
                bidFacts: prev.bidFacts.map((f) =>
                  f.id === factId ? { ...f, status: pending.previousStatus } : f,
                ),
              }
            : prev,
        );
        const msg = err instanceof Error ? err.message : 'Unable to dismiss claim';
        setBanner({ tone: 'danger', text: msg });
        toast.error(msg);
      } finally {
        if (mountedRef.current) setBusyFactId(null);
      }
    },
    [setWorkspace, toast],
  );

  const flushAllPendingDismissals = useCallback(
    (useKeepalive: boolean) => {
      for (const factId of Array.from(pendingDismissalsRef.current.keys())) {
        void commitDismissal(factId, useKeepalive);
      }
    },
    [commitDismissal],
  );

  const flushRef = useRef(flushAllPendingDismissals);
  flushRef.current = flushAllPendingDismissals;

  useEffect(() => {
    mountedRef.current = true;
    const onPageHide = () => flushRef.current(true);
    const onVisibilityChange = () => {
      if (document.visibilityState === 'hidden') {
        flushRef.current(true);
      }
    };
    window.addEventListener('pagehide', onPageHide);
    document.addEventListener('visibilitychange', onVisibilityChange);
    return () => {
      mountedRef.current = false;
      window.removeEventListener('pagehide', onPageHide);
      document.removeEventListener('visibilitychange', onVisibilityChange);
      flushRef.current(true);
    };
  }, []);

  useEffect(() => {
    if (!workspace || !workspace.id || !workspace.orchestrationId) return;
    return subscribeRfpStream(
      workspace.id,
      workspace.orchestrationId,
      (ev) => {
        setWorkspace((prev) => {
          if (!prev) return prev;
          return {
            ...prev,
            pipelineStages: prev.pipelineStages.map((st) =>
              st.key === ev.stageKey
                ? {
                    ...st,
                    status: ev.status === 'failed' ? 'blocked' : ev.status,
                  }
                : st,
            ),
          };
        });
      },
      setStreamStatus,
    );
  }, [workspace?.id, workspace?.orchestrationId, setWorkspace]);

  const handleBidFactDecision = async (factId: string, decision: 'accept' | 'dismiss') => {
    if (!workspace) return;

    // Client-buffered 5-second Undo toast for terminal Dismiss (preserves DB terminal invariant)
    if (decision === 'dismiss') {
      if (pendingDismissalsRef.current.has(factId)) return;
      const target = workspace.bidFacts.find((f) => f.id === factId);
      if (!target || target.status === 'DISMISSED') return;

      const previousStatus = target.status;
      const idempotencyKey = generateIdempotencyKey();
      const toastId = `undo_bidfact_${factId}`;

      setWorkspace((prev) =>
        prev
          ? {
              ...prev,
              bidFacts: prev.bidFacts.map((f) =>
                f.id === factId ? { ...f, status: 'DISMISSED' } : f,
              ),
            }
          : prev,
      );

      const timerId = window.setTimeout(() => {
        void commitDismissal(factId, false);
      }, DISMISS_UNDO_WINDOW_MS);

      pendingDismissalsRef.current.set(factId, {
        timerId,
        previousStatus,
        toastId,
        idempotencyKey,
      });

      toast.warning(`Claim ${target.requirementCode} queued for permanent dismissal (commits in 5s).`, {
        id: toastId,
        durationMs: DISMISS_UNDO_WINDOW_MS,
        undoLabel: 'Undo Dismiss',
        onUndo: () => {
          const entry = pendingDismissalsRef.current.get(factId);
          if (!entry) return;
          window.clearTimeout(entry.timerId);
          pendingDismissalsRef.current.delete(factId);
          setWorkspace((prev) =>
            prev
              ? {
                  ...prev,
                  bidFacts: prev.bidFacts.map((f) =>
                    f.id === factId ? { ...f, status: entry.previousStatus } : f,
                  ),
                }
              : prev,
          );
          toast.info(`Dismissal canceled — ${target.requirementCode} restored to Proposed.`);
        },
      });
      return;
    }

    // Immediate human-gated Accept
    setBusyFactId(factId);
    setBanner(null);
    try {
      const res = await poloApi.decideBidFact(factId, 'accept');
      setWorkspace((prev) =>
        prev
          ? {
              ...prev,
              bidFacts: prev.bidFacts.map((f) =>
                f.id === factId
                  ? {
                      ...f,
                      status: res.status,
                      decidedBy: 'Current Reviewer',
                      decidedAt: new Date().toISOString(),
                    }
                  : f,
              ),
            }
          : prev,
      );
      const msg = `Claim ${factId} accepted and promoted to the compliance matrix.`;
      setBanner({ tone: 'success', text: msg });
      toast.success(msg);
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Unable to record claim decision';
      setBanner({ tone: 'danger', text: msg });
      toast.error(msg);
    } finally {
      setBusyFactId(null);
    }
  };

  /**
   * Persist review issue status to backend API with optimistic UI & rollback on error.
   */
  const toggleIssueResolved = async (issueId: string, isUndo = false) => {
    if (!workspace) return;
    const target = workspace.reviewIssues.find((iss) => iss.id === issueId);
    if (!target) return;

    const prevResolved = target.resolved;
    const nextResolved = !prevResolved;
    setBusyIssueId(issueId);

    setWorkspace((prev) =>
      prev
        ? {
            ...prev,
            reviewIssues: prev.reviewIssues.map((iss) =>
              iss.id === issueId ? { ...iss, resolved: nextResolved } : iss,
            ),
          }
        : prev,
    );

    try {
      await poloApi.updateReviewIssue(workspace.id, issueId, nextResolved);
      if (!isUndo) {
        toast.success(
          nextResolved ? 'Review issue marked resolved.' : 'Review issue reopened.',
          {
            undoLabel: 'Undo',
            durationMs: 5000,
            onUndo: () => {
              void toggleIssueResolved(issueId, true);
            },
          },
        );
      }
    } catch (err) {
      setWorkspace((prev) =>
        prev
          ? {
              ...prev,
              reviewIssues: prev.reviewIssues.map((iss) =>
                iss.id === issueId ? { ...iss, resolved: prevResolved } : iss,
              ),
            }
          : prev,
      );
      const msg = err instanceof Error ? err.message : 'Unable to persist review issue status';
      setBanner({ tone: 'danger', text: msg });
      toast.error(msg);
    } finally {
      setBusyIssueId(null);
    }
  };

  const handleGateApprove = async (gate: 'approve-drafting' | 'rfp-approve') => {
    if (!workspace) return;
    setGateBusy(gate === 'approve-drafting' ? 'gate1' : 'gate2');
    setBanner(null);
    try {
      await poloApi.approveRfpGate(workspace.id, gate);
      setWorkspace((prev) =>
        prev
          ? {
              ...prev,
              gate1Approved: gate === 'approve-drafting' ? true : prev.gate1Approved,
              gate2Approved: gate === 'rfp-approve' ? true : prev.gate2Approved,
              pipelineStages:
                gate === 'rfp-approve'
                  ? prev.pipelineStages.map((s) =>
                      s.key === 'qa_review'
                        ? { ...s, status: 'completed' }
                        : s.key === 'compliance_fill'
                          ? { ...s, status: 'running' }
                          : s,
                    )
                  : prev.pipelineStages,
            }
          : prev,
      );
      const msg =
        gate === 'rfp-approve'
          ? 'Gate 2 final approval recorded; compliance fill stage unlocked.'
          : 'Gate 1 drafting plan approved by human reviewer.';
      setBanner({ tone: 'success', text: msg });
      toast.success(msg);
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Gate approval failed';
      setBanner({ tone: 'danger', text: msg });
      toast.error(msg);
    } finally {
      setGateBusy(null);
    }
  };

  if (loading && !workspace) return <LoadingState label={t('common.loading')} variant="cards" />;
  if (error || !workspace) {
    return (
      <ErrorState
        message={error || 'Unable to load RFP Workspace'}
        onRetry={() => void reload()}
      />
    );
  }

  const blockingIssues = workspace.reviewIssues.filter(
    (iss) => !iss.resolved && (iss.severity === 'critical' || iss.severity === 'high'),
  );
  const completedStages = workspace.pipelineStages.filter((s) => s.status === 'completed').length;
  const progressPct = Math.round((completedStages / workspace.pipelineStages.length) * 100);

  return (
    <div className="space-y-6">
      <div className="flex flex-col lg:flex-row lg:items-end justify-between gap-4">
        <div>
          <div className="flex flex-wrap items-center gap-2">
            <h1 className="text-2xl font-semibold tracking-tight">{t('rfp.title')}</h1>
            <NdaTierBadge tier={workspace.ndaTier} />
          </div>
          <p className="text-sm mt-1" style={{ color: 'var(--fg-secondary)' }}>
            {workspace.oppCode} · {workspace.title} · {workspace.accountName}
          </p>
        </div>
        <StatusBadge tone={streamStatus === 'streaming' ? 'success' : 'neutral'}>
          <Radio className="h-3.5 w-3.5" aria-hidden="true" />
          <span>
            Live Pipeline Stream:{' '}
            {streamStatus === 'streaming'
              ? 'Connected'
              : streamStatus === 'preview'
                ? 'Offline Preview'
                : 'Standby'}
          </span>
        </StatusBadge>
      </div>

      {/* Fail-Closed NDA Tier-D Warning Banner */}
      {workspace.ndaTier === 'D' && (
        <div
          role="alert"
          data-testid="nda-tier-d-warning"
          className="p-4 rounded-xl border flex items-start gap-3"
          style={{ borderColor: 'var(--danger)', backgroundColor: 'var(--danger-tint)' }}
        >
          <ShieldAlert className="h-5 w-5 shrink-0 mt-0.5" style={{ color: 'var(--danger)' }} aria-hidden="true" />
          <div className="text-xs space-y-1">
            <div className="font-semibold" style={{ color: 'var(--danger)' }}>
              NDA Tier-D · No AI Processing Allowed
            </div>
            <p>
              No AI Processing Allowed for documents classified as Tier-D confidential. External cloud models
              and automated AI execution are fail-closed blocked; only verified human review is permitted.
            </p>
          </div>
        </div>
      )}

      {banner && (
        <div
          role={banner.tone === 'success' ? 'status' : 'alert'}
          className="px-4 py-3 rounded-lg text-xs font-medium border"
          style={{
            backgroundColor: banner.tone === 'success' ? 'var(--success-tint)' : 'var(--danger-tint)',
            color: banner.tone === 'success' ? 'var(--success)' : 'var(--danger)',
            borderColor: banner.tone === 'success' ? 'var(--success)' : 'var(--danger)',
          }}
        >
          {banner.text}
        </div>
      )}

      {/* 10-Stage Live RFP Pipeline Progress Bar (GPU scaleX — zero transition-all) */}
      <section className="polo-card p-5 space-y-4" aria-label="10-Stage RFP Pipeline">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h2 className="text-sm font-semibold">10-Stage RFP Automation Pipeline</h2>
            <p className="text-xs tabular-nums" style={{ color: 'var(--fg-secondary)' }}>
              Run <span className="font-mono">{workspace.orchestrationId}</span> · {completedStages}/10 stages complete ({progressPct}%)
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              disabled={workspace.gate1Approved || gateBusy === 'gate1'}
              onClick={() => void handleGateApprove('approve-drafting')}
              className="polo-btn-secondary px-3 py-1.5 text-xs inline-flex items-center gap-1.5"
            >
              <ShieldCheck className="h-3.5 w-3.5" aria-hidden="true" />
              <span>{workspace.gate1Approved ? 'Gate 1 Approved' : 'Approve Gate 1 (Drafting)'}</span>
            </button>
            <button
              type="button"
              disabled={workspace.gate2Approved || blockingIssues.length > 0 || gateBusy === 'gate2'}
              onClick={() => void handleGateApprove('rfp-approve')}
              className="polo-btn-primary px-3 py-1.5 text-xs inline-flex items-center gap-1.5"
            >
              <FileCheck className="h-3.5 w-3.5" aria-hidden="true" />
              <span>
                {workspace.gate2Approved
                  ? 'Gate 2 Approved'
                  : blockingIssues.length > 0
                    ? `Gate 2 Blocked (${blockingIssues.length} High/Critical)`
                    : 'Approve Gate 2 (Final RFP)'}
              </span>
            </button>
          </div>
        </div>

        <div
          className="h-2 rounded-full overflow-hidden"
          style={{ backgroundColor: 'var(--surface-sunken)' }}
          role="progressbar"
          aria-valuenow={progressPct}
          aria-valuemin={0}
          aria-valuemax={100}
        >
          <div
            className="polo-progress-fill rounded-full"
            style={{
              transform: `scaleX(${progressPct / 100})`,
              backgroundColor: 'var(--brand-primary)',
            }}
          />
        </div>

        <ol className="grid grid-cols-2 sm:grid-cols-5 lg:grid-cols-10 gap-2">
          {workspace.pipelineStages.map((stage) => {
            const bg =
              stage.status === 'completed'
                ? 'var(--success-tint)'
                : stage.status === 'awaiting_approval'
                  ? 'var(--warning-tint)'
                  : stage.status === 'running'
                    ? 'var(--brand-primary-tint)'
                    : 'var(--surface-soft)';
            const fg =
              stage.status === 'completed'
                ? 'var(--success)'
                : stage.status === 'awaiting_approval'
                  ? 'var(--warning)'
                  : stage.status === 'running'
                    ? 'var(--brand-fg)'
                    : 'var(--fg-secondary)';
            return (
              <li
                key={stage.key}
                className="p-2 rounded-lg border text-[11px] space-y-1"
                style={{ backgroundColor: bg, color: fg, borderColor: 'var(--border-subtle)' }}
              >
                <div className="font-semibold truncate">{stage.label}</div>
                <div className="uppercase text-[10px] tracking-wide">
                  {stage.status.replace('_', ' ')}
                </div>
              </li>
            );
          })}
        </ol>
      </section>

      {/* 5-Persona Review Issues (Persisted via API with Rollback + Undo) */}
      <section className="polo-card p-5 space-y-3" aria-label="Gate 2 Review Issues">
        <div className="flex items-center justify-between">
          <h2 className="text-sm font-semibold inline-flex items-center gap-2">
            <AlertTriangle className="h-4 w-4" style={{ color: 'var(--warning)' }} aria-hidden="true" />
            <span>5-Persona Review Issues (Gate 2 Requires 0 Open High/Critical)</span>
          </h2>
          <StatusBadge tone={blockingIssues.length === 0 ? 'success' : 'danger'} className="tabular-nums">
            {blockingIssues.length} Blocking
          </StatusBadge>
        </div>
        {workspace.reviewIssues.length === 0 ? (
          <p className="text-xs" style={{ color: 'var(--fg-secondary)' }}>
            No open review findings for this workspace.
          </p>
        ) : (
          <div className="space-y-2">
            {workspace.reviewIssues.map((issue) => (
              <div
                key={issue.id}
                className="polo-subpanel p-3 flex flex-wrap items-center justify-between gap-3 text-xs"
              >
                <div className="flex flex-wrap items-center gap-2">
                  <StatusBadge
                    tone={
                      issue.severity === 'critical' || issue.severity === 'high' ? 'danger' : 'warning'
                    }
                  >
                    {issue.severity.toUpperCase()}
                  </StatusBadge>
                  <StatusBadge tone="neutral">{issue.persona}</StatusBadge>
                  <span className={issue.resolved ? 'line-through opacity-60' : 'font-medium'}>
                    {issue.title}
                  </span>
                </div>
                <button
                  type="button"
                  disabled={busyIssueId === issue.id}
                  onClick={() => void toggleIssueResolved(issue.id)}
                  className="polo-btn-secondary px-2.5 py-1 text-[11px]"
                >
                  {issue.resolved ? 'Reopen Issue' : 'Mark Resolved'}
                </button>
              </div>
            ))}
          </div>
        )}
      </section>

      {/* Propose-Only BidFact Compliance Strip */}
      <section className="space-y-3" aria-label="Propose-Only BidFact Compliance Ledger">
        <div>
          <h2 className="text-base font-semibold">Propose-Only BidFact Compliance Strip</h2>
          <p className="text-xs" style={{ color: 'var(--fg-secondary)' }}>
            Proposed claims carry deterministic confidence bands and verbatim citations. Dismissing a claim uses a 5-second Undo window before permanent lock.
          </p>
        </div>
        <BidFactComplianceStrip
          facts={workspace.bidFacts}
          onDecide={handleBidFactDecision}
          busyFactId={busyFactId}
        />
      </section>
    </div>
  );
};
