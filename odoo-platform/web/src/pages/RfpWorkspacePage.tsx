import React, { useCallback, useEffect, useState } from 'react';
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
import { poloApi, subscribeRfpStream } from '../lib/api';
import { EVIDENCE_WEIGHTS } from '../lib/bidMath';
import { useI18n } from '../lib/i18n';
import type { BidFactItem, RfpWorkspace } from '../lib/types';
import { ErrorState, LoadingState, NdaTierBadge, StatusBadge } from '../components/StateViews';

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
                  <StatusBadge tone={bandTone}>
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

            {/* Evidence Kinds Pills (ADR-0004 exact provenance) */}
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
              <strong>Rationale:</strong> {fact.rationale} · Agent:{' '}
              <span className="font-mono">{fact.producedByAgentKey}</span>
            </p>

            {/* Verbatim Source Quote Citations */}
            <div className="space-y-2 pt-2 border-t" style={{ borderColor: 'var(--border-subtle)' }}>
              {fact.citations.map((cit) => (
                <blockquote
                  key={cit.id}
                  className="m-0 p-3 rounded-lg border-s-2 text-xs space-y-1"
                  style={{
                    backgroundColor: 'var(--surface-soft)',
                    borderInlineStartColor: 'var(--brand-primary)',
                  }}
                >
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

export const RfpWorkspacePage: React.FC = () => {
  const { t } = useI18n();
  const [workspace, setWorkspace] = useState<RfpWorkspace | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [streamStatus, setStreamStatus] = useState<'streaming' | 'preview' | 'disconnected'>('disconnected');
  const [busyFactId, setBusyFactId] = useState<string | null>(null);
  const [gateBusy, setGateBusy] = useState<'gate1' | 'gate2' | null>(null);
  const [banner, setBanner] = useState<{ tone: 'success' | 'danger'; text: string } | null>(null);

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const ws = await poloApi.getRfpWorkspace('ws-142');
      setWorkspace(ws);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to load RFP workspace');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  useEffect(() => {
    if (!workspace) return;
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
                    status:
                      ev.status === 'failed'
                        ? 'blocked'
                        : ev.status,
                  }
                : st,
            ),
          };
        });
      },
      setStreamStatus,
    );
  }, [workspace?.id, workspace?.orchestrationId]);

  const handleBidFactDecision = async (factId: string, decision: 'accept' | 'dismiss') => {
    setBusyFactId(factId);
    setBanner(null);
    try {
      const res = await poloApi.decideBidFact(factId, decision);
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
        text:
          decision === 'accept'
            ? `BidFact ${factId} accepted and applied to compliance matrix.`
            : `BidFact ${factId} dismissed terminally (re-proposal blocked via value_hash).`,
      });
    } catch (err) {
      setBanner({
        tone: 'danger',
        text: err instanceof Error ? err.message : 'Unable to record BidFact decision',
      });
    } finally {
      setBusyFactId(null);
    }
  };

  const toggleIssueResolved = (issueId: string) => {
    setWorkspace((prev) =>
      prev
        ? {
            ...prev,
            reviewIssues: prev.reviewIssues.map((iss) =>
              iss.id === issueId ? { ...iss, resolved: !iss.resolved } : iss,
            ),
          }
        : prev,
    );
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
      setBanner({
        tone: 'success',
        text:
          gate === 'rfp-approve'
            ? 'Gate 2 approved with approval_confirmed=true; compliance_fill stage unlocked.'
            : 'Gate 1 (Approve Drafting) signed by human reviewer.',
      });
    } catch (err) {
      setBanner({
        tone: 'danger',
        text: err instanceof Error ? err.message : 'Gate approval failed',
      });
    } finally {
      setGateBusy(null);
    }
  };

  if (loading) return <LoadingState label={t('common.loading')} />;
  if (error || !workspace) {
    return <ErrorState message={error || 'Unable to load RFP Workspace'} onRetry={() => void load()} />;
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
            SSE Stream:{' '}
            {streamStatus === 'streaming'
              ? 'Connected (Live)'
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
              NDA Tier-D Strict Sovereignty Gate Active
            </div>
            <p>
              External cloud LLM calls and third-party Dust executors are fail-closed blocked for all documents tagged{' '}
              <code>nda_tier=&apos;D&apos;</code>. Only on-premise sovereign models and verified human review are permitted.
            </p>
          </div>
        </div>
      )}

      {banner && (
        <div
          role={banner.tone === 'success' ? 'status' : 'alert'}
          className="px-4 py-3 rounded-lg text-xs font-medium"
          style={{
            backgroundColor: banner.tone === 'success' ? 'var(--success-tint)' : 'var(--danger-tint)',
            color: banner.tone === 'success' ? 'var(--success)' : 'var(--danger)',
          }}
        >
          {banner.text}
        </div>
      )}

      {/* 10-Stage Live SSE RFP Pipeline Progress Bar */}
      <section className="polo-card p-5 space-y-4" aria-label="10-Stage RFP Pipeline">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h2 className="text-sm font-semibold">10-Stage RFP Automation Pipeline</h2>
            <p className="text-xs" style={{ color: 'var(--fg-secondary)' }}>
              Orchestration <span className="font-mono">{workspace.orchestrationId}</span> · {completedStages}/10 stages complete ({progressPct}%)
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
              title={
                blockingIssues.length > 0
                  ? 'Resolve all High/Critical review issues before Gate 2 approval'
                  : 'Approve Gate 2 and trigger compliance_fill'
              }
            >
              <FileCheck className="h-3.5 w-3.5" aria-hidden="true" />
              <span>
                {workspace.gate2Approved
                  ? 'Gate 2 Approved'
                  : blockingIssues.length > 0
                    ? `Gate 2 Blocked (${blockingIssues.length} High/Critical)`
                    : 'Approve Gate 2 (RFP Final)'}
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
            className="h-full transition-all"
            style={{ width: `${progressPct}%`, backgroundColor: 'var(--brand-primary)' }}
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
                    ? 'var(--brand-primary)'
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

      {/* 5-Persona Review Issues (Gate 2 Blocker) */}
      <section className="polo-card p-5 space-y-3" aria-label="Gate 2 Review Issues">
        <div className="flex items-center justify-between">
          <h2 className="text-sm font-semibold inline-flex items-center gap-2">
            <AlertTriangle className="h-4 w-4" style={{ color: 'var(--warning)' }} aria-hidden="true" />
            <span>5-Persona Review Issues (Gate 2 Requires 0 High/Critical Open)</span>
          </h2>
          <StatusBadge tone={blockingIssues.length === 0 ? 'success' : 'danger'}>
            {blockingIssues.length} Blocking
          </StatusBadge>
        </div>
        <div className="space-y-2">
          {workspace.reviewIssues.map((issue) => (
            <div
              key={issue.id}
              className="p-3 rounded-lg border flex flex-wrap items-center justify-between gap-3 text-xs"
              style={{ borderColor: 'var(--border-subtle)', backgroundColor: 'var(--surface-soft)' }}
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
                onClick={() => toggleIssueResolved(issue.id)}
                className="polo-btn-secondary px-2.5 py-1 text-[11px]"
              >
                {issue.resolved ? 'Reopen Issue' : 'Mark Resolved'}
              </button>
            </div>
          ))}
        </div>
      </section>

      {/* Propose-Only BidFact Compliance Strip */}
      <section className="space-y-3" aria-label="Propose-Only BidFact Compliance Ledger">
        <div>
          <h2 className="text-base font-semibold">Propose-Only BidFact Compliance Strip (ADR-0003 & ADR-0004)</h2>
          <p className="text-xs" style={{ color: 'var(--fg-secondary)' }}>
            AI agents propose claims priced deterministically by Rust polo-engine noisy-OR scorer. Humans accept or terminally dismiss every claim.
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
