import React, { useCallback, useEffect, useState } from 'react';
import {
  ArrowRight,
  Briefcase,
  Check,
  Code2,
  FileCheck2,
  MessageSquareQuote,
  Radar,
  UserCheck,
  X,
} from 'lucide-react';
import { poloApi } from '../lib/api';
import { useI18n } from '../lib/i18n';
import { formatMicros } from '../lib/micros';
import type { KamInitiativeStage, KamWorkspaceData } from '../lib/types';
import { ErrorState, LoadingState, StatusBadge } from '../components/StateViews';

const KAM_STAGES: ReadonlyArray<{ key: KamInitiativeStage; label: string }> = [
  { key: 'initiative', label: '1. Initiative' },
  { key: 'lead', label: '2. Qualified Lead' },
  { key: 'opportunity', label: '3. Opportunity (OPP)' },
  { key: 'dropped', label: '4. Dropped' },
];

const ALLOWED_NEXT_STAGES: Record<KamInitiativeStage, readonly KamInitiativeStage[]> = {
  initiative: ['lead', 'dropped'],
  lead: ['opportunity', 'dropped'],
  opportunity: [],
  dropped: [],
};

export const KamCockpitPage: React.FC = () => {
  const { t, locale } = useI18n();
  const [data, setData] = useState<KamWorkspaceData | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [abcRefInput, setAbcRefInput] = useState<Record<string, string>>({});
  const [feedback, setFeedback] = useState<string | null>(null);
  const [busyId, setBusyId] = useState<string | null>(null);

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const ws = await poloApi.getKamWorkspace();
      setData(ws);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to load KAM cockpit');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  const handleInitiativeTransition = async (initiativeId: string, nextStage: KamInitiativeStage) => {
    setBusyId(initiativeId);
    setFeedback(null);
    try {
      await poloApi.transitionKamInitiative(initiativeId, nextStage);
      setData((prev) =>
        prev
          ? {
              ...prev,
              initiatives: prev.initiatives.map((init) =>
                init.id === initiativeId ? { ...init, stage: nextStage } : init,
              ),
            }
          : prev,
      );
      setFeedback(`Transitioned initiative ${initiativeId} -> ${nextStage}.`);
    } catch (err) {
      setFeedback(err instanceof Error ? err.message : 'Initiative transition failed');
    } finally {
      setBusyId(null);
    }
  };

  const handleDraftDecision = async (draftId: string, action: 'approve' | 'reject') => {
    setBusyId(draftId);
    setFeedback(null);
    try {
      const res = await poloApi.decideKamDraft(draftId, action);
      setData((prev) =>
        prev
          ? {
              ...prev,
              drafts: prev.drafts.map((d) =>
                d.id === draftId ? { ...d, status: res.status } : d,
              ),
            }
          : prev,
      );
      setFeedback(
        action === 'approve'
          ? `Session draft ${draftId} human-approved and committed to notes/tasks.`
          : `Session draft ${draftId} rejected (no CRM records mutated).`,
      );
    } catch (err) {
      setFeedback(err instanceof Error ? err.message : 'Draft decision failed');
    } finally {
      setBusyId(null);
    }
  };

  const handleConfirmHandoff = async (handoffId: string, currentRef?: string) => {
    const refCode = (abcRefInput[handoffId] ?? currentRef ?? '').trim();
    if (!refCode) return;
    setBusyId(handoffId);
    setFeedback(null);
    try {
      const res = await poloApi.confirmKamHandoff(handoffId, refCode);
      setData((prev) =>
        prev
          ? {
              ...prev,
              handoffs: prev.handoffs.map((h) =>
                h.id === handoffId
                  ? { ...h, status: res.status, abcReferenceCode: res.abcReferenceCode }
                  : h,
              ),
            }
          : prev,
      );
      setFeedback(`ABC/OM Handoff confirmed with reference ${res.abcReferenceCode}.`);
    } catch (err) {
      setFeedback(err instanceof Error ? err.message : 'Handoff confirmation failed');
    } finally {
      setBusyId(null);
    }
  };

  if (loading) return <LoadingState label={t('common.loading')} />;
  if (error || !data) {
    return <ErrorState message={error || 'Unable to load KAM workspace'} onRetry={() => void load()} />;
  }

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-semibold tracking-tight">{t('kam.title')}</h1>
        <p className="text-sm mt-1" style={{ color: 'var(--fg-secondary)' }}>
          Key & Top accounts, strict 4-stage initiative Kanban, human-gated session draft approval, ABC/OM JSON handoffs & prospection mirror
        </p>
      </div>

      {feedback && (
        <div
          role="status"
          className="px-4 py-3 rounded-lg text-xs font-medium"
          style={{ backgroundColor: 'var(--success-tint)', color: 'var(--success)' }}
        >
          {feedback}
        </div>
      )}

      {/* KAM Portfolio Accounts */}
      <section className="grid grid-cols-1 md:grid-cols-2 gap-4" aria-label="KAM Accounts">
        {data.accounts.map((acc) => (
          <div key={acc.id} className="polo-card p-4 flex items-center justify-between gap-4">
            <div className="space-y-1">
              <div className="flex items-center gap-2">
                <Briefcase className="h-4 w-4 polo-brand-text" aria-hidden="true" />
                <span className="text-sm font-semibold">{acc.name}</span>
                <StatusBadge tone="brand">
                  {acc.tier.toUpperCase()}
                  {acc.rank ? ` #${acc.rank}` : ''}
                </StatusBadge>
              </div>
              <div className="text-xs" style={{ color: 'var(--fg-secondary)' }}>
                Model: {acc.ownerModel.replace('_', ' ')} · Sponsor: {acc.directorSponsor} ·{' '}
                {acc.activeInitiatives} initiatives
              </div>
            </div>
            <div className="text-end">
              <div className="text-[11px]" style={{ color: 'var(--fg-secondary)' }}>
                KAM Pipeline
              </div>
              <div className="text-base font-semibold tabular-nums">
                {formatMicros(acc.pipelineMicros, { currency: acc.currency, locale, compact: true })}
              </div>
            </div>
          </div>
        ))}
      </section>

      {/* 4-Stage Initiative Kanban */}
      <section className="space-y-3" aria-label="KAM 4-Stage Initiative Kanban">
        <h2 className="text-sm font-semibold">
          4-Stage Initiative Kanban (Strict Transitions: initiative → lead → opportunity | dropped)
        </h2>
        <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-4 gap-3">
          {KAM_STAGES.map((stage) => {
            const items = data.initiatives.filter((i) => i.stage === stage.key);
            return (
              <div
                key={stage.key}
                className="polo-card p-3 space-y-2.5"
                style={{ backgroundColor: 'var(--surface-soft)' }}
              >
                <div className="flex items-center justify-between pb-2 border-b" style={{ borderColor: 'var(--border-default)' }}>
                  <span className="text-xs font-semibold">{stage.label}</span>
                  <StatusBadge tone="neutral">{items.length}</StatusBadge>
                </div>
                {items.map((init) => {
                  const allowedNext = ALLOWED_NEXT_STAGES[init.stage];
                  return (
                    <article key={init.id} className="polo-card p-3 space-y-2">
                      <div className="flex items-center justify-between gap-2 text-[11px]">
                        <span className="font-mono font-semibold polo-brand-text">{init.code}</span>
                        {init.convertedOppCode && (
                          <StatusBadge tone="success">{init.convertedOppCode}</StatusBadge>
                        )}
                      </div>
                      <div className="text-xs font-semibold leading-snug">{init.title}</div>
                      <div className="text-[11px]" style={{ color: 'var(--fg-secondary)' }}>
                        {init.accountName} · {init.ownerName}
                      </div>
                      <div className="text-xs font-semibold tabular-nums">
                        {formatMicros(init.estimatedValueMicros, { currency: init.currency, locale, compact: true })}
                      </div>
                      {allowedNext.length > 0 && (
                        <div className="flex flex-wrap gap-1.5 pt-2 border-t" style={{ borderColor: 'var(--border-subtle)' }}>
                          {allowedNext.map((nextStage) => (
                            <button
                              key={nextStage}
                              type="button"
                              disabled={busyId === init.id}
                              onClick={() => void handleInitiativeTransition(init.id, nextStage)}
                              className="polo-btn-secondary px-2 py-1 text-[11px] inline-flex items-center gap-1"
                            >
                              <ArrowRight className="h-3 w-3" aria-hidden="true" />
                              <span>Move to {nextStage}</span>
                            </button>
                          ))}
                        </div>
                      )}
                    </article>
                  );
                })}
              </div>
            );
          })}
        </div>
      </section>

      {/* Human-Gated Session Draft Review + ABC/OM Handoff */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <section className="polo-card p-5 space-y-4" aria-label="Human-Gated Session Draft Review">
          <div className="flex items-center justify-between">
            <h2 className="text-sm font-semibold inline-flex items-center gap-2">
              <MessageSquareQuote className="h-4 w-4 polo-brand-text" aria-hidden="true" />
              <span>Human-Gated Session Draft Review</span>
            </h2>
            <StatusBadge tone="warning">
              <UserCheck className="h-3 w-3" aria-hidden="true" />
              <span>Human Actor Required</span>
            </StatusBadge>
          </div>
          <div className="space-y-3">
            {data.drafts.map((draft) => (
              <div
                key={draft.id}
                className="p-3.5 rounded-lg border space-y-2.5 text-xs"
                style={{ borderColor: 'var(--border-subtle)', backgroundColor: 'var(--surface-soft)' }}
              >
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span className="font-semibold">{draft.sessionTitle}</span>
                  <StatusBadge
                    tone={
                      draft.status === 'approved'
                        ? 'success'
                        : draft.status === 'rejected'
                          ? 'danger'
                          : 'warning'
                    }
                  >
                    {draft.status.toUpperCase()}
                  </StatusBadge>
                </div>
                <div className="text-[11px]" style={{ color: 'var(--fg-secondary)' }}>
                  {draft.accountName} · Consultant: {draft.consultantName} · Agent:{' '}
                  <span className="font-mono">{draft.aiAgentKey}</span>
                </div>
                <p>{draft.proposedNotes}</p>
                <ul className="space-y-1 ps-4 list-disc text-[11px]" style={{ color: 'var(--fg-secondary)' }}>
                  {draft.proposedTasks.map((task) => (
                    <li key={task}>{task}</li>
                  ))}
                </ul>
                {draft.status === 'pending' && (
                  <div className="flex items-center gap-2 pt-2">
                    <button
                      type="button"
                      disabled={busyId === draft.id}
                      onClick={() => void handleDraftDecision(draft.id, 'approve')}
                      className="polo-btn-primary px-3 py-1.5 text-xs inline-flex items-center gap-1"
                    >
                      <Check className="h-3.5 w-3.5" aria-hidden="true" />
                      <span>Approve & Commit</span>
                    </button>
                    <button
                      type="button"
                      disabled={busyId === draft.id}
                      onClick={() => void handleDraftDecision(draft.id, 'reject')}
                      className="polo-btn-secondary px-3 py-1.5 text-xs inline-flex items-center gap-1"
                    >
                      <X className="h-3.5 w-3.5" aria-hidden="true" />
                      <span>Reject Draft</span>
                    </button>
                  </div>
                )}
              </div>
            ))}
          </div>
        </section>

        {/* ABC/OM Handoff JSON Preview & Reference Confirmation */}
        <section className="polo-card p-5 space-y-4" aria-label="ABC/OM Handoff JSON Preview">
          <h2 className="text-sm font-semibold inline-flex items-center gap-2">
            <Code2 className="h-4 w-4 polo-brand-text" aria-hidden="true" />
            <span>ABC/OM Handoff JSON Preview & Confirmation</span>
          </h2>
          {data.handoffs.map((hof) => (
            <div
              key={hof.id}
              className="p-3.5 rounded-lg border space-y-3 text-xs"
              style={{ borderColor: 'var(--border-subtle)', backgroundColor: 'var(--surface-soft)' }}
            >
              <div className="flex items-center justify-between gap-2">
                <span className="font-semibold">
                  {hof.initiativeCode} · {hof.accountName}
                </span>
                <StatusBadge tone={hof.status === 'confirmed' ? 'success' : 'brand'}>
                  {hof.status.toUpperCase()}
                </StatusBadge>
              </div>
              <pre
                className="p-3 rounded-md overflow-x-auto text-[11px] font-mono m-0"
                style={{ backgroundColor: 'var(--surface-sunken)', color: 'var(--fg-primary)' }}
              >
                {JSON.stringify(hof.payloadJson, null, 2)}
              </pre>
              <div className="flex flex-wrap items-center gap-2">
                <input
                  type="text"
                  aria-label="ABC/OM Reference Code"
                  value={abcRefInput[hof.id] ?? hof.abcReferenceCode ?? ''}
                  onChange={(e) => setAbcRefInput((prev) => ({ ...prev, [hof.id]: e.target.value }))}
                  placeholder="ABC-2026-XXXX"
                  className="polo-input flex-1 px-2.5 py-1.5 text-xs font-mono"
                />
                <button
                  type="button"
                  disabled={busyId === hof.id || hof.status === 'confirmed'}
                  onClick={() => void handleConfirmHandoff(hof.id, hof.abcReferenceCode)}
                  className="polo-btn-primary px-3 py-1.5 text-xs inline-flex items-center gap-1"
                >
                  <FileCheck2 className="h-3.5 w-3.5" aria-hidden="true" />
                  <span>{hof.status === 'confirmed' ? 'Confirmed' : 'Confirm Reference'}</span>
                </button>
              </div>
            </div>
          ))}

          {/* Prospection Mirror */}
          <div className="pt-3 border-t space-y-2.5" style={{ borderColor: 'var(--border-default)' }}>
            <h3 className="text-xs font-semibold inline-flex items-center gap-1.5">
              <Radar className="h-3.5 w-3.5 polo-brand-text" aria-hidden="true" />
              <span>Prospection Mirror (ABC Read-Mirror + Manual Log)</span>
            </h3>
            {data.prospections.map((pr) => (
              <div
                key={pr.id}
                className="p-2.5 rounded-lg border flex flex-wrap items-center justify-between gap-2 text-xs"
                style={{ borderColor: 'var(--border-subtle)' }}
              >
                <div>
                  <span className="font-semibold">{pr.contactName}</span> · {pr.topic}
                  <div className="text-[11px]" style={{ color: 'var(--fg-secondary)' }}>
                    {pr.accountName} · {pr.loggedAt}
                  </div>
                </div>
                <div className="flex items-center gap-1.5">
                  <StatusBadge tone={pr.source === 'abc_mirror' ? 'info' : 'neutral'}>
                    {pr.source === 'abc_mirror' ? 'ABC Mirror' : 'Manual'}
                  </StatusBadge>
                  <StatusBadge tone="success">{pr.outcome.replace('_', ' ')}</StatusBadge>
                </div>
              </div>
            ))}
          </div>
        </section>
      </div>
    </div>
  );
};
