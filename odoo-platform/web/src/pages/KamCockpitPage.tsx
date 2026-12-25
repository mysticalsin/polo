import React, { useState } from 'react';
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
import { poloApi, usePoloQuery } from '../lib/api';
import { useI18n } from '../lib/i18n';
import { formatMicros } from '../lib/micros';
import type { KamInitiativeStage } from '../lib/types';
import { EmptyState, ErrorState, LoadingState, StatusBadge } from '../components/StateViews';
import { useToast } from '../components/Toaster';

const KAM_STAGES: ReadonlyArray<{ key: KamInitiativeStage; label: string }> = [
  { key: 'initiative', label: 'Initiative' },
  { key: 'lead', label: 'Qualified Lead' },
  { key: 'opportunity', label: 'Opportunity' },
  { key: 'dropped', label: 'Dropped' },
];

const ALLOWED_NEXT_STAGES: Record<KamInitiativeStage, readonly KamInitiativeStage[]> = {
  initiative: ['lead', 'dropped'],
  lead: ['opportunity', 'dropped'],
  opportunity: [],
  dropped: [],
};

export const KamCockpitPage: React.FC = () => {
  const { t, locale } = useI18n();
  const toast = useToast();
  const { data, setData, loading, error, reload } = usePoloQuery('kam', (signal) =>
    poloApi.getKamWorkspace(signal),
  );

  const [abcRefInput, setAbcRefInput] = useState<Record<string, string>>({});
  const [feedback, setFeedback] = useState<{ tone: 'success' | 'error'; text: string } | null>(null);
  const [busyId, setBusyId] = useState<string | null>(null);

  const handleInitiativeTransition = async (
    initiativeId: string,
    nextStage: KamInitiativeStage,
    isUndo = false,
  ) => {
    const existing = data?.initiatives.find((i) => i.id === initiativeId);
    const prevStage = existing?.stage;
    setBusyId(initiativeId);
    setFeedback(null);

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

    try {
      await poloApi.transitionKamInitiative(initiativeId, nextStage);
      const msg = `Moved initiative ${existing?.code ?? initiativeId} to ${nextStage}.`;
      setFeedback({ tone: 'success', text: msg });
      if (!isUndo && prevStage && nextStage === 'lead') {
        toast.success(msg, {
          undoLabel: 'Undo Move',
          durationMs: 5000,
          onUndo: () => void handleInitiativeTransition(initiativeId, prevStage, true),
        });
      } else {
        toast.success(msg);
      }
    } catch (err) {
      if (prevStage) {
        setData((prev) =>
          prev
            ? {
                ...prev,
                initiatives: prev.initiatives.map((init) =>
                  init.id === initiativeId ? { ...init, stage: prevStage } : init,
                ),
              }
            : prev,
        );
      }
      const msg = err instanceof Error ? err.message : 'Initiative transition failed';
      setFeedback({ tone: 'error', text: msg });
      toast.error(msg);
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
      const msg =
        action === 'approve'
          ? `Session draft ${draftId} approved and committed to notes and tasks.`
          : `Session draft ${draftId} rejected — no CRM records modified.`;
      setFeedback({ tone: 'success', text: msg });
      toast.success(msg);
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Draft decision failed';
      setFeedback({ tone: 'error', text: msg });
      toast.error(msg);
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
      const msg = `ABC/OM handoff confirmed with reference ${res.abcReferenceCode}.`;
      setFeedback({ tone: 'success', text: msg });
      toast.success(msg);
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Handoff confirmation failed';
      setFeedback({ tone: 'error', text: msg });
      toast.error(msg);
    } finally {
      setBusyId(null);
    }
  };

  if (loading && !data) return <LoadingState label={t('common.loading')} variant="kanban" />;
  if (error || !data) {
    return (
      <ErrorState
        message={error || 'Unable to load KAM workspace'}
        onRetry={() => void reload()}
      />
    );
  }

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-semibold tracking-tight">{t('kam.title')}</h1>
        <p className="text-sm mt-1" style={{ color: 'var(--fg-secondary)' }}>
          Key accounts, initiative progression board, human-gated session drafts &amp; ABC/OM handoffs
        </p>
      </div>

      {/* Severity-Aware Inline Feedback (Error -> Red Alert, Success -> Green Status) */}
      {feedback && (
        <div
          role={feedback.tone === 'error' ? 'alert' : 'status'}
          data-feedback-tone={feedback.tone}
          className="px-4 py-3 rounded-lg text-xs font-medium border"
          style={{
            backgroundColor: feedback.tone === 'error' ? 'var(--danger-tint)' : 'var(--success-tint)',
            color: feedback.tone === 'error' ? 'var(--danger)' : 'var(--success)',
            borderColor: feedback.tone === 'error' ? 'var(--danger)' : 'var(--success)',
          }}
        >
          {feedback.text}
        </div>
      )}

      {/* KAM Portfolio Accounts */}
      <section className="grid grid-cols-1 md:grid-cols-2 gap-4" aria-label="KAM Accounts">
        {data.accounts.length === 0 ? (
          <EmptyState
            title="No Key Accounts assigned"
            description="Designate strategic customer companies as Key Accounts to manage initiatives and session reviews here."
          />
        ) : (
          data.accounts.map((acc) => (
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
                <div className="text-xs tabular-nums" style={{ color: 'var(--fg-secondary)' }}>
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
          ))
        )}
      </section>

      {/* Initiative Progression Board (Concentric Inner Cards, Zero Decorative Step Numbers) */}
      <section className="space-y-3" aria-label="KAM Initiative Progression Board">
        <h2 className="text-sm font-semibold">Initiative Progression Board</h2>
        <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-4 gap-3">
          {KAM_STAGES.map((stage) => {
            const items = data.initiatives.filter((i) => i.stage === stage.key);
            return (
              <div
                key={stage.key}
                className="rounded-xl p-3 space-y-2.5"
                style={{ backgroundColor: 'var(--surface-soft)' }}
              >
                <div
                  className="flex items-center justify-between pb-2 border-b"
                  style={{ borderColor: 'var(--border-default)' }}
                >
                  <span className="text-xs font-semibold">{stage.label}</span>
                  <StatusBadge tone="neutral" className="tabular-nums">
                    {items.length}
                  </StatusBadge>
                </div>
                {items.length === 0 ? (
                  <div className="text-[11px] text-center py-6" style={{ color: 'var(--fg-tertiary)' }}>
                    No initiatives
                  </div>
                ) : (
                  items.map((init) => {
                    const allowedNext = ALLOWED_NEXT_STAGES[init.stage];
                    return (
                      <article
                        key={init.id}
                        className="rounded-lg border p-3 space-y-2"
                        style={{
                          backgroundColor: 'var(--surface-card)',
                          borderColor: 'var(--border-default)',
                          boxShadow: 'var(--shadow-xs)',
                        }}
                      >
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
                          {formatMicros(init.estimatedValueMicros, {
                            currency: init.currency,
                            locale,
                            compact: true,
                          })}
                        </div>
                        {allowedNext.length > 0 && (
                          <div
                            className="flex flex-wrap gap-1.5 pt-2 border-t"
                            style={{ borderColor: 'var(--border-subtle)' }}
                          >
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
                  })
                )}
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
              <span>Human Reviewer Required</span>
            </StatusBadge>
          </div>
          {data.drafts.length === 0 ? (
            <p className="text-xs" style={{ color: 'var(--fg-secondary)' }}>
              No meeting transcript drafts pending review.
            </p>
          ) : (
            <div className="space-y-3">
              {data.drafts.map((draft) => (
                <div key={draft.id} className="polo-subpanel p-3.5 space-y-2.5 text-xs">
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
                    {draft.accountName} · Consultant: {draft.consultantName}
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
                        <span>Approve &amp; Commit</span>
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
          )}
        </section>

        {/* ABC/OM Handoff Payload & Reference Confirmation */}
        <section className="polo-card p-5 space-y-4" aria-label="ABC/OM Handoff Preview">
          <h2 className="text-sm font-semibold inline-flex items-center gap-2">
            <Code2 className="h-4 w-4 polo-brand-text" aria-hidden="true" />
            <span>ABC/OM Handoff Preview &amp; Confirmation</span>
          </h2>
          {data.handoffs.length === 0 ? (
            <p className="text-xs" style={{ color: 'var(--fg-secondary)' }}>
              No handoffs generated yet. Promote a qualified lead to Opportunity to mint a handoff payload.
            </p>
          ) : (
            data.handoffs.map((hof) => (
              <div key={hof.id} className="polo-subpanel p-3.5 space-y-3 text-xs">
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
            ))
          )}

          {/* Prospection Mirror */}
          <div className="pt-3 border-t space-y-2.5" style={{ borderColor: 'var(--border-default)' }}>
            <h3 className="text-xs font-semibold inline-flex items-center gap-1.5">
              <Radar className="h-3.5 w-3.5 polo-brand-text" aria-hidden="true" />
              <span>Prospection Activity Log</span>
            </h3>
            {data.prospections.length === 0 ? (
              <p className="text-xs" style={{ color: 'var(--fg-secondary)' }}>
                No prospection touchpoints logged yet.
              </p>
            ) : (
              data.prospections.map((pr) => (
                <div
                  key={pr.id}
                  className="polo-subpanel p-2.5 flex flex-wrap items-center justify-between gap-2 text-xs"
                >
                  <div>
                    <span className="font-semibold">{pr.contactName}</span> · {pr.topic}
                    <div className="text-[11px] tabular-nums" style={{ color: 'var(--fg-secondary)' }}>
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
              ))
            )}
          </div>
        </section>
      </div>
    </div>
  );
};
