import React, { useCallback, useEffect, useMemo, useState } from 'react';
import { useSearchParams } from 'react-router-dom';
import { ArrowRight, Kanban, List, Sparkles, Swords, Trophy, Users } from 'lucide-react';
import { odooDeepLink, poloApi } from '../lib/api';
import { useI18n } from '../lib/i18n';
import { formatMicros, sumMicros, toBigIntMicros } from '../lib/micros';
import { PIPELINE_STAGES, type OpportunityRecord, type StageKey } from '../lib/types';
import { DataTable, type DataTableColumn } from '../components/DataTable';
import { RecordSheet } from '../components/RecordSheet';
import { ErrorState, LoadingState, NdaTierBadge, StatusBadge } from '../components/StateViews';

export const PipelineKanbanPage: React.FC = () => {
  const { t, locale } = useI18n();
  const [searchParams, setSearchParams] = useSearchParams();

  const [opportunities, setOpportunities] = useState<OpportunityRecord[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [mutatingId, setMutatingId] = useState<string | null>(null);
  const [mutationError, setMutationError] = useState<string | null>(null);
  const [sheetTab, setSheetTab] = useState<'overview' | 'decision_unit' | 'competitors' | 'win_loss'>('overview');

  const viewMode = searchParams.get('view') === 'list' ? 'list' : 'kanban';
  const stageFilter = searchParams.get('stage') || 'all';
  const searchQuery = searchParams.get('q') || '';
  const selectedOppId = searchParams.get('opp');

  const updateParam = (key: string, value: string | null) => {
    const next = new URLSearchParams(searchParams);
    if (!value || value === 'all') {
      next.delete(key);
    } else {
      next.set(key, value);
    }
    setSearchParams(next, { replace: true });
  };

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const list = await poloApi.getOpportunities();
      setOpportunities(list);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to load pipeline');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  const filtered = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return opportunities.filter((opp) => {
      if (stageFilter !== 'all' && opp.stageKey !== stageFilter) return false;
      if (!q) return true;
      return `${opp.oppCode} ${opp.name} ${opp.accountName} ${opp.ownerName}`.toLowerCase().includes(q);
    });
  }, [opportunities, stageFilter, searchQuery]);

  const selectedOpp = useMemo(
    () => opportunities.find((o) => o.id === selectedOppId) ?? null,
    [opportunities, selectedOppId],
  );

  const handleStageTransition = async (opp: OpportunityRecord, nextStage: StageKey) => {
    if (opp.stageKey === nextStage) return;
    const prevStage = opp.stageKey;
    const nextMeta = PIPELINE_STAGES.find((s) => s.key === nextStage);
    setMutatingId(opp.id);
    setMutationError(null);

    setOpportunities((prev) =>
      prev.map((item) =>
        item.id === opp.id
          ? { ...item, stageKey: nextStage, probability: nextMeta?.probability ?? item.probability }
          : item,
      ),
    );

    try {
      await poloApi.transitionOpportunityStage(opp.id, nextStage);
    } catch (err) {
      // Revert optimistic transition on error
      setOpportunities((prev) =>
        prev.map((item) =>
          item.id === opp.id ? { ...item, stageKey: prevStage, probability: opp.probability } : item,
        ),
      );
      setMutationError(err instanceof Error ? err.message : 'Stage transition failed');
    } finally {
      setMutatingId(null);
    }
  };

  const tableColumns: DataTableColumn<OpportunityRecord>[] = [
    {
      key: 'oppCode',
      header: 'Code',
      sortValue: (row) => row.oppCode,
      render: (row) => <span className="font-mono font-semibold polo-brand-text">{row.oppCode}</span>,
    },
    {
      key: 'name',
      header: 'Opportunity',
      sortValue: (row) => row.name,
      render: (row) => (
        <div>
          <div className="font-medium">{row.name}</div>
          <div className="text-[11px]" style={{ color: 'var(--fg-secondary)' }}>
            {row.accountName} · {row.countryCode}
          </div>
        </div>
      ),
    },
    {
      key: 'stageKey',
      header: 'Stage',
      sortValue: (row) => row.stageKey,
      render: (row) => (
        <StatusBadge tone={row.stageKey === 'closed_won' ? 'success' : row.stageKey === 'closed_lost' ? 'danger' : 'brand'}>
          {PIPELINE_STAGES.find((s) => s.key === row.stageKey)?.label ?? row.stageKey}
        </StatusBadge>
      ),
    },
    {
      key: 'valueMicros',
      header: 'Deal Value',
      align: 'end',
      sortValue: (row) => toBigIntMicros(row.valueMicros),
      render: (row) => (
        <span className="font-semibold tabular-nums">
          {formatMicros(row.valueMicros, { currency: row.currency, locale })}
        </span>
      ),
    },
    {
      key: 'winProbabilityMl',
      header: 'ML Win Prob.',
      align: 'end',
      sortValue: (row) => row.winProbabilityMl,
      render: (row) => <span className="tabular-nums">{row.winProbabilityMl.toFixed(1)}%</span>,
    },
    {
      key: 'bidDeadline',
      header: 'Bid Deadline',
      sortValue: (row) => row.bidDeadline,
      render: (row) => <span className="tabular-nums">{row.bidDeadline}</span>,
    },
  ];

  if (loading) return <LoadingState label={t('common.loading')} />;
  if (error) return <ErrorState message={error} onRetry={() => void load()} />;

  return (
    <div className="space-y-6">
      <div className="flex flex-col md:flex-row md:items-end justify-between gap-4">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight">{t('pipeline.title')}</h1>
          <p className="text-sm mt-1" style={{ color: 'var(--fg-secondary)' }}>
            7 canonical stages (s1_lead → closed_lost) · exact 64-bit value_micros · URL-synced Opportunity 360° drawer
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <input
            type="search"
            value={searchQuery}
            onChange={(e) => updateParam('q', e.target.value || null)}
            placeholder="Filter OPP-xxxx, account, owner..."
            aria-label="Filter opportunities"
            className="polo-input px-3 py-1.5 text-xs w-56"
          />
          <select
            aria-label="Filter by stage"
            value={stageFilter}
            onChange={(e) => updateParam('stage', e.target.value)}
            className="polo-input px-2.5 py-1.5 text-xs"
          >
            <option value="all">All 7 stages</option>
            {PIPELINE_STAGES.map((s) => (
              <option key={s.key} value={s.key}>
                {s.label}
              </option>
            ))}
          </select>
          <div className="inline-flex rounded-md border overflow-hidden" style={{ borderColor: 'var(--border-default)' }}>
            <button
              type="button"
              onClick={() => updateParam('view', null)}
              aria-pressed={viewMode === 'kanban'}
              className="px-2.5 py-1.5 text-xs inline-flex items-center gap-1"
              style={{
                backgroundColor: viewMode === 'kanban' ? 'var(--brand-primary)' : 'var(--surface-card)',
                color: viewMode === 'kanban' ? 'var(--fg-on-brand)' : 'var(--fg-primary)',
              }}
            >
              <Kanban className="h-3.5 w-3.5" aria-hidden="true" />
              <span>Kanban</span>
            </button>
            <button
              type="button"
              onClick={() => updateParam('view', 'list')}
              aria-pressed={viewMode === 'list'}
              className="px-2.5 py-1.5 text-xs inline-flex items-center gap-1"
              style={{
                backgroundColor: viewMode === 'list' ? 'var(--brand-primary)' : 'var(--surface-card)',
                color: viewMode === 'list' ? 'var(--fg-on-brand)' : 'var(--fg-primary)',
              }}
            >
              <List className="h-3.5 w-3.5" aria-hidden="true" />
              <span>Table</span>
            </button>
          </div>
        </div>
      </div>

      {mutationError && (
        <ErrorState title="Stage transition rejected" message={mutationError} onRetry={() => setMutationError(null)} />
      )}

      {viewMode === 'list' ? (
        <DataTable
          rows={filtered}
          columns={tableColumns}
          getRowKey={(r) => r.id}
          selectedRowKey={selectedOppId}
          onRowClick={(row) => {
            setSheetTab('overview');
            updateParam('opp', row.id);
          }}
          caption="Pre-Sales Opportunities Table"
        />
      ) : (
        <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-4 2xl:grid-cols-7 gap-3 overflow-x-auto pb-2">
          {PIPELINE_STAGES.map((stage) => {
            const stageOpps = filtered.filter((o) => o.stageKey === stage.key);
            const stageTotal = sumMicros(stageOpps.map((o) => o.valueMicros));
            return (
              <section
                key={stage.key}
                aria-label={stage.label}
                className="polo-card p-3 flex flex-col gap-3 min-w-[240px]"
                style={{ backgroundColor: 'var(--surface-soft)' }}
              >
                <header className="flex items-center justify-between gap-2 pb-2 border-b" style={{ borderColor: 'var(--border-default)' }}>
                  <div>
                    <div className="text-xs font-semibold">{stage.label}</div>
                    <div className="text-[11px] tabular-nums" style={{ color: 'var(--fg-secondary)' }}>
                      {formatMicros(stageTotal, { currency: 'EUR', locale, compact: true })}
                    </div>
                  </div>
                  <StatusBadge tone="neutral">{stageOpps.length}</StatusBadge>
                </header>

                <div className="space-y-2.5 flex-1">
                  {stageOpps.length === 0 ? (
                    <div className="text-[11px] text-center py-6" style={{ color: 'var(--fg-tertiary)' }}>
                      No deals in stage
                    </div>
                  ) : (
                    stageOpps.map((opp) => (
                      <article
                        key={opp.id}
                        className="polo-card p-3 space-y-2 transition-shadow hover:shadow-md"
                      >
                        <div className="flex items-center justify-between gap-1">
                          <button
                            type="button"
                            onClick={() => {
                              setSheetTab('overview');
                              updateParam('opp', opp.id);
                            }}
                            className="font-mono text-[11px] font-semibold polo-brand-text hover:underline"
                          >
                            {opp.oppCode}
                          </button>
                          <span className="text-[11px] font-medium tabular-nums" style={{ color: 'var(--fg-secondary)' }}>
                            ML {opp.winProbabilityMl.toFixed(0)}%
                          </span>
                        </div>

                        <button
                          type="button"
                          onClick={() => {
                            setSheetTab('overview');
                            updateParam('opp', opp.id);
                          }}
                          className="block text-start text-xs font-semibold leading-snug hover:underline"
                        >
                          {opp.name}
                        </button>

                        <div className="text-[11px]" style={{ color: 'var(--fg-secondary)' }}>
                          {opp.accountName}
                        </div>

                        <div className="flex items-center justify-between gap-2 pt-1">
                          <span className="text-xs font-semibold tabular-nums">
                            {formatMicros(opp.valueMicros, { currency: opp.currency, locale, compact: true })}
                          </span>
                          {opp.ndaTier === 'D' && <StatusBadge tone="danger">NDA-D</StatusBadge>}
                        </div>

                        <div className="pt-2 border-t flex items-center gap-1" style={{ borderColor: 'var(--border-subtle)' }}>
                          <ArrowRight className="h-3 w-3 shrink-0" style={{ color: 'var(--fg-tertiary)' }} aria-hidden="true" />
                          <select
                            aria-label={`Move ${opp.oppCode} stage`}
                            disabled={mutatingId === opp.id}
                            value={opp.stageKey}
                            onChange={(e) => void handleStageTransition(opp, e.target.value as StageKey)}
                            className="polo-input w-full text-[11px] py-1 px-1.5"
                          >
                            {PIPELINE_STAGES.map((st) => (
                              <option key={st.key} value={st.key}>
                                {st.label}
                              </option>
                            ))}
                          </select>
                        </div>
                      </article>
                    ))
                  )}
                </div>
              </section>
            );
          })}
        </div>
      )}

      {/* URL-bound <Sheet> Opportunity 360° Drawer */}
      <RecordSheet
        open={Boolean(selectedOpp)}
        onClose={() => updateParam('opp', null)}
        title={selectedOpp ? `${selectedOpp.oppCode} · ${selectedOpp.name}` : ''}
        subtitle={
          selectedOpp
            ? `${selectedOpp.accountName} · Owner: ${selectedOpp.ownerName} · Bid Deadline: ${selectedOpp.bidDeadline}`
            : ''
        }
        badge={selectedOpp ? <NdaTierBadge tier={selectedOpp.ndaTier} /> : undefined}
        odooHref={selectedOpp ? odooDeepLink('crm.lead', selectedOpp.odooLeadId) : undefined}
      >
        {selectedOpp && (
          <div className="space-y-5">
            <div className="grid grid-cols-3 gap-3">
              <div className="p-3 rounded-lg border" style={{ borderColor: 'var(--border-default)' }}>
                <div className="text-[11px]" style={{ color: 'var(--fg-secondary)' }}>Exact Deal Value</div>
                <div className="text-sm font-semibold tabular-nums mt-0.5">
                  {formatMicros(selectedOpp.valueMicros, { currency: selectedOpp.currency, locale })}
                </div>
              </div>
              <div className="p-3 rounded-lg border" style={{ borderColor: 'var(--border-default)' }}>
                <div className="text-[11px]" style={{ color: 'var(--fg-secondary)' }}>ML Win Prob.</div>
                <div className="text-sm font-semibold tabular-nums mt-0.5">{selectedOpp.winProbabilityMl.toFixed(1)}%</div>
              </div>
              <div className="p-3 rounded-lg border" style={{ borderColor: 'var(--border-default)' }}>
                <div className="text-[11px]" style={{ color: 'var(--fg-secondary)' }}>Bid/No-Bid Score</div>
                <div className="text-sm font-semibold tabular-nums mt-0.5">
                  {selectedOpp.bidScore !== undefined ? `${selectedOpp.bidScore}/100` : 'Unscored'}
                </div>
              </div>
            </div>

            {/* Sub-tabs inside Opportunity 360° Sheet */}
            <div className="flex flex-wrap gap-1 border-b pb-2" style={{ borderColor: 'var(--border-default)' }} role="tablist">
              {[
                { id: 'overview', label: 'Overview', icon: Sparkles },
                { id: 'decision_unit', label: `Decision Unit (${selectedOpp.decisionUnit.length})`, icon: Users },
                { id: 'competitors', label: `Competitor Radar (${selectedOpp.competitors.length})`, icon: Swords },
                { id: 'win_loss', label: 'Win / Loss', icon: Trophy },
              ].map((tab) => {
                const Icon = tab.icon;
                const active = sheetTab === tab.id;
                return (
                  <button
                    key={tab.id}
                    role="tab"
                    type="button"
                    aria-selected={active}
                    onClick={() => setSheetTab(tab.id as typeof sheetTab)}
                    className="px-3 py-1.5 rounded-md text-xs font-medium inline-flex items-center gap-1.5"
                    style={{
                      backgroundColor: active ? 'var(--brand-primary-tint)' : 'transparent',
                      color: active ? 'var(--brand-primary)' : 'var(--fg-secondary)',
                    }}
                  >
                    <Icon className="h-3.5 w-3.5" aria-hidden="true" />
                    <span>{tab.label}</span>
                  </button>
                );
              })}
            </div>

            {sheetTab === 'overview' && (
              <div className="space-y-3 text-xs">
                <div className="flex justify-between py-2 border-b" style={{ borderColor: 'var(--border-subtle)' }}>
                  <span style={{ color: 'var(--fg-secondary)' }}>Canonical Stage</span>
                  <span className="font-semibold">
                    {PIPELINE_STAGES.find((s) => s.key === selectedOpp.stageKey)?.label}
                  </span>
                </div>
                <div className="flex justify-between py-2 border-b" style={{ borderColor: 'var(--border-subtle)' }}>
                  <span style={{ color: 'var(--fg-secondary)' }}>Raw Micros (BigInt)</span>
                  <span className="font-mono">{selectedOpp.valueMicros}</span>
                </div>
                <div className="flex justify-between py-2 border-b" style={{ borderColor: 'var(--border-subtle)' }}>
                  <span style={{ color: 'var(--fg-secondary)' }}>Country Scope</span>
                  <span>{selectedOpp.countryCode}</span>
                </div>
              </div>
            )}

            {sheetTab === 'decision_unit' && (
              <div className="space-y-2.5">
                {selectedOpp.decisionUnit.length === 0 ? (
                  <p className="text-xs" style={{ color: 'var(--fg-secondary)' }}>
                    No stakeholders mapped yet. Add stakeholders in Odoo polo.decision.unit.
                  </p>
                ) : (
                  selectedOpp.decisionUnit.map((member) => (
                    <div
                      key={member.id}
                      className="p-3 rounded-lg border flex items-center justify-between gap-3"
                      style={{ borderColor: 'var(--border-subtle)', backgroundColor: 'var(--surface-soft)' }}
                    >
                      <div>
                        <div className="text-xs font-semibold">{member.name}</div>
                        <div className="text-[11px]" style={{ color: 'var(--fg-secondary)' }}>
                          {member.title} · {member.role}
                        </div>
                      </div>
                      <div className="flex items-center gap-1.5">
                        <StatusBadge tone={member.influence === 'high' ? 'brand' : 'neutral'}>
                          {member.influence} influence
                        </StatusBadge>
                        <StatusBadge
                          tone={
                            member.sentiment === 'champion' || member.sentiment === 'positive'
                              ? 'success'
                              : member.sentiment === 'skeptical' || member.sentiment === 'opposed'
                                ? 'warning'
                                : 'neutral'
                          }
                        >
                          {member.sentiment}
                        </StatusBadge>
                      </div>
                    </div>
                  ))
                )}
              </div>
            )}

            {sheetTab === 'competitors' && (
              <div className="space-y-3">
                {selectedOpp.competitors.length === 0 ? (
                  <p className="text-xs" style={{ color: 'var(--fg-secondary)' }}>
                    No competitors logged yet for this opportunity.
                  </p>
                ) : (
                  selectedOpp.competitors.map((c) => (
                    <div
                      key={c.id}
                      className="p-3.5 rounded-lg border space-y-2"
                      style={{ borderColor: 'var(--border-subtle)', backgroundColor: 'var(--surface-soft)' }}
                    >
                      <div className="flex items-center justify-between">
                        <span className="text-xs font-semibold">
                          {c.name} {c.incumbent ? '(Incumbent)' : ''}
                        </span>
                        <StatusBadge tone={c.threatLevel === 'high' ? 'danger' : 'warning'}>
                          {c.threatLevel} threat
                        </StatusBadge>
                      </div>
                      <div className="text-xs" style={{ color: 'var(--fg-secondary)' }}>
                        <strong>Strengths:</strong> {c.strengths}
                      </div>
                      <div className="text-xs">
                        <strong>Counter-Play:</strong> {c.counterPlay}
                      </div>
                    </div>
                  ))
                )}
              </div>
            )}

            {sheetTab === 'win_loss' && (
              <div className="p-4 rounded-lg border space-y-2 text-xs" style={{ borderColor: 'var(--border-subtle)', backgroundColor: 'var(--surface-soft)' }}>
                {selectedOpp.winLossNote ? (
                  <>
                    <div className="flex items-center justify-between">
                      <span className="font-semibold">Recorded Win / Loss Debrief</span>
                      <StatusBadge tone={selectedOpp.winLossNote.outcome === 'won' ? 'success' : 'neutral'}>
                        {selectedOpp.winLossNote.outcome.toUpperCase()}
                      </StatusBadge>
                    </div>
                    <p><strong>Primary Driver:</strong> {selectedOpp.winLossNote.primaryDriver}</p>
                    <p><strong>Lessons Learned:</strong> {selectedOpp.winLossNote.lessonsLearned}</p>
                  </>
                ) : (
                  <p style={{ color: 'var(--fg-secondary)' }}>
                    Win/Loss debrief unlocks once opportunity enters negotiation or closes.
                  </p>
                )}
              </div>
            )}
          </div>
        )}
      </RecordSheet>
    </div>
  );
};
