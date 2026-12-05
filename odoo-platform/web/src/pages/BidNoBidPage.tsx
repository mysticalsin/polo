import React, { useCallback, useEffect, useMemo, useState } from 'react';
import { AlertTriangle, Brain, CheckCircle2, History, Save } from 'lucide-react';
import { poloApi } from '../lib/api';
import {
  BID_CRITERIA,
  MIN_OVERRIDE_REASON_CHARS,
  computeBidComposite,
  validateOverrideRationale,
  type BidRatings,
  type BidVerdict,
} from '../lib/bidMath';
import { useI18n } from '../lib/i18n';
import type { BidScoreRecord } from '../lib/types';
import { ErrorState, LoadingState, StatusBadge } from '../components/StateViews';

const VERDICT_LABEL: Record<BidVerdict, string> = {
  bid: 'GO · BID (>= 75)',
  caution: 'PROCEED WITH CAUTION (50–74)',
  no_bid: 'NO-BID (< 50)',
};

export const BidNoBidPage: React.FC = () => {
  const { t } = useI18n();
  const [record, setRecord] = useState<BidScoreRecord | null>(null);
  const [ratings, setRatings] = useState<BidRatings>({});
  const [finalDecision, setFinalDecision] = useState<BidVerdict>('bid');
  const [overrideRationale, setOverrideRationale] = useState('');
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [saving, setSaving] = useState(false);
  const [saveFeedback, setSaveFeedback] = useState<{ ok: boolean; text: string } | null>(null);

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const data = await poloApi.getBidScore('opp-142');
      setRecord(data);
      setRatings(data.ratings);
      setFinalDecision(data.finalDecision);
      setOverrideRationale(data.overrideRationale);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to load Bid/No-Bid matrix');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  const computed = useMemo(() => computeBidComposite(ratings), [ratings]);
  const overrideCheck = useMemo(
    () => validateOverrideRationale(computed.verdict, finalDecision, overrideRationale),
    [computed.verdict, finalDecision, overrideRationale],
  );

  const handleRatingChange = (id: keyof BidRatings, value: number) => {
    const nextRatings = { ...ratings, [id]: value };
    setRatings(nextRatings);
    // Keep finalDecision synced when user has not explicitly overridden
    const nextComputed = computeBidComposite(nextRatings);
    if (finalDecision === computed.verdict) {
      setFinalDecision(nextComputed.verdict);
    }
  };

  const handleSave = async () => {
    if (!record || !overrideCheck.valid) return;
    setSaving(true);
    setSaveFeedback(null);
    try {
      const numericRatings: Record<string, number> = {};
      for (const c of BID_CRITERIA) {
        numericRatings[c.id] = ratings[c.id] ?? 0;
      }
      const res = await poloApi.saveBidScore(record.opportunityId, {
        ratings: numericRatings,
        finalDecision,
        overrideRationale: overrideRationale.trim(),
      });
      setRecord({ ...record, version: res.version, ratings, finalDecision, overrideRationale });
      setSaveFeedback({
        ok: true,
        text: `Saved Bid/No-Bid Matrix v${res.version} (Score ${computed.totalScore}/100 · Decision: ${finalDecision.toUpperCase()}).`,
      });
    } catch (err) {
      setSaveFeedback({
        ok: false,
        text: err instanceof Error ? err.message : 'Failed to persist Bid/No-Bid score',
      });
    } finally {
      setSaving(false);
    }
  };

  if (loading) return <LoadingState label={t('common.loading')} />;
  if (error || !record) {
    return <ErrorState message={error || 'Unable to load Bid/No-Bid record'} onRetry={() => void load()} />;
  }

  const verdictTone =
    computed.verdict === 'bid' ? 'success' : computed.verdict === 'caution' ? 'warning' : 'danger';

  return (
    <div className="space-y-6">
      <div className="flex flex-col md:flex-row md:items-end justify-between gap-4">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight">{t('bidMatrix.title')}</h1>
          <p className="text-sm mt-1" style={{ color: 'var(--fg-secondary)' }}>
            {record.oppCode} · {record.opportunityName} · Version v{record.version} (Total Weights = 100)
          </p>
        </div>
        <div className="flex items-center gap-2">
          <StatusBadge tone={verdictTone}>{VERDICT_LABEL[computed.verdict]}</StatusBadge>
          <button
            type="button"
            disabled={saving || !overrideCheck.valid}
            onClick={() => void handleSave()}
            className="polo-btn-primary px-4 py-2 text-xs inline-flex items-center gap-1.5"
          >
            <Save className="h-3.5 w-3.5" aria-hidden="true" />
            <span>{saving ? 'Saving...' : 'Commit Matrix Version'}</span>
          </button>
        </div>
      </div>

      {saveFeedback && (
        <div
          role={saveFeedback.ok ? 'status' : 'alert'}
          className="px-4 py-3 rounded-lg text-xs font-medium flex items-center gap-2"
          style={{
            backgroundColor: saveFeedback.ok ? 'var(--success-tint)' : 'var(--danger-tint)',
            color: saveFeedback.ok ? 'var(--success)' : 'var(--danger)',
          }}
        >
          <CheckCircle2 className="h-4 w-4 shrink-0" aria-hidden="true" />
          <span>{saveFeedback.text}</span>
        </div>
      )}

      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        {/* 10-Criteria Weighted Matrix */}
        <section className="polo-card p-5 lg:col-span-2 space-y-4" aria-label="10-Criteria Bid Matrix">
          <div className="flex items-center justify-between">
            <h2 className="text-sm font-semibold">10-Criteria Weighted Scoring (0–5 Scale)</h2>
            <span className="text-xs font-mono" style={{ color: 'var(--fg-secondary)' }}>
              Weights Sum = {computed.totalWeight}
            </span>
          </div>

          <div className="space-y-3">
            {BID_CRITERIA.map((criterion) => {
              const val = ratings[criterion.id] ?? 0;
              return (
                <div
                  key={criterion.id}
                  className="p-3.5 rounded-lg border space-y-2"
                  style={{ borderColor: 'var(--border-subtle)', backgroundColor: 'var(--surface-soft)' }}
                >
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div>
                      <span className="text-xs font-semibold">{criterion.label}</span>
                      <span className="ms-2 text-[11px] uppercase tracking-wider" style={{ color: 'var(--fg-tertiary)' }}>
                        {criterion.category} · {criterion.weight}%
                      </span>
                    </div>
                    <span className="text-xs font-mono font-semibold tabular-nums polo-brand-text">
                      {val.toFixed(1)} / 5.0
                    </span>
                  </div>
                  <p className="text-[11px]" style={{ color: 'var(--fg-secondary)' }}>
                    {criterion.guidance}
                  </p>
                  <input
                    type="range"
                    min={0}
                    max={5}
                    step={0.5}
                    value={val}
                    aria-label={`${criterion.label} score`}
                    onChange={(e) => handleRatingChange(criterion.id, Number(e.target.value))}
                    className="w-full accent-[#006b4f]"
                  />
                </div>
              );
            })}
          </div>
        </section>

        {/* Verdict Gauge, Override Rationale Gate & MemOS History */}
        <div className="space-y-6">
          <section className="polo-card p-5 space-y-4">
            <h2 className="text-sm font-semibold">Composite Score & Decision Gate</h2>
            <div className="flex items-baseline justify-between">
              <div className="text-4xl font-bold tabular-nums" data-testid="bid-total-score">
                {computed.totalScore}
                <span className="text-base font-normal" style={{ color: 'var(--fg-secondary)' }}>
                  /100
                </span>
              </div>
              <StatusBadge tone={verdictTone}>{computed.verdict.toUpperCase()}</StatusBadge>
            </div>

            <div className="grid grid-cols-2 gap-2 text-xs">
              {Object.entries(computed.categoryScores).map(([cat, score]) => (
                <div
                  key={cat}
                  className="p-2.5 rounded-md border flex items-center justify-between"
                  style={{ borderColor: 'var(--border-subtle)' }}
                >
                  <span className="capitalize" style={{ color: 'var(--fg-secondary)' }}>
                    {cat}
                  </span>
                  <span className="font-semibold tabular-nums">{score}%</span>
                </div>
              ))}
            </div>

            <div className="space-y-2 pt-2 border-t" style={{ borderColor: 'var(--border-default)' }}>
              <label className="block text-xs font-semibold" htmlFor="bid-final-decision">
                Executive Final Decision
              </label>
              <select
                id="bid-final-decision"
                value={finalDecision}
                onChange={(e) => setFinalDecision(e.target.value as BidVerdict)}
                className="polo-input w-full px-3 py-2 text-xs"
              >
                <option value="bid">GO · Proceed to Bid</option>
                <option value="caution">CAUTION · Conditional Bid</option>
                <option value="no_bid">NO-BID · Decline Tender</option>
              </select>
            </div>

            {overrideCheck.requiresRationale && (
              <div
                className="p-3 rounded-lg border space-y-2"
                style={{ borderColor: 'var(--warning)', backgroundColor: 'var(--warning-tint)' }}
              >
                <div className="flex items-center gap-1.5 text-xs font-semibold" style={{ color: 'var(--warning)' }}>
                  <AlertTriangle className="h-4 w-4 shrink-0" aria-hidden="true" />
                  <span>Override Rationale Gate (&ge; {MIN_OVERRIDE_REASON_CHARS} chars required)</span>
                </div>
                <textarea
                  rows={3}
                  value={overrideRationale}
                  onChange={(e) => setOverrideRationale(e.target.value)}
                  placeholder="Document executive justification for overriding computed verdict (notifies Bid Director)..."
                  aria-label="Override rationale"
                  className="polo-input w-full p-2.5 text-xs"
                />
                <div className="text-[11px] flex justify-between" style={{ color: 'var(--fg-primary)' }}>
                  <span>{overrideRationale.trim().length} characters</span>
                  {overrideCheck.remainingChars > 0 ? (
                    <span style={{ color: 'var(--danger)' }}>
                      {overrideCheck.remainingChars} more characters required
                    </span>
                  ) : (
                    <span style={{ color: 'var(--success)' }}>Rationale gate satisfied</span>
                  )}
                </div>
              </div>
            )}
          </section>

          {/* MemOS Calibration History */}
          <section className="polo-card p-5 space-y-3" aria-label="MemOS Calibration History">
            <h2 className="text-sm font-semibold inline-flex items-center gap-2">
              <Brain className="h-4 w-4 polo-brand-text" aria-hidden="true" />
              <span>MemOS L1/L2/L3 Calibration</span>
            </h2>
            <div className="space-y-2.5">
              {record.memosHistory.map((m) => (
                <div
                  key={m.id}
                  className="p-3 rounded-lg border space-y-1.5 text-xs"
                  style={{ borderColor: 'var(--border-subtle)', backgroundColor: 'var(--surface-soft)' }}
                >
                  <div className="flex items-center justify-between gap-2">
                    <StatusBadge tone={m.tier === 'L2_POLICY' ? 'warning' : 'info'}>{m.tier}</StatusBadge>
                    <span className="text-[11px] inline-flex items-center gap-1" style={{ color: 'var(--fg-tertiary)' }}>
                      <History className="h-3 w-3" aria-hidden="true" />
                      {m.recordedAt}
                    </span>
                  </div>
                  <p>{m.summary}</p>
                  <div className="text-[11px] font-medium polo-brand-text">{m.deltaNote}</div>
                </div>
              ))}
            </div>
          </section>
        </div>
      </div>
    </div>
  );
};
