import React, { useEffect, useState } from 'react';
import {
  Building2,
  Calendar,
  ExternalLink,
  FileText,
  Pin,
  Radar,
  SlidersHorizontal,
  Sparkles,
} from 'lucide-react';
import { odooDeepLink, poloApi, usePoloQuery } from '../lib/api';
import { useI18n } from '../lib/i18n';
import { formatMicros } from '../lib/micros';
import {
  EmptyState,
  ErrorState,
  LoadingState,
  ProvenanceBadge,
  StatusBadge,
} from '../components/StateViews';
import { useToast } from '../components/Toaster';

type BlockKey = 'provenance' | 'contracts' | 'governance' | 'crossSell' | 'signals';

const BLOCK_META: ReadonlyArray<{ key: BlockKey; label: string }> = [
  { key: 'provenance', label: 'Verified Provenance' },
  { key: 'contracts', label: 'Contracts & Rate Cards' },
  { key: 'governance', label: 'Governance Comitology' },
  { key: 'crossSell', label: 'Cross-Sell Whitespace' },
  { key: 'signals', label: 'Buying Signals' },
];

const BLOCK_PREFS_KEY = 'polo-account360-blocks';

function loadVisibleBlocks(): Record<BlockKey, boolean> {
  const defaults: Record<BlockKey, boolean> = {
    provenance: true,
    contracts: true,
    governance: true,
    crossSell: true,
    signals: true,
  };
  try {
    const raw = window.localStorage.getItem(BLOCK_PREFS_KEY);
    if (raw) {
      return { ...defaults, ...(JSON.parse(raw) as Partial<Record<BlockKey, boolean>>) };
    }
  } catch {
    // Ignore storage issues
  }
  return defaults;
}

export const AccountsCockpitPage: React.FC = () => {
  const { t, locale } = useI18n();
  const toast = useToast();
  const {
    data: accountsData,
    setData: setAccountsData,
    loading,
    error,
    reload,
  } = usePoloQuery('accounts', (signal) => poloApi.getAccounts(signal));

  const accounts = accountsData ?? [];
  const [selectedId, setSelectedId] = useState<string>('');
  const [blocks, setBlocks] = useState<Record<BlockKey, boolean>>(loadVisibleBlocks);
  const [overrideInput, setOverrideInput] = useState<{ key: string; value: string } | null>(null);
  const [savingKey, setSavingKey] = useState<string | null>(null);
  const [feedback, setFeedback] = useState<{ tone: 'success' | 'error'; text: string } | null>(null);

  useEffect(() => {
    if (!selectedId && accounts.length > 0) {
      setSelectedId(accounts[0].id);
    }
  }, [accounts, selectedId]);

  const toggleBlock = (key: BlockKey) => {
    setBlocks((prev) => {
      const next = { ...prev, [key]: !prev[key] };
      try {
        window.localStorage.setItem(BLOCK_PREFS_KEY, JSON.stringify(next));
      } catch {
        // Ignore storage errors
      }
      return next;
    });
  };

  const selectedAccount = accounts.find((a) => a.id === selectedId) ?? accounts[0];

  const handlePinOverride = async (accountId: string, fieldKey: string, value: string) => {
    const trimmed = value.trim();
    if (!trimmed) return;
    setSavingKey(fieldKey);
    setFeedback(null);
    try {
      await poloApi.pinAccountOverride(accountId, fieldKey, trimmed);
      setAccountsData((prev) =>
        (prev ?? []).map((acc) =>
          acc.id !== accountId
            ? acc
            : {
                ...acc,
                provenanceFields: acc.provenanceFields.map((pf) =>
                  pf.key === fieldKey
                    ? {
                        ...pf,
                        value: trimmed,
                        source: 'override',
                        verifiedBy: 'Current Reviewer',
                        verifiedAt: new Date().toISOString().slice(0, 10),
                      }
                    : pf,
                ),
              },
        ),
      );
      setOverrideInput(null);
      const msg = `Pinned verified override for "${fieldKey}".`;
      setFeedback({ tone: 'success', text: msg });
      toast.success(msg);
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Unable to save override';
      setFeedback({ tone: 'error', text: msg });
      toast.error(msg);
    } finally {
      setSavingKey(null);
    }
  };

  if (loading && accounts.length === 0) return <LoadingState label={t('common.loading')} variant="cards" />;
  if (error) return <ErrorState message={error} onRetry={() => void reload()} />;
  if (!selectedAccount) {
    return (
      <EmptyState
        title="No accounts available"
        description="Company records from your Odoo CRM synchronize automatically into this Account 360° view."
        action={
          <a
            href={odooDeepLink('res.partner')}
            target="_blank"
            rel="noreferrer"
            className="polo-btn-primary px-3 py-1.5 text-xs inline-flex items-center gap-1.5"
          >
            <span>Open Accounts in Odoo</span>
            <ExternalLink className="h-3.5 w-3.5" aria-hidden="true" />
          </a>
        }
      />
    );
  }

  return (
    <div className="space-y-6">
      <div className="flex flex-col lg:flex-row lg:items-end justify-between gap-4">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight">{t('accounts.title')}</h1>
          <p className="text-sm mt-1" style={{ color: 'var(--fg-secondary)' }}>
            Unified company golden record — verified provenance, rate cards, governance &amp; buying signals
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <select
            aria-label="Select Account"
            value={selectedAccount.id}
            onChange={(e) => setSelectedId(e.target.value)}
            className="polo-input px-3 py-1.5 text-xs font-medium"
          >
            {accounts.map((acc) => (
              <option key={acc.id} value={acc.id}>
                {acc.name} ({acc.countryCode})
              </option>
            ))}
          </select>
          <a
            href={odooDeepLink('res.partner', selectedAccount.odooPartnerId)}
            target="_blank"
            rel="noreferrer"
            className="polo-btn-secondary px-3 py-1.5 text-xs inline-flex items-center gap-1.5"
          >
            <span>Open Account in Odoo</span>
            <ExternalLink className="h-3.5 w-3.5" aria-hidden="true" />
          </a>
        </div>
      </div>

      {/* Account Summary Strip */}
      <section className="polo-card p-5 flex flex-col md:flex-row md:items-center justify-between gap-4">
        <div className="flex items-start gap-3">
          <div
            className="h-11 w-11 rounded-lg flex items-center justify-center shrink-0"
            style={{ backgroundColor: 'var(--brand-primary-tint)', color: 'var(--brand-fg)' }}
          >
            <Building2 className="h-5 w-5" aria-hidden="true" />
          </div>
          <div>
            <div className="flex flex-wrap items-center gap-2">
              <h2 className="text-lg font-semibold">{selectedAccount.name}</h2>
              <StatusBadge tone="brand">
                {selectedAccount.accountTier.toUpperCase()}
                {selectedAccount.topAccountRank ? ` #${selectedAccount.topAccountRank}` : ''}
              </StatusBadge>
              <StatusBadge tone="neutral">{selectedAccount.countryCode}</StatusBadge>
              <StatusBadge tone="success">KAM: {selectedAccount.kamStatus}</StatusBadge>
            </div>
            <p className="text-xs mt-1" style={{ color: 'var(--fg-secondary)' }}>
              {selectedAccount.industry} · {selectedAccount.domain} · Owner: {selectedAccount.kamOwner}
            </p>
          </div>
        </div>

        <div className="flex flex-wrap gap-6 text-xs">
          <div>
            <div style={{ color: 'var(--fg-secondary)' }}>Open Pre-Sales Pipeline</div>
            <div className="text-lg font-semibold tabular-nums">
              {formatMicros(selectedAccount.openPipelineMicros, { currency: selectedAccount.currency, locale })}
            </div>
          </div>
          <div>
            <div style={{ color: 'var(--fg-secondary)' }}>Annual Revenue</div>
            <div className="text-lg font-semibold tabular-nums">
              {formatMicros(selectedAccount.annualRevenueMicros, {
                currency: selectedAccount.currency,
                locale,
                compact: true,
              })}
            </div>
          </div>
        </div>
      </section>

      {/* Per-user customizable block toggles */}
      <section className="polo-card px-4 py-3 flex flex-wrap items-center gap-2" aria-label="Customize Cockpit Blocks">
        <span className="inline-flex items-center gap-1.5 text-xs font-semibold me-2" style={{ color: 'var(--fg-secondary)' }}>
          <SlidersHorizontal className="h-3.5 w-3.5" aria-hidden="true" />
          <span>Visible Sections:</span>
        </span>
        {BLOCK_META.map((b) => (
          <button
            key={b.key}
            type="button"
            onClick={() => toggleBlock(b.key)}
            aria-pressed={blocks[b.key]}
            className="polo-pressable px-2.5 py-1 rounded-full text-xs font-medium border"
            style={{
              backgroundColor: blocks[b.key] ? 'var(--brand-primary-tint)' : 'transparent',
              color: blocks[b.key] ? 'var(--brand-fg)' : 'var(--fg-secondary)',
              borderColor: blocks[b.key] ? 'var(--brand-fg)' : 'var(--border-default)',
            }}
          >
            {b.label}
          </button>
        ))}
      </section>

      {/* Severity-Aware Inline Feedback (Error -> Danger Red, Success -> Brand/Success Green) */}
      {feedback && (
        <div
          role={feedback.tone === 'error' ? 'alert' : 'status'}
          data-feedback-tone={feedback.tone}
          className="px-4 py-2.5 rounded-lg text-xs font-medium border"
          style={{
            backgroundColor: feedback.tone === 'error' ? 'var(--danger-tint)' : 'var(--success-tint)',
            color: feedback.tone === 'error' ? 'var(--danger)' : 'var(--success)',
            borderColor: feedback.tone === 'error' ? 'var(--danger)' : 'var(--success)',
          }}
        >
          {feedback.text}
        </div>
      )}

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        {/* Provenance Block */}
        {blocks.provenance && (
          <section className="polo-card p-5 space-y-4">
            <div className="flex items-center justify-between">
              <h3 className="text-sm font-semibold">Internal vs. External Provenance</h3>
              <StatusBadge tone="brand">Verified Source of Truth</StatusBadge>
            </div>
            {selectedAccount.provenanceFields.length === 0 ? (
              <p className="text-xs" style={{ color: 'var(--fg-secondary)' }}>
                No enriched or verified attributes recorded for this account yet.
              </p>
            ) : (
              <div className="space-y-3">
                {selectedAccount.provenanceFields.map((field) => {
                  const isEditing = overrideInput?.key === field.key;
                  return (
                    <div key={field.key} className="polo-subpanel p-3 space-y-2">
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <span className="text-xs font-semibold">{field.label}</span>
                        <ProvenanceBadge
                          source={field.source}
                          provider={field.provider}
                          confidenceBps={field.confidenceBps}
                        />
                      </div>
                      {isEditing ? (
                        <div className="flex items-center gap-2">
                          <input
                            type="text"
                            value={overrideInput.value}
                            onChange={(e) => setOverrideInput({ key: field.key, value: e.target.value })}
                            className="polo-input flex-1 px-2.5 py-1 text-xs"
                            aria-label={`Override value for ${field.label}`}
                          />
                          <button
                            type="button"
                            disabled={savingKey === field.key}
                            onClick={() => void handlePinOverride(selectedAccount.id, field.key, overrideInput.value)}
                            className="polo-btn-primary px-2.5 py-1 text-xs"
                          >
                            {savingKey === field.key ? 'Saving...' : 'Pin Override'}
                          </button>
                          <button
                            type="button"
                            onClick={() => setOverrideInput(null)}
                            className="polo-btn-secondary px-2 py-1 text-xs"
                          >
                            Cancel
                          </button>
                        </div>
                      ) : (
                        <div className="flex items-center justify-between gap-2">
                          <span className="text-sm font-medium">{field.value}</span>
                          <button
                            type="button"
                            onClick={() => setOverrideInput({ key: field.key, value: field.value })}
                            className="polo-btn-secondary px-2 py-1 text-[11px] inline-flex items-center gap-1"
                          >
                            <Pin className="h-3 w-3" aria-hidden="true" />
                            <span>Override</span>
                          </button>
                        </div>
                      )}
                      {field.verifiedBy && (
                        <div className="text-[11px] tabular-nums" style={{ color: 'var(--fg-tertiary)' }}>
                          Verified by {field.verifiedBy} on {field.verifiedAt}
                        </div>
                      )}
                    </div>
                  );
                })}
              </div>
            )}
          </section>
        )}

        {/* Contracts & Rate Cards */}
        {blocks.contracts && (
          <section className="polo-card p-5 space-y-4">
            <div className="flex items-center justify-between">
              <h3 className="text-sm font-semibold inline-flex items-center gap-2">
                <FileText className="h-4 w-4 polo-brand-text" aria-hidden="true" />
                <span>Contracts &amp; Rate Cards</span>
              </h3>
              <span className="text-xs tabular-nums" style={{ color: 'var(--fg-secondary)' }}>
                {selectedAccount.contracts.length} active agreements
              </span>
            </div>
            {selectedAccount.contracts.length === 0 ? (
              <p className="text-xs" style={{ color: 'var(--fg-secondary)' }}>
                No contract agreements linked to this account yet.
              </p>
            ) : (
              <div className="space-y-3">
                {selectedAccount.contracts.map((c) => (
                  <div key={c.id} className="polo-subpanel p-3 space-y-2">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <span className="text-xs font-semibold">
                        {c.reference} · {c.kind}
                      </span>
                      <StatusBadge tone={c.status === 'active' ? 'success' : 'warning'}>
                        {c.status.replace('_', ' ')}
                      </StatusBadge>
                    </div>
                    <div className="flex flex-wrap gap-3 text-[11px] tabular-nums" style={{ color: 'var(--fg-secondary)' }}>
                      <span>Countries: {c.countries.join(', ')}</span>
                      <span>Rebate: {(c.globalRebateBps / 100).toFixed(2)}%</span>
                      <span>Valid until: {c.validUntil}</span>
                    </div>
                    {c.rateCardSummary.length > 0 && (
                      <div className="pt-2 border-t space-y-1" style={{ borderColor: 'var(--border-default)' }}>
                        {c.rateCardSummary.map((r) => (
                          <div key={r.role} className="flex justify-between text-xs">
                            <span>{r.role}</span>
                            <span className="font-medium tabular-nums">
                              {formatMicros(r.dailyRateMicros, { currency: r.currency, locale })}/day
                            </span>
                          </div>
                        ))}
                      </div>
                    )}
                  </div>
                ))}
              </div>
            )}
          </section>
        )}

        {/* Governance Comitology */}
        {blocks.governance && (
          <section className="polo-card p-5 space-y-4">
            <h3 className="text-sm font-semibold inline-flex items-center gap-2">
              <Calendar className="h-4 w-4 polo-brand-text" aria-hidden="true" />
              <span>Governance Comitology</span>
            </h3>
            {selectedAccount.governanceMeetings.length === 0 ? (
              <p className="text-xs" style={{ color: 'var(--fg-secondary)' }}>
                No quarterly or steering committee meetings scheduled yet.
              </p>
            ) : (
              <div className="space-y-3">
                {selectedAccount.governanceMeetings.map((m) => (
                  <div key={m.id} className="polo-subpanel p-3 space-y-2">
                    <div className="flex items-center justify-between gap-2">
                      <span className="text-xs font-semibold">{m.title}</span>
                      <StatusBadge tone="neutral">
                        {m.cadence} · {m.countryCode}
                      </StatusBadge>
                    </div>
                    <div className="text-[11px] tabular-nums" style={{ color: 'var(--fg-secondary)' }}>
                      {new Date(m.scheduledAt).toLocaleDateString()} · Owner: {m.owner}
                    </div>
                    <ul className="space-y-1 pt-1 ps-4 list-disc">
                      {m.actions.map((a) => (
                        <li key={a.id} className="text-xs">
                          <div className="flex items-center justify-between gap-2">
                            <span>{a.summary}</span>
                            <span className="text-[11px] shrink-0 tabular-nums" style={{ color: 'var(--fg-tertiary)' }}>
                              {a.dueDate}
                            </span>
                          </div>
                        </li>
                      ))}
                    </ul>
                  </div>
                ))}
              </div>
            )}
          </section>
        )}

        {/* Cross-Sell Whitespace */}
        {blocks.crossSell && (
          <section className="polo-card p-5 space-y-4">
            <h3 className="text-sm font-semibold inline-flex items-center gap-2">
              <Sparkles className="h-4 w-4 polo-brand-text" aria-hidden="true" />
              <span>Cross-Sell Whitespace</span>
            </h3>
            {selectedAccount.crossSell.length === 0 ? (
              <p className="text-xs" style={{ color: 'var(--fg-secondary)' }}>
                No cross-sell practices mapped for this account yet.
              </p>
            ) : (
              <div className="space-y-2">
                {selectedAccount.crossSell.map((item) => (
                  <div key={item.id} className="polo-subpanel p-3 flex items-center justify-between gap-3">
                    <div>
                      <div className="text-xs font-semibold">{item.practice}</div>
                      <div className="text-[11px]" style={{ color: 'var(--fg-secondary)' }}>
                        Owner: {item.owner}
                      </div>
                    </div>
                    <div className="text-end space-y-1">
                      <div className="text-xs font-semibold tabular-nums">
                        {formatMicros(item.estimatedArrMicros, {
                          currency: selectedAccount.currency,
                          locale,
                          compact: true,
                        })}
                      </div>
                      <StatusBadge
                        tone={
                          item.status === 'installed'
                            ? 'success'
                            : item.status === 'in_pursuit'
                              ? 'brand'
                              : 'warning'
                        }
                      >
                        {item.status.replace('_', ' ')}
                      </StatusBadge>
                    </div>
                  </div>
                ))}
              </div>
            )}
          </section>
        )}
      </div>

      {/* Buying Signals */}
      {blocks.signals && (
        <section className="polo-card p-5 space-y-4">
          <h3 className="text-sm font-semibold inline-flex items-center gap-2">
            <Radar className="h-4 w-4 polo-brand-text" aria-hidden="true" />
            <span>Account Buying Signals</span>
          </h3>
          {selectedAccount.signals.length === 0 ? (
            <p className="text-xs" style={{ color: 'var(--fg-secondary)' }}>
              No buying signals detected for this account yet.
            </p>
          ) : (
            <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
              {selectedAccount.signals.map((sig) => (
                <div key={sig.id} className="polo-subpanel p-3.5 space-y-2">
                  <div className="flex items-center justify-between gap-2">
                    <ProvenanceBadge source={sig.provenance} provider={sig.source} />
                    <span className="text-xs font-semibold tabular-nums polo-brand-text">
                      {sig.relevanceScore}/100
                    </span>
                  </div>
                  <p className="text-xs font-medium">{sig.headline}</p>
                  <div className="text-[11px] tabular-nums" style={{ color: 'var(--fg-tertiary)' }}>
                    Detected {sig.detectedAt}
                  </div>
                </div>
              ))}
            </div>
          )}
        </section>
      )}
    </div>
  );
};
