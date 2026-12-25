import React, { useCallback, useEffect, useState } from 'react';
import { useParams } from 'react-router-dom';
import { CheckCircle2, FileSignature, Lock, ShieldCheck } from 'lucide-react';
import { poloApi } from '../lib/api';
import type { PublicSignatureEnvelope } from '../lib/types';
import { ErrorState, LoadingState, StatusBadge } from '../components/StateViews';

/**
 * Shell-less public e-signature ceremony page (`/sign/:token`).
 * Rendered strictly outside <AppShell> and rate-limited at the edge.
 */
export const PublicSignPage: React.FC = () => {
  const { token = '' } = useParams<{ token: string }>();
  const [envelope, setEnvelope] = useState<PublicSignatureEnvelope | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [typedName, setTypedName] = useState('');
  const [consentAccepted, setConsentAccepted] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [signedAt, setSignedAt] = useState<string | null>(null);
  const [submitError, setSubmitError] = useState<string | null>(null);

  const load = useCallback(
    async (signal?: AbortSignal) => {
      setLoading(true);
      setError(null);
      try {
        const res = await poloApi.getPublicSignatureEnvelope(token, signal);
        if (signal?.aborted) return;
        setEnvelope(res);
        setTypedName(res.signerName);
      } catch (err) {
        if (signal?.aborted) return;
        setError(err instanceof Error ? err.message : 'Unable to verify signature token');
      } finally {
        if (!signal?.aborted) setLoading(false);
      }
    },
    [token],
  );

  useEffect(() => {
    const controller = new AbortController();
    void load(controller.signal);
    return () => controller.abort();
  }, [load]);

  const handleCompleteSignature = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!envelope || !consentAccepted || typedName.trim().length < 2) return;
    setSubmitting(true);
    setSubmitError(null);
    try {
      const res = await poloApi.submitPublicSignature(token, {
        typedName: typedName.trim(),
        consentAccepted,
        signatureDataUrl: `data:text/plain;charset=utf-8,${encodeURIComponent(typedName.trim())}`,
      });
      setSignedAt(res.signedAt);
    } catch (err) {
      setSubmitError(err instanceof Error ? err.message : 'Signature submission failed');
    } finally {
      setSubmitting(false);
    }
  };

  const canSign = !submitting && consentAccepted && typedName.trim().length >= 2;

  return (
    <div
      data-testid="public-sign-page"
      className="min-h-screen flex items-center justify-center p-4 sm:p-8"
      style={{ backgroundColor: 'var(--surface-page)', color: 'var(--fg-primary)' }}
    >
      <div className="w-full max-w-2xl space-y-6">
        <div className="flex items-center justify-between">
          <div className="flex items-center gap-2.5">
            <span
              className="h-8 w-8 rounded-lg flex items-center justify-center font-bold text-sm"
              style={{ backgroundColor: 'var(--brand-primary)', color: 'var(--fg-on-brand)' }}
            >
              P
            </span>
            <span className="text-sm font-semibold">Polo E-Sign Ceremony</span>
          </div>
          <StatusBadge tone="brand">
            <Lock className="h-3 w-3" aria-hidden="true" />
            <span>Tamper-Evident Audit</span>
          </StatusBadge>
        </div>

        {loading && <LoadingState label="Verifying signing envelope..." variant="cards" />}
        {!loading && error && <ErrorState message={error} onRetry={() => void load()} />}

        {!loading && envelope && signedAt && (
          <div className="polo-card p-8 text-center space-y-4" role="status">
            <CheckCircle2
              className="h-10 w-10 mx-auto"
              style={{ color: 'var(--success)' }}
              aria-hidden="true"
            />
            <h1 className="text-xl font-semibold">Document Signed &amp; Sealed</h1>
            <p className="text-sm" style={{ color: 'var(--fg-secondary)' }}>
              {envelope.documentTitle} ({envelope.reference}) was executed by{' '}
              <strong>{typedName}</strong>.
            </p>
            <div className="text-xs font-mono tabular-nums" style={{ color: 'var(--fg-tertiary)' }}>
              Sealed UTC: {signedAt} · SHA-256: {envelope.sha256Preview}…
            </div>
          </div>
        )}

        {!loading && envelope && !signedAt && (
          <form onSubmit={(e) => void handleCompleteSignature(e)} className="polo-card p-6 space-y-6">
            <header className="space-y-2 border-b pb-4" style={{ borderColor: 'var(--border-default)' }}>
              <div className="flex items-center justify-between gap-2">
                <span className="text-xs font-mono font-semibold polo-brand-text">
                  {envelope.reference}
                </span>
                <span className="text-xs tabular-nums" style={{ color: 'var(--fg-secondary)' }}>
                  Expires {new Date(envelope.expiresAt).toLocaleDateString()}
                </span>
              </div>
              <h1 className="text-xl font-semibold">{envelope.documentTitle}</h1>
              <p className="text-xs" style={{ color: 'var(--fg-secondary)' }}>
                Sent by {envelope.senderOrganization} · Recipient: {envelope.signerName} (
                {envelope.signerEmailMasked})
              </p>
            </header>

            <div className="space-y-2">
              <h2 className="text-xs font-semibold uppercase tracking-wider" style={{ color: 'var(--fg-secondary)' }}>
                Key Clauses &amp; Document Integrity
              </h2>
              <ul className="space-y-1.5 text-xs ps-4 list-disc">
                {envelope.clausesSummary.map((clause) => (
                  <li key={clause}>{clause}</li>
                ))}
              </ul>
              <div
                className="p-2.5 rounded-md font-mono text-[11px] flex items-center gap-2"
                style={{ backgroundColor: 'var(--surface-sunken)', color: 'var(--fg-secondary)' }}
              >
                <ShieldCheck className="h-3.5 w-3.5 shrink-0 polo-brand-text" aria-hidden="true" />
                <span>PDF SHA-256 Fingerprint: {envelope.sha256Preview}…</span>
              </div>
            </div>

            <div className="space-y-3 text-xs">
              <label className="block space-y-1">
                <span className="font-semibold block">Full Legal Signature Name *</span>
                <input
                  required
                  type="text"
                  value={typedName}
                  onChange={(e) => setTypedName(e.target.value)}
                  className="polo-input w-full px-3 py-2 text-sm"
                />
              </label>

              <div className="polo-subpanel polo-signature-script p-4 text-center text-lg">
                {typedName || 'Signature Preview'}
              </div>

              <label className="flex items-start gap-2.5 cursor-pointer pt-1">
                <input
                  type="checkbox"
                  checked={consentAccepted}
                  onChange={(e) => setConsentAccepted(e.target.checked)}
                  className="mt-0.5"
                />
                <span style={{ color: 'var(--fg-secondary)' }}>
                  I agree to execute this agreement electronically under eIDAS / ESIGN standards and understand my IP and UTC timestamp are recorded in an immutable audit log.
                </span>
              </label>
            </div>

            {submitError && (
              <div role="alert" className="text-xs font-medium" style={{ color: 'var(--danger)' }}>
                {submitError}
              </div>
            )}

            <div className="space-y-1.5">
              <button
                type="submit"
                disabled={!canSign}
                className="polo-btn-primary w-full py-2.5 text-sm inline-flex items-center justify-center gap-2"
              >
                <FileSignature className="h-4 w-4" aria-hidden="true" />
                <span>{submitting ? 'Sealing Signature...' : 'Sign & Execute Document'}</span>
              </button>
              {!canSign && !submitting && (
                <p className="text-[11px] text-center" style={{ color: 'var(--fg-secondary)' }}>
                  Enter your legal name and accept electronic signing consent to execute.
                </p>
              )}
            </div>
          </form>
        )}
      </div>
    </div>
  );
};
