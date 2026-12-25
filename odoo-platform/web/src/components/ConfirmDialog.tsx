import React, { useEffect, useRef, useState } from 'react';
import { AlertTriangle, X } from 'lucide-react';

export interface ConfirmDialogProps {
  open: boolean;
  title: string;
  description: string;
  confirmLabel: string;
  cancelLabel?: string;
  requireReasonMinChars?: number;
  reasonPlaceholder?: string;
  busy?: boolean;
  onCancel: () => void;
  onConfirm: (reason: string) => void | Promise<void>;
}

/**
 * Explicit destructive confirmation dialog reserved for 1-Eye Emergency Brakes
 * (e.g., SERUM Emergency Rollback, API Key Revocation) with mandatory reason capture.
 */
export const ConfirmDialog: React.FC<ConfirmDialogProps> = ({
  open,
  title,
  description,
  confirmLabel,
  cancelLabel = 'Cancel',
  requireReasonMinChars = 15,
  reasonPlaceholder = 'Provide incident ticket ID and justification...',
  busy = false,
  onCancel,
  onConfirm,
}) => {
  const [reason, setReason] = useState('');
  const textareaRef = useRef<HTMLTextAreaElement | null>(null);
  const previousFocusRef = useRef<HTMLElement | null>(null);

  useEffect(() => {
    if (!open) {
      setReason('');
      return;
    }
    previousFocusRef.current = document.activeElement as HTMLElement | null;
    queueMicrotask(() => textareaRef.current?.focus());

    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key === 'Escape' && !busy) {
        event.preventDefault();
        onCancel();
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => {
      window.removeEventListener('keydown', onKeyDown);
      previousFocusRef.current?.focus?.();
    };
  }, [open, busy, onCancel]);

  if (!open) return null;

  const trimmedLen = reason.trim().length;
  const remaining = Math.max(0, requireReasonMinChars - trimmedLen);
  const canConfirm = !busy && remaining === 0;

  return (
    <div
      role="dialog"
      aria-modal="true"
      aria-labelledby="polo-confirm-title"
      className="fixed inset-0 z-[70] flex items-center justify-center p-4"
    >
      <div
        className="fixed inset-0"
        style={{ backgroundColor: 'var(--surface-overlay)' }}
        onClick={() => !busy && onCancel()}
        aria-hidden="true"
      />
      <div
        className="relative z-10 w-full max-w-md rounded-xl border p-5 space-y-4"
        style={{
          backgroundColor: 'var(--surface-card)',
          borderColor: 'var(--danger)',
          boxShadow: 'var(--shadow-lg)',
        }}
      >
        <div className="flex items-start justify-between gap-3">
          <div className="flex items-start gap-2.5">
            <AlertTriangle
              className="h-5 w-5 shrink-0 mt-0.5"
              style={{ color: 'var(--danger)' }}
              aria-hidden="true"
            />
            <div>
              <h2 id="polo-confirm-title" className="text-sm font-semibold">
                {title}
              </h2>
              <p className="text-xs mt-1" style={{ color: 'var(--fg-secondary)' }}>
                {description}
              </p>
            </div>
          </div>
          <button
            type="button"
            disabled={busy}
            onClick={onCancel}
            aria-label="Close confirmation dialog"
            className="polo-pressable p-1 rounded"
            style={{ color: 'var(--fg-secondary)' }}
          >
            <X className="h-4 w-4" aria-hidden="true" />
          </button>
        </div>

        <div className="space-y-1.5">
          <label htmlFor="polo-confirm-reason" className="block text-xs font-semibold">
            Incident / Audit Reason (minimum {requireReasonMinChars} characters)
          </label>
          <textarea
            id="polo-confirm-reason"
            ref={textareaRef}
            rows={3}
            value={reason}
            onChange={(e) => setReason(e.target.value)}
            placeholder={reasonPlaceholder}
            className="polo-input w-full p-2.5 text-xs"
          />
          <div className="flex items-center justify-between text-[11px] tabular-nums">
            <span style={{ color: 'var(--fg-secondary)' }}>{trimmedLen} characters</span>
            {remaining > 0 ? (
              <span style={{ color: 'var(--danger)' }}>{remaining} more required</span>
            ) : (
              <span style={{ color: 'var(--success)' }}>Audit reason ready</span>
            )}
          </div>
        </div>

        <div className="flex items-center justify-end gap-2 pt-2">
          <button
            type="button"
            disabled={busy}
            onClick={onCancel}
            className="polo-btn-secondary px-3 py-1.5 text-xs"
          >
            {cancelLabel}
          </button>
          <button
            type="button"
            disabled={!canConfirm}
            onClick={() => void onConfirm(reason.trim())}
            className="polo-pressable px-3.5 py-1.5 text-xs font-semibold rounded-md border"
            style={{
              backgroundColor: 'var(--danger)',
              color: 'var(--fg-on-brand)',
              borderColor: 'var(--danger)',
              opacity: canConfirm ? 1 : 0.45,
              cursor: canConfirm ? 'pointer' : 'not-allowed',
            }}
          >
            {busy ? 'Executing...' : confirmLabel}
          </button>
        </div>
      </div>
    </div>
  );
};
