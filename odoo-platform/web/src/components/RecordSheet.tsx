import React, { useEffect } from 'react';
import { ExternalLink, X } from 'lucide-react';

export interface RecordSheetProps {
  open: boolean;
  onClose: () => void;
  title: string;
  subtitle?: string;
  odooHref?: string;
  badge?: React.ReactNode;
  children: React.ReactNode;
}

/**
 * Accessible slide-over <Sheet> drawer synchronized with URL search params by callers.
 * Uses logical inline positioning (`end-0`) so RTL Arabic flips cleanly to the left edge.
 */
export const RecordSheet: React.FC<RecordSheetProps> = ({
  open,
  onClose,
  title,
  subtitle,
  odooHref,
  badge,
  children,
}) => {
  useEffect(() => {
    if (!open) return;
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key === 'Escape') {
        event.preventDefault();
        onClose();
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [open, onClose]);

  if (!open) return null;

  return (
    <div
      className="fixed inset-0 z-50 flex justify-end"
      role="dialog"
      aria-modal="true"
      aria-label={title}
    >
      <div
        className="fixed inset-0"
        style={{ backgroundColor: 'var(--surface-overlay)' }}
        onClick={onClose}
        aria-hidden="true"
      />
      <aside
        className="relative z-10 w-full max-w-2xl h-full flex flex-col border-s overflow-hidden"
        style={{
          backgroundColor: 'var(--surface-card)',
          borderColor: 'var(--border-default)',
          boxShadow: 'var(--shadow-lg)',
        }}
      >
        <header
          className="px-6 py-4 border-b flex items-start justify-between gap-4 shrink-0"
          style={{ borderColor: 'var(--border-default)' }}
        >
          <div className="min-w-0">
            <div className="flex flex-wrap items-center gap-2">
              <h2 className="text-base font-semibold truncate" style={{ color: 'var(--fg-primary)' }}>
                {title}
              </h2>
              {badge}
            </div>
            {subtitle && (
              <p className="text-xs mt-1 truncate" style={{ color: 'var(--fg-secondary)' }}>
                {subtitle}
              </p>
            )}
          </div>
          <div className="flex items-center gap-2 shrink-0">
            {odooHref && (
              <a
                href={odooHref}
                target="_blank"
                rel="noreferrer"
                className="polo-btn-secondary px-2.5 py-1.5 text-xs inline-flex items-center gap-1"
              >
                <span>Open in Odoo 18</span>
                <ExternalLink className="h-3 w-3" aria-hidden="true" />
              </a>
            )}
            <button
              type="button"
              onClick={onClose}
              aria-label="Close drawer"
              className="polo-btn-secondary p-2 inline-flex items-center justify-center"
            >
              <X className="h-4 w-4" aria-hidden="true" />
            </button>
          </div>
        </header>
        <div className="flex-1 overflow-y-auto p-6 space-y-6">{children}</div>
      </aside>
    </div>
  );
};
