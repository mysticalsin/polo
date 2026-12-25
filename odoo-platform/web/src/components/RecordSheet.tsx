import React, { useEffect, useRef, useState } from 'react';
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

const FOCUSABLE_SELECTOR =
  'a[href], button:not([disabled]), textarea:not([disabled]), input:not([disabled]), select:not([disabled]), [tabindex]:not([tabindex="-1"])';

/**
 * Accessible slide-over drawer (`250ms var(--ease-drawer)` enter, `200ms` exit),
 * with RTL support, Tab focus trap, and trigger focus restoration.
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
  const [rendered, setRendered] = useState(open);
  const [visible, setVisible] = useState(open);
  const panelRef = useRef<HTMLElement | null>(null);
  const closeBtnRef = useRef<HTMLButtonElement | null>(null);
  const previousFocusRef = useRef<HTMLElement | null>(null);

  useEffect(() => {
    if (open) {
      previousFocusRef.current = document.activeElement as HTMLElement | null;
      setRendered(true);
      const raf = window.requestAnimationFrame(() => {
        setVisible(true);
        closeBtnRef.current?.focus();
      });
      return () => window.cancelAnimationFrame(raf);
    }
    setVisible(false);
    const timer = window.setTimeout(() => {
      setRendered(false);
      previousFocusRef.current?.focus?.();
    }, 200);
    return () => window.clearTimeout(timer);
  }, [open]);

  useEffect(() => {
    if (!rendered) return;
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key === 'Escape') {
        event.preventDefault();
        onClose();
        return;
      }
      if (event.key === 'Tab' && panelRef.current) {
        const focusable = Array.from(
          panelRef.current.querySelectorAll<HTMLElement>(FOCUSABLE_SELECTOR),
        );
        if (focusable.length === 0) return;
        const first = focusable[0];
        const last = focusable[focusable.length - 1];
        if (event.shiftKey && document.activeElement === first) {
          event.preventDefault();
          last.focus();
        } else if (!event.shiftKey && document.activeElement === last) {
          event.preventDefault();
          first.focus();
        }
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [rendered, onClose]);

  if (!rendered) return null;

  return (
    <div
      className="fixed inset-0 z-50 flex justify-end"
      role="dialog"
      aria-modal="true"
      aria-label={title}
    >
      <div
        className="polo-drawer-backdrop fixed inset-0"
        style={{
          backgroundColor: 'var(--surface-overlay)',
          opacity: visible ? 1 : 0,
        }}
        onClick={onClose}
        aria-hidden="true"
      />
      <aside
        ref={panelRef}
        data-state={visible ? 'open' : 'closed'}
        className="polo-drawer-panel relative z-10 w-full max-w-2xl h-full flex flex-col border-s overflow-hidden"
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
              ref={closeBtnRef}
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
