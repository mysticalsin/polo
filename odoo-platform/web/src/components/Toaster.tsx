import React, { createContext, useCallback, useContext, useEffect, useMemo, useRef, useState } from 'react';
import { AlertTriangle, CheckCircle2, Info, RotateCcw, X } from 'lucide-react';

export type ToastTone = 'success' | 'error' | 'warning' | 'info';

export interface ToastInput {
  id?: string;
  tone: ToastTone;
  title?: string;
  message: string;
  durationMs?: number;
  undoLabel?: string;
  onUndo?: () => void;
}

interface ToastRecord extends ToastInput {
  id: string;
  durationMs: number;
}

interface ToastContextValue {
  push: (toast: ToastInput) => string;
  success: (message: string, opts?: Partial<ToastInput>) => string;
  error: (message: string, opts?: Partial<ToastInput>) => string;
  warning: (message: string, opts?: Partial<ToastInput>) => string;
  info: (message: string, opts?: Partial<ToastInput>) => string;
  dismiss: (id: string) => void;
}

const ToastContext = createContext<ToastContextValue | null>(null);

const NOOP_TOAST: ToastContextValue = {
  push: () => '',
  success: () => '',
  error: () => '',
  warning: () => '',
  info: () => '',
  dismiss: () => {},
};

const TONE_META: Record<
  ToastTone,
  {
    bg: string;
    border: string;
    fg: string;
    icon: React.ComponentType<{ className?: string }>;
  }
> = {
  success: {
    bg: 'var(--success-tint)',
    border: 'var(--success)',
    fg: 'var(--success)',
    icon: CheckCircle2,
  },
  error: {
    bg: 'var(--danger-tint)',
    border: 'var(--danger)',
    fg: 'var(--danger)',
    icon: AlertTriangle,
  },
  warning: {
    bg: 'var(--warning-tint)',
    border: 'var(--warning)',
    fg: 'var(--warning)',
    icon: AlertTriangle,
  },
  info: {
    bg: 'var(--surface-card)',
    border: 'var(--border-default)',
    fg: 'var(--fg-primary)',
    icon: Info,
  },
};

export const ToastProvider: React.FC<{ children: React.ReactNode }> = ({ children }) => {
  const [toasts, setToasts] = useState<ToastRecord[]>([]);
  const timersRef = useRef<Map<string, number>>(new Map());

  const dismiss = useCallback((id: string) => {
    const timer = timersRef.current.get(id);
    if (timer !== undefined) {
      window.clearTimeout(timer);
      timersRef.current.delete(id);
    }
    setToasts((prev) => prev.filter((item) => item.id !== id));
  }, []);

  const push = useCallback(
    (input: ToastInput): string => {
      const id = input.id ?? `toast_${Date.now()}_${Math.random().toString(36).slice(2, 7)}`;
      const durationMs = input.durationMs ?? (input.tone === 'error' ? 6500 : 4500);

      const existing = timersRef.current.get(id);
      if (existing !== undefined) {
        window.clearTimeout(existing);
        timersRef.current.delete(id);
      }

      setToasts((prev) => {
        const withoutDup = prev.filter((t) => t.id !== id);
        return [...withoutDup.slice(-4), { ...input, id, durationMs }];
      });

      if (durationMs > 0) {
        const timer = window.setTimeout(() => {
          timersRef.current.delete(id);
          setToasts((prev) => prev.filter((item) => item.id !== id));
        }, durationMs);
        timersRef.current.set(id, timer);
      }

      return id;
    },
    [],
  );

  const success = useCallback(
    (message: string, opts?: Partial<ToastInput>) => push({ tone: 'success', message, ...opts }),
    [push],
  );
  const error = useCallback(
    (message: string, opts?: Partial<ToastInput>) => push({ tone: 'error', message, ...opts }),
    [push],
  );
  const warning = useCallback(
    (message: string, opts?: Partial<ToastInput>) => push({ tone: 'warning', message, ...opts }),
    [push],
  );
  const info = useCallback(
    (message: string, opts?: Partial<ToastInput>) => push({ tone: 'info', message, ...opts }),
    [push],
  );

  useEffect(() => {
    return () => {
      for (const timer of timersRef.current.values()) {
        window.clearTimeout(timer);
      }
      timersRef.current.clear();
    };
  }, []);

  const value = useMemo<ToastContextValue>(
    () => ({ push, success, error, warning, info, dismiss }),
    [push, success, error, warning, info, dismiss],
  );

  return (
    <ToastContext.Provider value={value}>
      {children}
      <ToasterViewport toasts={toasts} onDismiss={dismiss} />
    </ToastContext.Provider>
  );
};

export const ToasterViewport: React.FC<{
  toasts: readonly ToastRecord[];
  onDismiss: (id: string) => void;
}> = ({ toasts, onDismiss }) => {
  if (toasts.length === 0) return null;

  return (
    <div
      data-testid="polo-toaster"
      aria-live="polite"
      className="fixed bottom-4 end-4 z-[60] flex flex-col gap-2 w-full max-w-md pointer-events-none px-4 sm:px-0"
    >
      {toasts.map((item) => {
        const meta = TONE_META[item.tone];
        const Icon = meta.icon;
        const isError = item.tone === 'error';
        return (
          <div
            key={item.id}
            role={isError ? 'alert' : 'status'}
            data-toast-tone={item.tone}
            className="polo-toast pointer-events-auto rounded-xl border px-3.5 py-3 flex items-start justify-between gap-3 text-xs"
            style={{
              backgroundColor: meta.bg,
              borderColor: meta.border,
              color: meta.fg,
              boxShadow: 'var(--shadow-lg)',
            }}
          >
            <div className="flex items-start gap-2.5 min-w-0">
              <Icon className="h-4 w-4 shrink-0 mt-0.5" aria-hidden="true" />
              <div className="min-w-0">
                {item.title && <div className="font-semibold">{item.title}</div>}
                <div className="font-medium break-words">{item.message}</div>
              </div>
            </div>
            <div className="flex items-center gap-1.5 shrink-0">
              {item.onUndo && (
                <button
                  type="button"
                  onClick={() => {
                    onDismiss(item.id);
                    item.onUndo?.();
                  }}
                  className="polo-btn-primary px-2.5 py-1 text-[11px] inline-flex items-center gap-1"
                >
                  <RotateCcw className="h-3 w-3" aria-hidden="true" />
                  <span>{item.undoLabel || 'Undo'}</span>
                </button>
              )}
              <button
                type="button"
                aria-label="Dismiss notification"
                onClick={() => onDismiss(item.id)}
                className="polo-pressable p-1 rounded"
                style={{ color: meta.fg }}
              >
                <X className="h-3.5 w-3.5" aria-hidden="true" />
              </button>
            </div>
          </div>
        );
      })}
    </div>
  );
};

export function useToast(): ToastContextValue {
  return useContext(ToastContext) ?? NOOP_TOAST;
}
