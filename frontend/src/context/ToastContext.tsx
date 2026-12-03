import React, {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useRef,
  useState,
} from 'react';
import { CheckCircle2, AlertCircle, Info, X, RotateCcw } from 'lucide-react';
import { cn, extractErrorMessage } from '@/lib/utils';

export type ToastTone = 'success' | 'error' | 'info' | 'warning';

export interface ToastAction {
  label: string;
  onClick: () => void;
}

export interface ToastInput {
  title: string;
  description?: any;
  tone?: ToastTone;
  durationMs?: number;
  persistent?: boolean;
  action?: ToastAction;
}

interface ToastItem extends ToastInput {
  id: string;
  tone: ToastTone;
  createdAt: number;
}

interface ToastContextValue {
  showToast: (toast: ToastInput) => string;
  dismissToast: (id: string) => void;
}

const ToastContext = createContext<ToastContextValue | undefined>(undefined);

export const ToastProvider: React.FC<{ children: React.ReactNode }> = ({ children }) => {
  const [toasts, setToasts] = useState<ToastItem[]>([]);
  const [announcement, setAnnouncement] = useState<string>('');
  const lastAnnouncementRef = useRef<string>('');
  const timersRef = useRef<Map<string, ReturnType<typeof setTimeout>>>(new Map());
  const pausedRef = useRef<Set<string>>(new Set());
  const containerRef = useRef<HTMLDivElement>(null);
  const triggerRef = useRef<HTMLElement | null>(null);

  const announce = useCallback((toast: ToastInput) => {
    const baseText = [toast.title, toast.description].filter(Boolean).join('. ');
    let msg = toast.action ? `${baseText}. Actions available` : baseText;
    if (msg === lastAnnouncementRef.current) {
      msg += '\u00A0';
    }
    lastAnnouncementRef.current = msg;

    const nav = navigator as Navigator & { ariaNotify?: (text: string) => void };
    if (typeof nav.ariaNotify === 'function') {
      try {
        nav.ariaNotify(msg);
        return;
      } catch {
        // Fallback to live region below
      }
    }
    setAnnouncement(msg);
  }, []);

  const dismissToast = useCallback((id: string) => {
    const t = timersRef.current.get(id);
    if (t) {
      clearTimeout(t);
      timersRef.current.delete(id);
    }
    pausedRef.current.delete(id);

    setToasts((prev) => {
      const next = prev.filter((item) => item.id !== id);
      if (next.length === 0 && triggerRef.current && document.contains(triggerRef.current)) {
        const activeInside = containerRef.current?.contains(document.activeElement);
        if (activeInside) {
          requestAnimationFrame(() => triggerRef.current?.focus());
        }
      }
      return next;
    });
  }, []);

  const scheduleDismiss = useCallback(
    (id: string, durationMs: number) => {
      const existing = timersRef.current.get(id);
      if (existing) clearTimeout(existing);
      if (durationMs <= 0) return;

      const timer = setTimeout(() => {
        if (!pausedRef.current.has(id)) {
          dismissToast(id);
        }
      }, durationMs);
      timersRef.current.set(id, timer);
    },
    [dismissToast]
  );

  const showToast = useCallback(
    (input: ToastInput): string => {
      const id = `toast_${Date.now().toString(36)}_${Math.random().toString(36).slice(2, 6)}`;
      const tone: ToastTone = input.tone || 'info';
      const durationMs =
        input.persistent ? 0 : input.durationMs ?? (input.action ? 6000 : tone === 'error' ? 6000 : 3800);

      // Avoid surfacing background toasts while a blocking modal dialog is open
      const modalOpen = Boolean(document.querySelector('[role="dialog"], dialog[open]'));
      if (!modalOpen && document.activeElement instanceof HTMLElement) {
        triggerRef.current = document.activeElement;
      }

      const safeTitle = typeof input.title === 'string' ? input.title : extractErrorMessage(input.title, 'Notification');
      const safeDesc = input.description ? (typeof input.description === 'string' ? input.description : extractErrorMessage(input.description)) : undefined;
      const safeInput = { ...input, title: safeTitle, description: safeDesc };

      setToasts((prev) => [...prev.slice(-3), { ...safeInput, id, tone, createdAt: Date.now() }]);
      announce(safeInput);

      if (durationMs > 0) {
        scheduleDismiss(id, durationMs);
      }
      return id;
    },
    [announce, scheduleDismiss]
  );

  const [isModalOpen, setIsModalOpen] = useState<boolean>(false);

  // Suppress toast stack whenever a modal dialog is open (per persistent-toast-notifications guidance)
  useEffect(() => {
    const checkModal = () => {
      setIsModalOpen(
        Boolean(document.querySelector('[role="dialog"]:not([data-state="closed"]), dialog[open]'))
      );
    };
    checkModal();
    const observer = new MutationObserver(checkModal);
    observer.observe(document.body, {
      childList: true,
      subtree: true,
      attributes: true,
      attributeFilter: ['open', 'role', 'data-state'],
    });
    return () => observer.disconnect();
  }, []);

  // Sync native popover="manual" top-layer visibility when supported
  useEffect(() => {
    const el = containerRef.current as (HTMLDivElement & {
      showPopover?: () => void;
      hidePopover?: () => void;
      matches?: (s: string) => boolean;
    }) | null;
    if (!el || !Object.prototype.hasOwnProperty.call(HTMLElement.prototype, 'popover')) return;

    const shouldShow = toasts.length > 0 && !isModalOpen;
    try {
      if (shouldShow) {
        if (!el.matches(':popover-open')) {
          el.showPopover?.();
        }
      } else if (el.matches(':popover-open')) {
        el.hidePopover?.();
      }
    } catch {
      // Ignore if top-layer toggle is blocked during unmount
    }
  }, [toasts.length, isModalOpen]);

  useEffect(() => {
    return () => {
      timersRef.current.forEach((t) => clearTimeout(t));
      timersRef.current.clear();
    };
  }, []);

  const value = useMemo(() => ({ showToast, dismissToast }), [showToast, dismissToast]);

  const supportsPopover =
    typeof HTMLElement !== 'undefined' &&
    Object.prototype.hasOwnProperty.call(HTMLElement.prototype, 'popover');

  return (
    <ToastContext.Provider value={value}>
      {children}

      {/* Accessible screen-reader announcement region */}
      <p className="sr-only">Screen reader notifications</p>
      <div aria-live="polite" aria-atomic="true" className="sr-only">
        {announcement}
      </div>

      {/* Top-layer toast stack (popover="manual" with fixed fallback; suppressed while modal open) */}
      <div
        ref={containerRef}
        role="region"
        aria-label="Notifications"
        {...(supportsPopover ? ({ popover: 'manual' } as Record<string, string>) : {})}
        className={cn(
          'fixed z-[110] m-0 border-0 bg-transparent p-0 pointer-events-none',
          'inset-auto bottom-[calc(4.75rem+env(safe-area-inset-bottom,0px))] left-3 right-3',
          'sm:bottom-5 sm:top-auto sm:left-auto sm:right-5 sm:w-full sm:max-w-sm',
          (toasts.length === 0 || isModalOpen) && 'hidden'
        )}
      >
        <div className="flex flex-col gap-2.5 w-full">
          {toasts.map((t) => {
            const Icon =
              t.tone === 'success'
                ? CheckCircle2
                : t.tone === 'error'
                ? AlertCircle
                : t.tone === 'warning'
                ? AlertCircle
                : Info;

            const toneStyles =
              t.tone === 'success'
                ? 'border-emerald-200/90 bg-white text-slate-900 shadow-emerald-500/10'
                : t.tone === 'error'
                ? 'border-rose-200/90 bg-white text-slate-900 shadow-rose-500/10'
                : t.tone === 'warning'
                ? 'border-amber-200/90 bg-white text-slate-900 shadow-amber-500/10'
                : 'border-blue-200/90 bg-white text-slate-900 shadow-blue-500/10';

            const iconTone =
              t.tone === 'success'
                ? 'bg-emerald-50 text-emerald-600 border-emerald-200'
                : t.tone === 'error'
                ? 'bg-rose-50 text-rose-600 border-rose-200'
                : t.tone === 'warning'
                ? 'bg-amber-50 text-amber-600 border-amber-200'
                : 'bg-blue-50 text-dex-blue border-blue-200';

            return (
              <div
                key={t.id}
                onMouseEnter={() => pausedRef.current.add(t.id)}
                onMouseLeave={() => {
                  pausedRef.current.delete(t.id);
                  if (!t.persistent) {
                    scheduleDismiss(t.id, t.durationMs ?? 2500);
                  }
                }}
                onFocusCapture={() => pausedRef.current.add(t.id)}
                onBlurCapture={(e) => {
                  if (!e.currentTarget.contains(e.relatedTarget as Node)) {
                    pausedRef.current.delete(t.id);
                    if (!t.persistent) {
                      scheduleDismiss(t.id, t.durationMs ?? 2500);
                    }
                  }
                }}
                className={cn(
                  'pointer-events-auto flex items-start gap-3 rounded-2xl border p-3.5 shadow-lg backdrop-blur-md transition-all animate-slide-up',
                  toneStyles
                )}
              >
                <div
                  className={cn(
                    'w-8 h-8 rounded-xl border flex items-center justify-center shrink-0 mt-0.5',
                    iconTone
                  )}
                >
                  <Icon className="w-4 h-4" aria-hidden="true" />
                </div>

                <div className="min-w-0 flex-1 space-y-0.5">
                  <p className="text-xs font-bold text-slate-900 leading-snug">{t.title}</p>
                  {t.description && (
                    <p className="text-[11px] text-slate-500 leading-relaxed">{t.description}</p>
                  )}
                  {t.action && (
                    <div className="pt-1.5">
                      <button
                        type="button"
                        onClick={() => {
                          t.action?.onClick();
                          dismissToast(t.id);
                        }}
                        className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-lg bg-slate-100 hover:bg-blue-50 text-dex-blue font-bold text-[11px] transition-colors cursor-pointer touch-target"
                      >
                        <RotateCcw className="w-3 h-3" aria-hidden="true" />
                        <span>{t.action.label}</span>
                      </button>
                    </div>
                  )}
                </div>

                <button
                  type="button"
                  onClick={() => dismissToast(t.id)}
                  aria-label={`Dismiss notification: ${t.title}`}
                  className="p-1.5 rounded-lg text-slate-400 hover:text-slate-700 hover:bg-slate-100 transition-colors shrink-0 cursor-pointer icon-hit-expand"
                >
                  <X className="w-3.5 h-3.5" aria-hidden="true" />
                </button>
              </div>
            );
          })}
        </div>
      </div>
    </ToastContext.Provider>
  );
};

export function useToast(): ToastContextValue {
  const ctx = useContext(ToastContext);
  if (!ctx) {
    throw new Error('useToast must be used within a ToastProvider');
  }
  return ctx;
}
