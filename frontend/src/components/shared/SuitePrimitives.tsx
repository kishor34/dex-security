import React, { useEffect, useRef, useState } from 'react';
import { Check, ChevronLeft, ChevronRight, Copy, Loader2, Play, Search, X } from 'lucide-react';
import { Button } from '../ui/button';
import { Input } from '../ui/input';
import { cn } from '@/lib/utils';

/* ── CopyButton (Accessible with fallback & VoiceOver deduplication) ───── */
let lastCopyAnnouncement = '';

function legacyCopyText(text: string): boolean {
  const field = document.createElement('textarea');
  field.value = text;
  field.setAttribute('readonly', '');
  field.style.cssText = 'position:fixed;inset-block-start:0;opacity:0;pointer-events:none';
  document.body.append(field);
  field.select();
  try {
    return document.execCommand('copy');
  } catch {
    return false;
  } finally {
    field.remove();
  }
}

export interface CopyButtonProps {
  value: string;
  label?: string;
  copiedLabel?: string;
  ariaLabel?: string;
  className?: string;
  iconOnly?: boolean;
  onClickStopPropagation?: boolean;
}

export const CopyButton: React.FC<CopyButtonProps> = ({
  value,
  label = 'Copy',
  copiedLabel = 'Copied',
  ariaLabel,
  className,
  iconOnly = false,
  onClickStopPropagation = false,
}) => {
  const [status, setStatus] = useState<'idle' | 'copied' | 'failed'>('idle');
  const [liveText, setLiveText] = useState<string>('');
  const timerRef = useRef<ReturnType<typeof setTimeout> | null>(null);

  useEffect(() => {
    return () => {
      if (timerRef.current) clearTimeout(timerRef.current);
    };
  }, []);

  const handleCopy = async (e: React.MouseEvent<HTMLButtonElement>) => {
    if (onClickStopPropagation) e.stopPropagation();
    if (!value) return;

    if (timerRef.current) clearTimeout(timerRef.current);

    let ok = false;
    try {
      await navigator.clipboard.writeText(value);
      ok = true;
    } catch {
      ok = legacyCopyText(value);
    }

    let msg = ok ? copiedLabel : 'Copy failed';
    if (msg === lastCopyAnnouncement) msg += '\u00A0';
    lastCopyAnnouncement = msg;

    setStatus(ok ? 'copied' : 'failed');
    setLiveText('');
    requestAnimationFrame(() => setLiveText(msg));

    timerRef.current = setTimeout(() => {
      setStatus('idle');
      setLiveText('');
    }, 2000);
  };

  const accessibleName = iconOnly ? ariaLabel || `Copy ${label}` : undefined;

  return (
    <span className="relative inline-flex items-center shrink-0">
      <button
        type="button"
        onClick={handleCopy}
        aria-label={accessibleName}
        title={accessibleName || label}
        data-copied={status === 'copied' ? '' : undefined}
        data-failed={status === 'failed' ? '' : undefined}
        className={cn(
          'inline-flex items-center justify-center gap-1.5 rounded-lg text-xs font-semibold transition-all cursor-pointer select-none icon-hit-expand',
          iconOnly ? 'p-1.5 min-h-[28px] min-w-[28px]' : 'px-2.5 py-1.5 min-h-[32px]',
          status === 'copied'
            ? 'text-emerald-700 bg-emerald-50 border border-emerald-200'
            : status === 'failed'
            ? 'text-rose-700 bg-rose-50 border border-rose-200'
            : 'text-slate-500 hover:text-slate-900 hover:bg-slate-100 border border-transparent',
          className
        )}
      >
        {status === 'copied' ? (
          <Check className="w-3.5 h-3.5 text-emerald-600 shrink-0" aria-hidden="true" />
        ) : (
          <Copy className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
        )}
        {!iconOnly && (
          <span>{status === 'copied' ? copiedLabel : status === 'failed' ? 'Failed' : label}</span>
        )}
      </button>
      <span role="status" className="sr-only">
        {liveText}
      </span>
    </span>
  );
};

/* ── Shared Filter + Search Toolbar for QA Suite Sections ──────────────── */
export interface FilterTabOption<T extends string> {
  id: T;
  label: string;
  count: number;
}

interface SuiteFilterToolbarProps<T extends string> {
  tabs: FilterTabOption<T>[];
  activeTab: T;
  onTabChange: (tab: T) => void;
  searchQuery: string;
  onSearchChange: (q: string) => void;
  searchPlaceholder: string;
  accentTone?: 'blue' | 'teal';
  extraActions?: React.ReactNode;
}

export function SuiteFilterToolbar<T extends string>({
  tabs,
  activeTab,
  onTabChange,
  searchQuery,
  onSearchChange,
  searchPlaceholder,
  accentTone = 'blue',
  extraActions,
}: SuiteFilterToolbarProps<T>) {
  return (
    <div className="flex flex-col lg:flex-row items-stretch lg:items-center justify-between gap-3">
      {/* Filter Capsule Track */}
      <div className="p-1 rounded-2xl bg-slate-100/90 border border-slate-200/80 inline-flex items-center gap-1 shadow-inner overflow-x-auto no-scrollbar max-w-full">
        {tabs.map((tab) => {
          const isActive = activeTab === tab.id;
          return (
            <button
              key={tab.id}
              type="button"
              onClick={() => onTabChange(tab.id)}
              className={cn(
                'px-3.5 py-1.5 rounded-xl text-xs font-bold capitalize transition-all duration-150 flex items-center gap-1.5 cursor-pointer whitespace-nowrap touch-target',
                isActive
                  ? accentTone === 'teal'
                    ? 'bg-teal-600 text-white shadow-xs'
                    : 'bg-dex-blue text-white shadow-xs'
                  : 'text-slate-600 hover:text-slate-900 hover:bg-white/70'
              )}
            >
              <span>{tab.label}</span>
              <span
                className={cn(
                  'text-[10px] px-1.5 py-0.2 rounded-full font-mono tabular-nums',
                  isActive
                    ? 'bg-white/20 text-white'
                    : 'bg-slate-200/80 text-slate-600'
                )}
              >
                {tab.count}
              </span>
            </button>
          );
        })}
      </div>

      {/* Search & Optional Actions */}
      <div className="flex flex-wrap items-center gap-2">
        <div className="relative flex-1 min-w-[200px] sm:w-64">
          <Input
            type="text"
            placeholder={searchPlaceholder}
            value={searchQuery}
            onChange={(e) => onSearchChange(e.target.value)}
            icon={<Search className="w-3.5 h-3.5" />}
            rightIcon={
              searchQuery ? (
                <button
                  type="button"
                  onClick={() => onSearchChange('')}
                  aria-label="Clear search"
                  className="text-slate-400 hover:text-slate-700 cursor-pointer p-0.5 icon-hit-expand"
                >
                  <X className="w-3.5 h-3.5" aria-hidden="true" />
                </button>
              ) : undefined
            }
            className="h-10 text-xs bg-white border-slate-200/90 rounded-xl"
          />
        </div>
        {extraActions}
      </div>
    </div>
  );
}

/* ── Shared Empty State for Unexecuted QA Suites ───────────────────────── */
interface EmptySuiteStateProps {
  icon: React.ReactNode;
  title: string;
  description: string;
  actionLabel?: string;
  onAction?: () => void;
  isRunning?: boolean;
  buttonClassName?: string;
  iconBgClassName?: string;
}

export const EmptySuiteState: React.FC<EmptySuiteStateProps> = ({
  icon,
  title,
  description,
  actionLabel,
  onAction,
  isRunning = false,
  buttonClassName,
  iconBgClassName = 'bg-blue-50 border-blue-100 text-dex-blue',
}) => {
  return (
    <div className="p-8 sm:p-12 text-center rounded-2xl bg-white border border-slate-200/80 shadow-xs space-y-3">
      <div
        className={cn(
          'w-12 h-12 rounded-2xl border flex items-center justify-center mx-auto shadow-2xs',
          iconBgClassName
        )}
      >
        {icon}
      </div>
      <h3 className="text-sm font-bold text-slate-900">{title}</h3>
      <p className="text-xs text-slate-500 max-w-md mx-auto leading-relaxed">{description}</p>
      {actionLabel && onAction && (
        <div className="pt-1">
          <Button
            type="button"
            onClick={onAction}
            disabled={isRunning}
            loading={isRunning}
            className={cn('rounded-xl h-10 px-5 font-bold text-xs cursor-pointer gap-2', buttonClassName)}
          >
            {!isRunning && <Play className="w-3.5 h-3.5 fill-white shrink-0" aria-hidden="true" />}
            <span>{isRunning ? 'Running...' : actionLabel}</span>
          </Button>
        </div>
      )}
    </div>
  );
};

/* ── Compact Metric Chip (replaces duplicated 4-card suite KPI grids) ───── */
export const MetricChip: React.FC<{
  label: string;
  value: React.ReactNode;
  tone?: 'slate' | 'blue' | 'emerald' | 'rose' | 'amber' | 'teal';
}> = ({ label, value, tone = 'slate' }) => {
  const toneCls =
    tone === 'blue'
      ? 'bg-blue-50/80 border-blue-200/70 text-dex-blue'
      : tone === 'emerald'
      ? 'bg-emerald-50/80 border-emerald-200/70 text-emerald-700'
      : tone === 'rose'
      ? 'bg-rose-50/80 border-rose-200/70 text-rose-700'
      : tone === 'amber'
      ? 'bg-amber-50/80 border-amber-200/70 text-amber-800'
      : tone === 'teal'
      ? 'bg-teal-50/80 border-teal-200/70 text-teal-800'
      : 'bg-slate-50 border-slate-200/80 text-slate-700';

  return (
    <div
      className={cn(
        'inline-flex items-center gap-2 px-3 py-1.5 rounded-xl border text-[11px] font-mono tabular-nums',
        toneCls
      )}
    >
      <span className="font-sans text-[10px] font-bold uppercase tracking-wider opacity-75">
        {label}
      </span>
      <span className="font-extrabold">{value}</span>
    </div>
  );
};

/* ── Tablist Scroll-Edge Fade Fallback for Browsers Without Scroll-Driven Animations ── */
export function useTablistScrollFade(
  scrollerRef: React.RefObject<HTMLElement | null>,
  deps: React.DependencyList
) {
  useEffect(() => {
    const scroller = scrollerRef.current;
    if (!scroller) return;

    if (typeof CSS !== 'undefined' && CSS.supports('animation-timeline', 'scroll()')) {
      return;
    }

    const first = scroller.firstElementChild;
    const last = scroller.lastElementChild;
    if (!first || !last) return;

    const observer = new IntersectionObserver(
      (entries) => {
        for (const entry of entries) {
          if (entry.target === first) {
            scroller.classList.toggle('more-start', entry.intersectionRatio < 1);
          } else if (entry.target === last) {
            scroller.classList.toggle('more-end', entry.intersectionRatio < 1);
          }
        }
      },
      { root: scroller, threshold: 1, rootMargin: '1px' }
    );

    observer.observe(first);
    observer.observe(last);

    return () => observer.disconnect();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, deps);
}

/* ── Shared API Pagination Bar ──────────────────────────────────────────── */
interface ApiPaginationBarProps {
  page: number;
  totalPages: number;
  total: number;
  pageSize: number;
  onPageChange: (nextPage: number) => void;
  onPageSizeChange?: (nextSize: number) => void;
  isFetching?: boolean;
  itemLabel?: string;
  pageSizeOptions?: number[];
  className?: string;
}

export const ApiPaginationBar: React.FC<ApiPaginationBarProps> = ({
  page,
  totalPages,
  total,
  pageSize,
  onPageChange,
  onPageSizeChange,
  isFetching = false,
  itemLabel = 'items',
  pageSizeOptions = [10, 20, 50],
  className,
}) => {
  if (total === 0 && !isFetching) {
    return null;
  }

  const safeTotalPages = Math.max(1, totalPages || 1);
  const safePage = Math.max(1, Math.min(safeTotalPages, page || 1));
  const startIdx = total === 0 ? 0 : (safePage - 1) * pageSize + 1;
  const endIdx = Math.min(total, safePage * pageSize);

  const pageNumbers: (number | 'ellipsis-left' | 'ellipsis-right')[] = [];
  if (safeTotalPages <= 7) {
    for (let i = 1; i <= safeTotalPages; i++) pageNumbers.push(i);
  } else {
    pageNumbers.push(1);
    if (safePage > 3) pageNumbers.push('ellipsis-left');
    const winStart = Math.max(2, safePage - 1);
    const winEnd = Math.min(safeTotalPages - 1, safePage + 1);
    for (let i = winStart; i <= winEnd; i++) pageNumbers.push(i);
    if (safePage < safeTotalPages - 2) pageNumbers.push('ellipsis-right');
    pageNumbers.push(safeTotalPages);
  }

  return (
    <div
      className={cn(
        'flex flex-col sm:flex-row sm:items-center justify-between gap-3 px-4 py-3 rounded-2xl bg-slate-50/90 border border-slate-200/80 text-xs',
        className
      )}
    >
      <div className="flex items-center gap-2 text-slate-600 font-medium tabular-nums">
        <span>
          Showing <strong className="font-bold text-slate-900">{startIdx}</strong>–
          <strong className="font-bold text-slate-900">{endIdx}</strong> of{' '}
          <strong className="font-bold text-slate-900">{total}</strong> {itemLabel}
        </span>
        {isFetching && (
          <span className="inline-flex items-center gap-1 text-[11px] font-semibold text-dex-blue bg-blue-50 border border-blue-200/70 px-2 py-0.5 rounded-full">
            <Loader2 className="w-3 h-3 animate-spin" aria-hidden="true" />
            <span>Updating</span>
          </span>
        )}
      </div>

      <div className="flex flex-wrap items-center gap-2">
        {onPageSizeChange && (
          <label className="inline-flex items-center gap-1.5 text-[11px] font-semibold text-slate-500 mr-1">
            <span>Rows</span>
            <select
              aria-label={`Page size for ${itemLabel}`}
              value={pageSize}
              onChange={(e) => onPageSizeChange(Number(e.target.value))}
              className="h-8 px-2 rounded-lg bg-white border border-slate-200 text-xs font-bold text-slate-700 cursor-pointer focus:outline-none focus:ring-2 focus:ring-dex-blue/25"
            >
              {pageSizeOptions.map((opt) => (
                <option key={opt} value={opt}>
                  {opt}
                </option>
              ))}
            </select>
          </label>
        )}

        <div className="inline-flex items-center gap-1">
          <button
            type="button"
            disabled={safePage <= 1}
            onClick={() => onPageChange(safePage - 1)}
            aria-label="Previous page"
            className="h-8 px-2.5 rounded-lg border border-slate-200 bg-white text-slate-700 font-semibold inline-flex items-center gap-1 hover:bg-slate-100 disabled:opacity-40 disabled:cursor-not-allowed cursor-pointer transition-colors"
          >
            <ChevronLeft className="w-3.5 h-3.5" aria-hidden="true" />
            <span className="hidden sm:inline">Prev</span>
          </button>

          {pageNumbers.map((item) =>
            typeof item === 'string' ? (
              <span key={item} className="px-1.5 text-slate-400 font-bold select-none">
                ...
              </span>
            ) : (
              <button
                key={item}
                type="button"
                onClick={() => onPageChange(item)}
                aria-current={item === safePage ? 'page' : undefined}
                className={cn(
                  'h-8 min-w-[32px] px-2 rounded-lg font-bold tabular-nums transition-colors cursor-pointer',
                  item === safePage
                    ? 'bg-dex-blue text-white shadow-2xs border border-dex-blue'
                    : 'bg-white text-slate-600 border border-slate-200 hover:bg-slate-100'
                )}
              >
                {item}
              </button>
            )
          )}

          <button
            type="button"
            disabled={safePage >= safeTotalPages}
            onClick={() => onPageChange(safePage + 1)}
            aria-label="Next page"
            className="h-8 px-2.5 rounded-lg border border-slate-200 bg-white text-slate-700 font-semibold inline-flex items-center gap-1 hover:bg-slate-100 disabled:opacity-40 disabled:cursor-not-allowed cursor-pointer transition-colors"
          >
            <span className="hidden sm:inline">Next</span>
            <ChevronRight className="w-3.5 h-3.5" aria-hidden="true" />
          </button>
        </div>
      </div>
    </div>
  );
};

