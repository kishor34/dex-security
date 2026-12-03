import React from 'react';
import {
  ShieldAlert,
  ShieldCheck,
  AlertTriangle,
  Wrench,
  CheckCircle2,
  XCircle,
  Activity,
  Layers,
  Sparkles,
  ArrowRight,
  Download,
  Printer,
  ChevronDown,
} from 'lucide-react';
import { Button } from './ui/button';
import { Badge } from './ui/badge';
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuTrigger,
  DropdownMenuSeparator,
  DropdownMenuLabel,
} from './ui/dropdown-menu';
import { cn } from '@/lib/utils';
import type { SecuritySession } from '../types/security';

interface ExecutiveScorecardProps {
  session: SecuritySession;
  onTriggerAutofix?: () => void;
  onRerunScan?: () => void;
  onFilterSeverity?: (severity: 'all' | 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | 'FIXED') => void;
  onExportReport?: (format: 'html' | 'md') => void;
  onExportPdf?: () => void;
  onExportDocx?: () => void;
  onExportSarif?: () => void;
  onPrintCertificate?: () => void;
  isActionLoading?: boolean;
}

export const ExecutiveScorecard: React.FC<ExecutiveScorecardProps> = ({
  session,
  onTriggerAutofix,
  onRerunScan,
  onFilterSeverity,
  onExportReport,
  onExportPdf,
  onExportDocx,
  onExportSarif,
  onPrintCertificate,
  isActionLoading = false,
}) => {
  const summary = session.results?.summary || {
    critical: 0,
    high: 0,
    medium: 0,
    low: 0,
    fixed: 0,
    total: 0,
    score: session.score || 100,
    grade: session.grade || 'A',
  };

  const score = session.score !== undefined ? session.score : summary.score !== undefined ? summary.score : 100;
  const grade = session.grade || summary.grade || 'A';
  const gate = session.quality_gate || (summary.critical === 0 && summary.high === 0 ? 'PASS' : 'FAIL');

  // Radial SVG ring geometry (clamped 0..100)
  const radius = 26;
  const circumference = 2 * Math.PI * radius;
  const clampedPct = Math.max(0, Math.min(100, Math.round(score)));
  const strokeDashoffset = circumference - (clampedPct / 100) * circumference;

  const ringColor =
    gate === 'PASS'
      ? 'text-emerald-500'
      : clampedPct >= 70
      ? 'text-amber-500'
      : 'text-rose-500';

  const gradeBadgeStyles: Record<string, string> = {
    'A+': 'bg-emerald-600 text-white shadow-emerald-500/25',
    A: 'bg-emerald-600 text-white shadow-emerald-500/25',
    B: 'bg-blue-600 text-white shadow-blue-500/25',
    C: 'bg-amber-500 text-white shadow-amber-500/25',
    D: 'bg-orange-600 text-white shadow-orange-500/25',
    F: 'bg-rose-600 text-white shadow-rose-500/25',
  };

  const hasUnfixedDefects = summary.critical > 0 || summary.high > 0 || summary.medium > 0;

  return (
    <div className="bg-white border border-slate-200/90 rounded-3xl p-5 sm:p-6 shadow-xl shadow-slate-900/5 space-y-6 animate-fade-in">
      {/* Top Banner: Score, Grade & Quality Gate */}
      <div className="flex flex-col lg:flex-row items-start lg:items-center justify-between gap-6 pb-6 border-b border-slate-100">
        <div className="flex items-center gap-4 sm:gap-6 min-w-0">
          {/* Radial Score Gauge with Embedded Letter Grade */}
          <div className="relative w-16 h-16 sm:w-20 sm:h-20 shrink-0 flex items-center justify-center">
            <svg className="w-16 h-16 sm:w-20 sm:h-20 -rotate-90" viewBox="0 0 64 64" aria-hidden="true">
              <circle
                cx="32"
                cy="32"
                r={radius}
                className="text-slate-100"
                strokeWidth="5"
                stroke="currentColor"
                fill="none"
              />
              <circle
                cx="32"
                cy="32"
                r={radius}
                className={cn('transition-all duration-700 ease-out', ringColor)}
                strokeWidth="5.5"
                strokeDasharray={circumference}
                strokeDashoffset={strokeDashoffset}
                strokeLinecap="round"
                stroke="currentColor"
                fill="none"
              />
            </svg>
            <div
              className={cn(
                'absolute w-10 h-10 sm:w-12 sm:h-12 rounded-xl flex items-center justify-center font-black text-sm sm:text-base shadow-sm',
                gradeBadgeStyles[grade] || gradeBadgeStyles['A']
              )}
            >
              {grade}
            </div>
          </div>

          <div className="min-w-0 space-y-1">
            <div className="flex items-center gap-2.5 flex-wrap">
              <h2 className="text-2xl sm:text-3xl font-black text-slate-900 tracking-tight">
                {score.toFixed(1)} <span className="text-xs sm:text-sm font-semibold text-slate-400">/ 100</span>
              </h2>
              <Badge
                className={cn(
                  'text-xs px-2.5 py-0.5 font-extrabold uppercase tracking-wider flex items-center gap-1.5 shadow-2xs',
                  gate === 'PASS'
                    ? 'bg-emerald-50 text-emerald-700 border-emerald-200'
                    : 'bg-rose-50 text-rose-700 border-rose-200'
                )}
              >
                <span
                  className={cn(
                    'w-1.5 h-1.5 rounded-full',
                    gate === 'PASS' ? 'bg-emerald-500' : 'bg-rose-500 animate-pulse'
                  )}
                />
                Quality Gate: {gate}
              </Badge>
              <span className="text-xs font-bold text-slate-500 font-mono hidden sm:inline">
                {session.scan_mode ? `${session.scan_mode.toUpperCase()} SCAN` : 'AUDIT'}
              </span>
            </div>
            <p className="text-xs text-slate-500 max-w-xl">
              {gate === 'PASS'
                ? 'Zero Critical or High severity flaws detected. Codebase qualifies for automated production deployment.'
                : 'Security policy violation: Critical or High vulnerability sinks detected. Deployment blocked until remediated.'}
            </p>
          </div>
        </div>

        {/* Action Buttons Toolbar */}
        <div className="flex items-center gap-2.5 flex-wrap w-full lg:w-auto justify-end">
          {hasUnfixedDefects && onTriggerAutofix && (
            <Button
              onClick={onTriggerAutofix}
              disabled={isActionLoading}
              className="h-10 px-4 text-xs font-bold bg-dex-blue hover:bg-dex-blue-hover text-white rounded-xl shadow-md shadow-blue-500/20 hover:shadow-lg hover:shadow-blue-500/25 transition-all hover:-translate-y-0.5 active:translate-y-0 cursor-pointer"
            >
              <Wrench className="w-4 h-4 mr-1.5" />
              <span>Surgical Auto-Fix</span>
              <span className="ml-1.5 px-1.5 py-0.2 rounded-full bg-white/20 text-[10px] font-mono">
                {summary.critical + summary.high + summary.medium}
              </span>
            </Button>
          )}

          {onRerunScan && (
            <Button
              variant="outline"
              onClick={onRerunScan}
              disabled={isActionLoading}
              className="h-10 px-3.5 text-xs font-semibold text-slate-700 border-slate-200 hover:bg-slate-50 rounded-xl cursor-pointer"
            >
              <Activity className={cn('w-3.5 h-3.5 mr-1.5 text-slate-500', isActionLoading && 'animate-spin')} />
              <span>Re-Scan Target</span>
            </Button>
          )}

          {/* Export Dropdown */}
          <DropdownMenu>
            <DropdownMenuTrigger asChild>
              <Button
                variant="outline"
                className="h-10 px-3.5 text-xs font-semibold text-slate-700 border-slate-200 hover:bg-slate-50 rounded-xl cursor-pointer"
              >
                <Download className="w-3.5 h-3.5 mr-1.5 text-slate-500" />
                <span>Export Report</span>
                <ChevronDown className="w-3.5 h-3.5 ml-1 text-slate-400" />
              </Button>
            </DropdownMenuTrigger>
            <DropdownMenuContent align="end" className="w-56 p-1.5 rounded-2xl shadow-xl border-slate-200/90">
              <DropdownMenuLabel className="text-[10px] font-bold uppercase tracking-wider text-slate-400 px-2 py-1">
                Executive & Compliance Reports
              </DropdownMenuLabel>
              {onExportPdf && (
                <DropdownMenuItem
                  onClick={onExportPdf}
                  className="text-xs font-semibold rounded-xl cursor-pointer py-2 px-2.5"
                >
                  <Download className="w-3.5 h-3.5 mr-2 text-dex-blue" />
                  <span>Executive PDF Report (.pdf)</span>
                </DropdownMenuItem>
              )}
              {onExportDocx && (
                <DropdownMenuItem
                  onClick={onExportDocx}
                  className="text-xs font-semibold rounded-xl cursor-pointer py-2 px-2.5"
                >
                  <Download className="w-3.5 h-3.5 mr-2 text-indigo-600" />
                  <span>Word Report (.docx)</span>
                </DropdownMenuItem>
              )}
              {onExportReport && (
                <>
                  <DropdownMenuItem
                    onClick={() => onExportReport('html')}
                    className="text-xs font-semibold rounded-xl cursor-pointer py-2 px-2.5"
                  >
                    <Download className="w-3.5 h-3.5 mr-2 text-emerald-600" />
                    <span>Interactive HTML Report</span>
                  </DropdownMenuItem>
                  <DropdownMenuItem
                    onClick={() => onExportReport('md')}
                    className="text-xs font-semibold rounded-xl cursor-pointer py-2 px-2.5"
                  >
                    <Download className="w-3.5 h-3.5 mr-2 text-slate-600" />
                    <span>Markdown Audit Summary (.md)</span>
                  </DropdownMenuItem>
                </>
              )}
              {onExportSarif && (
                <DropdownMenuItem
                  onClick={onExportSarif}
                  className="text-xs font-semibold rounded-xl cursor-pointer py-2 px-2.5"
                >
                  <Download className="w-3.5 h-3.5 mr-2 text-amber-600" />
                  <span>OASIS SARIF 2.1.0 (.sarif)</span>
                </DropdownMenuItem>
              )}
              <DropdownMenuSeparator className="my-1" />
              {onPrintCertificate && (
                <DropdownMenuItem
                  onClick={onPrintCertificate}
                  className="text-xs font-semibold rounded-xl cursor-pointer py-2 px-2.5 text-blue-700 focus:bg-blue-50"
                >
                  <Printer className="w-3.5 h-3.5 mr-2 text-dex-blue" />
                  <span>Attestation Certificate</span>
                </DropdownMenuItem>
              )}
            </DropdownMenuContent>
          </DropdownMenu>
        </div>
      </div>

      {/* KPI Metric Strip with Interactive Severity Filters */}
      <div className="grid grid-cols-2 sm:grid-cols-5 gap-3">
        {/* Total Findings */}
        <button
          type="button"
          onClick={() => onFilterSeverity?.('all')}
          className="bg-slate-50/80 hover:bg-slate-100/80 border border-slate-200/80 rounded-2xl p-3.5 text-left transition-all cursor-pointer group shadow-2xs"
        >
          <span className="text-[10px] font-bold text-slate-500 uppercase tracking-wider block">
            Total Flaws
          </span>
          <div className="text-2xl font-black text-slate-900 mt-0.5 group-hover:text-dex-blue transition-colors">
            {summary.total}
          </div>
          <span className="text-[10px] text-slate-400 font-mono">SAST &bull; DAST</span>
        </button>

        {/* Critical */}
        <button
          type="button"
          onClick={() => onFilterSeverity?.('CRITICAL')}
          className="bg-rose-50/50 hover:bg-rose-50 border border-rose-200/70 rounded-2xl p-3.5 text-left transition-all cursor-pointer group shadow-2xs"
        >
          <span className="text-[10px] font-bold text-rose-600 uppercase tracking-wider block flex items-center justify-between">
            <span>Critical</span>
            {summary.critical > 0 && <span className="w-2 h-2 rounded-full bg-rose-500 animate-pulse" />}
          </span>
          <div className="text-2xl font-black text-rose-600 mt-0.5">
            {summary.critical}
          </div>
          <span className="text-[10px] text-rose-400 font-mono">CVSS 9.0 - 10.0</span>
        </button>

        {/* High */}
        <button
          type="button"
          onClick={() => onFilterSeverity?.('HIGH')}
          className="bg-orange-50/50 hover:bg-orange-50 border border-orange-200/70 rounded-2xl p-3.5 text-left transition-all cursor-pointer group shadow-2xs"
        >
          <span className="text-[10px] font-bold text-orange-600 uppercase tracking-wider block">
            High Severity
          </span>
          <div className="text-2xl font-black text-orange-600 mt-0.5">
            {summary.high}
          </div>
          <span className="text-[10px] text-orange-400 font-mono">CVSS 7.0 - 8.9</span>
        </button>

        {/* Medium / Low */}
        <button
          type="button"
          onClick={() => onFilterSeverity?.('MEDIUM')}
          className="bg-amber-50/50 hover:bg-amber-50 border border-amber-200/70 rounded-2xl p-3.5 text-left transition-all cursor-pointer group shadow-2xs"
        >
          <span className="text-[10px] font-bold text-amber-600 uppercase tracking-wider block">
            Med / Low
          </span>
          <div className="text-2xl font-black text-amber-600 mt-0.5">
            {summary.medium + summary.low}
          </div>
          <span className="text-[10px] text-amber-400 font-mono">CVSS 0.1 - 6.9</span>
        </button>

        {/* Surgically Remediated */}
        <button
          type="button"
          onClick={() => onFilterSeverity?.('FIXED')}
          className="col-span-2 sm:col-span-1 bg-emerald-50/50 hover:bg-emerald-50 border border-emerald-200/70 rounded-2xl p-3.5 text-left transition-all cursor-pointer group shadow-2xs"
        >
          <span className="text-[10px] font-bold text-emerald-600 uppercase tracking-wider block flex items-center justify-between">
            <span>Remediated</span>
            <CheckCircle2 className="w-3.5 h-3.5 text-emerald-500" />
          </span>
          <div className="text-2xl font-black text-emerald-600 mt-0.5">
            {summary.fixed}
          </div>
          <span className="text-[10px] text-emerald-600 font-mono">AST Verified</span>
        </button>
      </div>
    </div>
  );
};

export default ExecutiveScorecard;
