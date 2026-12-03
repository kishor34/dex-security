import React, { useState, useEffect, useRef, useCallback } from 'react';
import {
  ShieldAlert,
  ShieldCheck,
  Terminal,
  Download,
  Play,
  Wrench,
  Search,
  Copy,
  ExternalLink,
  AlertTriangle,
  ChevronDown,
  ChevronRight,
  Printer,
  History,
  CheckCircle2,
  X,
  FileCode2,
  Lock,
  Layers,
  Globe,
  Loader2,
  RefreshCw,
  ArrowLeft,
  Sparkles,
  Zap,
  Check,
} from 'lucide-react';
import {
  fetchSession,
  runSecurityPipeline,
  autoFixSession,
  autoFixAllSession,
  triggerAutoFix,
  subscribeSecurityLogs,
  verifyFixes,
  fetchReport,
  fetchSarif,
  fetchDefectPackage,
  type AutoFixProgressCallback,
} from '../services/securityStudioService';
import {
  downloadFile,
  printAuditCertificate,
  exportSecurityPdfReport,
  exportSecurityWordReport,
} from '../services/securityReportExportService';
import { ExecutiveScorecard } from './ExecutiveScorecard';
import { LiveTerminal, type TerminalLog } from './LiveTerminal';
import { AutoFixModal } from './modals/AutoFixModal';
import { Badge } from './ui/badge';
import { Button } from './ui/button';
import { Input } from './ui/input';
import { useToast } from '../context/ToastContext';
import { cn } from '@/lib/utils';
import type {
  SecuritySession,
  SecuritySubtab,
  SecurityVulnerability,
  SecuritySpec,
  OwaspComplianceItem,
  AttackSurfaceData,
} from '../types/security';

interface SecurityWorkspaceViewProps {
  sessionId: string;
  initialSubtab?: SecuritySubtab;
  onBackToIngest?: () => void;
  session?: SecuritySession;
  onSessionUpdated?: (session: SecuritySession) => void;
}

export const SecurityWorkspaceView: React.FC<SecurityWorkspaceViewProps> = ({
  sessionId,
  initialSubtab = 'pentest',
  onBackToIngest,
  session: initialSession,
  onSessionUpdated,
}) => {
  const { showToast } = useToast();
  const [session, setSession] = useState<SecuritySession | null>(initialSession || null);
  const [activeSubtab, setActiveSubtab] = useState<SecuritySubtab>(initialSubtab);
  const [loading, setLoading] = useState(!initialSession);
  const [actionLoading, setActionLoading] = useState(false);

  // Terminal & SSE Logs State
  const [logs, setLogs] = useState<TerminalLog[]>([]);
  const [isTerminalOpen, setIsTerminalOpen] = useState(true);

  // Filters State
  const [vulnSearch, setVulnSearch] = useState('');
  const [vulnFilter, setVulnFilter] = useState<'all' | 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | 'FIXED'>('all');
  const [selectedVuln, setSelectedVuln] = useState<SecurityVulnerability | null>(null);

  const [specSearch, setSpecSearch] = useState('');
  const [copiedLocus, setCopiedLocus] = useState(false);

  // Modals & Auto-Fix State
  const [isAutoFixModalOpen, setIsAutoFixModalOpen] = useState(false);
  const [selectedAutoFixVulnId, setSelectedAutoFixVulnId] = useState<string>('BATCH_ALL');
  const [selectedAutoFixVuln, setSelectedAutoFixVuln] = useState<SecurityVulnerability | null>(null);
  const [bgAutofixState, setBgAutofixState] = useState<{ active: boolean; testId: string; phaseLabel: string }>({
    active: false,
    testId: '',
    phaseLabel: '',
  });

  const pollRef = useRef<any>(null);

  const startPolling = useCallback(() => {
    if (pollRef.current) return;
    pollRef.current = setInterval(async () => {
      try {
        const updated = await fetchSession(sessionId);
        setSession(updated);
        onSessionUpdated?.(updated);
        if (updated.status === 'completed' || updated.status === 'failed' || updated.status === 'error') {
          if (pollRef.current) clearInterval(pollRef.current);
          pollRef.current = null;
          setActionLoading(false);
          showToast({
            title: 'Scan Finished',
            description: `Final Score: ${updated.score.toFixed(1)}/100 (Grade ${updated.grade || 'PASS'})`,
            tone: 'success',
          });
        }
      } catch {
        // keep polling
      }
    }, 1500);
  }, [sessionId, onSessionUpdated, showToast]);

  const loadSessionData = useCallback(async () => {
    try {
      const data = await fetchSession(sessionId);
      setSession(data);
      onSessionUpdated?.(data);
      if (data?.results?.vulnerabilities && data.results.vulnerabilities.length > 0 && !selectedVuln) {
        setSelectedVuln(data.results.vulnerabilities[0]);
      }
      if (data?.status === 'running') {
        setActionLoading(true);
        startPolling();
      }
    } catch (err: any) {
      showToast({ title: 'Failed to load session', description: err.message, tone: 'error' });
    } finally {
      setLoading(false);
    }
  }, [sessionId, selectedVuln, startPolling, onSessionUpdated, showToast]);

  useEffect(() => {
    loadSessionData();
  }, [sessionId, loadSessionData]);

  // Connect authenticated SSE Stream (fetch + ReadableStream with Kong Bearer JWT)
  useEffect(() => {
    if (!sessionId || sessionId.startsWith('opt_')) return;
    const unsubscribe = subscribeSecurityLogs(sessionId, (data) => {
      if (data.message || data.msg) {
        setLogs((prev) => [...prev, data]);
      }
    });

    return () => {
      unsubscribe();
      if (pollRef.current) clearInterval(pollRef.current);
    };
  }, [sessionId]);

  const handleRerunScan = async () => {
    setActionLoading(true);
    try {
      await runSecurityPipeline(sessionId, { scan_mode: session?.scan_mode || 'quick' });
      showToast({
        title: 'Security Scan Launched',
        description: 'Autonomous multi-tier testing running in background...',
        tone: 'info',
      });
      setIsTerminalOpen(true);
      startPolling();
    } catch (err: any) {
      setActionLoading(false);
      showToast({ title: 'Scan failed to launch', description: err.message, tone: 'error' });
    }
  };

  const handleOpenAutoFixSingle = (vuln: SecurityVulnerability) => {
    setSelectedAutoFixVulnId(vuln.vulnerability_id);
    setSelectedAutoFixVuln(vuln);
    setIsAutoFixModalOpen(true);
  };

  const handleOpenAutoFixAll = () => {
    setSelectedAutoFixVulnId('BATCH_ALL');
    setSelectedAutoFixVuln(null);
    setIsAutoFixModalOpen(true);
  };

  const handleConfirmAutoFix = async (vulnId: string, onLogs?: AutoFixProgressCallback) => {
    try {
      const res = await autoFixSession(sessionId, [vulnId], onLogs);
      return res;
    } catch (err: any) {
      showToast({ title: 'Auto-Fix Failed', description: err.message, tone: 'error' });
      throw err;
    }
  };

  const handleConfirmAutoFixAll = async (onLogs?: AutoFixProgressCallback) => {
    try {
      const res = await autoFixAllSession(sessionId, onLogs);
      return res;
    } catch (err: any) {
      showToast({ title: 'Batch Auto-Fix Failed', description: err.message, tone: 'error' });
      throw err;
    }
  };

  const handleDefectRemediated = async (_vulnId: string) => {
    try {
      const updated = await fetchSession(sessionId);
      if (updated) {
        setSession(updated);
        onSessionUpdated?.(updated);
      }
    } catch {
      // non-blocking
    }
  };

  const handleApplyAutoFix = async (vulnIds?: string[]) => {
    setActionLoading(true);
    try {
      const res = await triggerAutoFix(sessionId, vulnIds);
      showToast({
        title: 'Surgical Auto-Fix Applied',
        description: `Remediated ${res.remediated_count || 1} vulnerability sink(s) with AST verification.`,
        tone: 'success',
      });
      await loadSessionData();
      return res;
    } catch (err: any) {
      showToast({ title: 'Auto-fix failed', description: err.message, tone: 'error' });
      throw err;
    } finally {
      setActionLoading(false);
    }
  };

  const handleVerifyFixes = async () => {
    setActionLoading(true);
    try {
      const res = await verifyFixes(sessionId);
      showToast({
        title: 'Fix Verification Complete',
        description: `Verified ${res.verified_fixed || 0} closed sink(s). Quality gate: ${res.quality_gate}`,
        tone: 'success',
      });
      await loadSessionData();
      return res;
    } catch (err: any) {
      showToast({ title: 'Verification failed', description: err.message, tone: 'error' });
      throw err;
    } finally {
      setActionLoading(false);
    }
  };

  const handleExportSarif = async () => {
    try {
      const sarif = await fetchSarif(sessionId);
      downloadFile(JSON.stringify(sarif, null, 2), `security_report_${sessionId}.sarif`, 'application/json');
      showToast({ title: 'SARIF Exported', description: 'OASIS SARIF v2.1.0 downloaded successfully.', tone: 'success' });
    } catch (err: any) {
      showToast({ title: 'SARIF Export Failed', description: err.message, tone: 'error' });
    }
  };

  const handleExportReport = async (format: 'html' | 'md') => {
    try {
      const content = await fetchReport(sessionId, format);
      const ext = format === 'html' ? 'html' : 'md';
      const mime = format === 'html' ? 'text/html' : 'text/markdown';
      downloadFile(content, `security_report_${sessionId}.${ext}`, mime);
      showToast({ title: 'Report Exported', description: `Downloaded ${format.toUpperCase()} report.`, tone: 'success' });
    } catch (err: any) {
      showToast({ title: 'Export Failed', description: err.message, tone: 'error' });
    }
  };

  const handleFilterSeverityFromScorecard = (sev: 'all' | 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | 'FIXED') => {
    setActiveSubtab('pentest');
    setVulnFilter(sev);
  };

  if (loading || !session) {
    return (
      <div className="min-h-[50vh] flex flex-col items-center justify-center gap-3 text-slate-500">
        <Loader2 className="w-8 h-8 animate-spin text-dex-blue" aria-hidden="true" />
        <p className="text-sm font-semibold">Loading Security Studio Workspace...</p>
      </div>
    );
  }

  // Filtered Vulnerabilities
  const allVulns = session.results?.vulnerabilities || [];
  const filteredVulns = allVulns.filter((v) => {
    const q = vulnSearch.toLowerCase();
    const matchQ =
      !q ||
      v.title?.toLowerCase().includes(q) ||
      v.cwe?.toLowerCase().includes(q) ||
      v.description?.toLowerCase().includes(q) ||
      (v.affected_files && v.affected_files.some((f) => f.toLowerCase().includes(q))) ||
      (v.file && v.file.toLowerCase().includes(q));

    if (!matchQ) return false;

    if (vulnFilter === 'all') return true;
    if (vulnFilter === 'FIXED') {
      return v.status?.toLowerCase().includes('fixed');
    }
    return v.severity === vulnFilter && !v.status?.toLowerCase().includes('fixed');
  });

  const allSpecs = session.results?.specs || [];
  const filteredSpecs = allSpecs.filter((s) => {
    const q = specSearch.toLowerCase();
    return (
      !q ||
      s.title?.toLowerCase().includes(q) ||
      s.spec_id?.toLowerCase().includes(q) ||
      s.cwe?.toLowerCase().includes(q)
    );
  });

  const owaspList = session.results?.owasp || [];
  const surfaceList = session.results?.attack_surface || [];

  return (
    <div className="max-w-[1440px] mx-auto p-4 sm:p-6 lg:p-8 space-y-6 animate-fade-in">
      {/* Background Auto-Fix Pill (visible when minimized during repair) */}
      {bgAutofixState.active && !isAutoFixModalOpen && (
        <div className="px-4 py-2.5 rounded-2xl bg-emerald-50 border border-emerald-200 flex items-center justify-between gap-3 text-xs shadow-2xs animate-fade-in">
          <div className="flex items-center gap-2 min-w-0">
            <Loader2 className="w-4 h-4 animate-spin text-emerald-600 shrink-0" aria-hidden="true" />
            <span className="font-bold text-emerald-900 truncate">
              Self-Healing Active ({bgAutofixState.testId}): {bgAutofixState.phaseLabel}
            </span>
          </div>
          <Button
            size="sm"
            variant="outline"
            onClick={() => setIsAutoFixModalOpen(true)}
            className="h-8 text-xs font-bold border-emerald-300 text-emerald-800 hover:bg-emerald-100 shrink-0 gap-1 cursor-pointer"
          >
            <Wrench className="w-3 h-3" aria-hidden="true" />
            <span>Open Progress</span>
          </Button>
        </div>
      )}

      {/* Top Workspace Bar */}
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-4 pb-4 border-b border-slate-200/80">
        <div className="flex items-center gap-3 min-w-0">
          {onBackToIngest && (
            <button
              type="button"
              onClick={onBackToIngest}
              className="p-2 rounded-xl border border-slate-200 bg-white hover:bg-slate-50 text-slate-600 transition-colors shadow-2xs shrink-0 cursor-pointer"
              title="Return to New Ingest"
            >
              <ArrowLeft className="w-4 h-4" />
            </button>
          )}

          <div className="min-w-0 space-y-0.5">
            <div className="flex items-center gap-2 flex-wrap">
              <h1 className="text-xl sm:text-2xl font-black text-slate-900 tracking-tight truncate">
                {session.project_name || 'Application Target'}
              </h1>
              <Badge
                className={cn(
                  'text-[10px] font-bold uppercase tracking-wider',
                  session.status === 'running'
                    ? 'bg-blue-50 text-dex-blue border-blue-200 animate-pulse'
                    : session.quality_gate === 'PASS'
                    ? 'bg-emerald-50 text-emerald-700 border-emerald-200'
                    : 'bg-rose-50 text-rose-700 border-rose-200'
                )}
              >
                {session.status === 'running' ? 'Scanning...' : `Quality Gate: ${session.quality_gate}`}
              </Badge>
            </div>

            <div className="flex items-center gap-3 text-xs text-slate-500 font-mono flex-wrap">
              {session.app_url && (
                <a
                  href={session.app_url}
                  target="_blank"
                  rel="noreferrer"
                  className="flex items-center gap-1 text-dex-blue hover:underline font-sans font-semibold"
                >
                  <span>{session.app_url}</span>
                  <ExternalLink className="w-3 h-3" />
                </a>
              )}
              <span className="text-slate-300 hidden sm:inline">&bull;</span>
              <span>Session: {sessionId}</span>
            </div>
          </div>
        </div>

        {/* Right Action Buttons */}
        <div className="flex items-center gap-2 shrink-0 flex-wrap">
          <Button
            variant="outline"
            size="sm"
            onClick={handleRerunScan}
            disabled={actionLoading}
            className="h-9 px-3.5 rounded-xl text-xs font-bold text-slate-700 border-slate-200 hover:bg-slate-50 cursor-pointer shadow-2xs"
          >
            <RefreshCw className={cn('w-3.5 h-3.5 mr-1.5', actionLoading && 'animate-spin')} />
            <span>Re-Scan</span>
          </Button>

          <Button
            size="sm"
            onClick={handleOpenAutoFixAll}
            disabled={actionLoading}
            className="h-9 px-4 rounded-xl text-xs font-bold bg-dex-blue hover:bg-dex-blue-hover text-white shadow-md shadow-blue-500/20 cursor-pointer"
          >
            <Wrench className="w-3.5 h-3.5 mr-1.5" />
            <span>Surgical Auto-Fix</span>
          </Button>
        </div>
      </div>

      {/* Executive Scorecard */}
      <ExecutiveScorecard
        session={session}
        onTriggerAutofix={handleOpenAutoFixAll}
        onRerunScan={handleRerunScan}
        onFilterSeverity={handleFilterSeverityFromScorecard}
        onExportReport={handleExportReport}
        onExportPdf={() => exportSecurityPdfReport(session)}
        onExportDocx={() => exportSecurityWordReport(session)}
        onExportSarif={handleExportSarif}
        onPrintCertificate={() => printAuditCertificate(session.project_name || 'Application', session.score, session.grade, session.quality_gate)}
        isActionLoading={actionLoading}
      />

      {/* 6-Subtab Navigation with Badge Counters */}
      <div className="border-b border-slate-200/90 flex items-center space-x-1 overflow-x-auto pb-0.5">
        {[
          { id: 'pentest', label: '1. Vulnerability Pentest', count: allVulns.length, icon: ShieldAlert },
          { id: 'specs', label: '2. Specs & Suites', count: allSpecs.length, icon: FileCode2 },
          { id: 'remediate', label: '3. Surgical Auto-Fix', count: session.results?.summary?.fixed || 0, icon: Wrench },
          { id: 'owasp', label: '4. OWASP Top 10', count: owaspList.length, icon: ShieldCheck },
          { id: 'surface', label: '5. Attack Surface', count: surfaceList.length, icon: Globe },
          { id: 'audit', label: '6. Attestation Report', count: null, icon: Layers },
        ].map((tab) => {
          const isActive = activeSubtab === tab.id;
          const Icon = tab.icon;

          return (
            <button
              key={tab.id}
              type="button"
              onClick={() => setActiveSubtab(tab.id as SecuritySubtab)}
              className={cn(
                'flex items-center gap-2 px-4 py-3 text-xs font-bold border-b-2 transition-all whitespace-nowrap cursor-pointer touch-target rounded-t-xl',
                isActive
                  ? 'border-dex-blue text-dex-blue bg-blue-50/50'
                  : 'border-transparent text-slate-600 hover:text-slate-900 hover:border-slate-300 hover:bg-slate-50/50'
              )}
            >
              <Icon className={cn('w-4 h-4', isActive ? 'text-dex-blue' : 'text-slate-400')} />
              <span>{tab.label}</span>
              {tab.count !== null && (
                <span
                  className={cn(
                    'text-[10px] px-1.5 py-0.2 rounded-full font-mono font-bold',
                    isActive ? 'bg-dex-blue text-white' : 'bg-slate-200/90 text-slate-700'
                  )}
                >
                  {tab.count}
                </span>
              )}
            </button>
          );
        })}
      </div>

      {/* ── Subtab 1: Vulnerability Pentest (Master-Detail) ───────────────── */}
      {activeSubtab === 'pentest' && (
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
          {/* Left Column: List of Findings (5 cols) */}
          <div className="lg:col-span-5 bg-white border border-slate-200/90 rounded-3xl p-5 shadow-xl shadow-slate-900/5 space-y-4">
            <div className="flex items-center justify-between pb-2 border-b border-slate-100">
              <h2 className="text-sm font-bold text-slate-900">Vulnerability Findings</h2>
              <span className="text-xs text-slate-500 font-mono font-semibold">
                {filteredVulns.length} / {allVulns.length} items
              </span>
            </div>

            {/* Severity Filter Pills */}
            <div className="flex items-center gap-1 overflow-x-auto pb-1">
              {(['all', 'CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'FIXED'] as const).map((sev) => (
                <button
                  key={sev}
                  type="button"
                  onClick={() => setVulnFilter(sev)}
                  className={cn(
                    'px-2.5 py-1 text-[10px] font-bold rounded-lg uppercase tracking-wider transition-all cursor-pointer',
                    vulnFilter === sev
                      ? 'bg-slate-900 text-white shadow-2xs'
                      : 'bg-slate-100 text-slate-600 hover:bg-slate-200'
                  )}
                >
                  {sev}
                </button>
              ))}
            </div>

            {/* Search */}
            <div className="relative">
              <Search className="w-3.5 h-3.5 text-slate-400 absolute left-3 top-2.5" />
              <Input
                type="text"
                placeholder="Search findings by CWE, title, file..."
                value={vulnSearch}
                onChange={(e) => setVulnSearch(e.target.value)}
                className="pl-8 text-xs h-9 bg-slate-50/80 rounded-xl"
              />
            </div>

            {/* Findings List */}
            <div className="space-y-2 max-h-[540px] overflow-y-auto pr-1">
              {filteredVulns.length === 0 ? (
                <div className="py-16 text-center text-slate-400 text-xs italic">
                  No vulnerabilities match the current filter.
                </div>
              ) : (
                filteredVulns.map((v) => {
                  const isSelected = selectedVuln?.vulnerability_id === v.vulnerability_id;
                  const isFixed = v.status?.toLowerCase().includes('fixed');

                  return (
                    <div
                      key={v.vulnerability_id}
                      onClick={() => setSelectedVuln(v)}
                      className={cn(
                        'p-3.5 rounded-2xl border transition-all cursor-pointer space-y-1.5 relative group',
                        isSelected
                          ? 'border-dex-blue bg-blue-50/60 ring-2 ring-blue-500/20 shadow-xs'
                          : 'border-slate-200/90 hover:bg-slate-50/80 bg-white shadow-2xs'
                      )}
                    >
                      <div className="flex items-center justify-between">
                        <div className="flex items-center gap-1.5">
                          <span
                            className={cn(
                              'text-[10px] font-bold px-2 py-0.5 rounded-full uppercase tracking-wider',
                              v.severity === 'CRITICAL'
                                ? 'bg-rose-100 text-rose-700'
                                : v.severity === 'HIGH'
                                ? 'bg-orange-100 text-orange-700'
                                : 'bg-amber-100 text-amber-700'
                            )}
                          >
                            {v.severity}
                          </span>
                          <span className="font-mono text-[10px] font-bold text-slate-600">{v.cwe}</span>
                        </div>
                        {isFixed ? (
                          <span className="text-[10px] font-bold text-emerald-600 flex items-center gap-1">
                            <CheckCircle2 className="w-3 h-3" /> Remediated
                          </span>
                        ) : (
                          <span className="text-[10px] font-bold text-rose-600">Open Flaw</span>
                        )}
                      </div>

                      <div className="font-bold text-xs text-slate-900 group-hover:text-dex-blue transition-colors line-clamp-1">
                        {v.title}
                      </div>

                      <div className="text-[11px] text-slate-500 font-mono truncate">
                        {(v.affected_files || [v.file || ''])[0]}:{v.line_number || v.line || 1}
                      </div>
                    </div>
                  );
                })
              )}
            </div>
          </div>

          {/* Right Column: Finding Detail Inspector (7 cols) */}
          <div className="lg:col-span-7 bg-white border border-slate-200/90 rounded-3xl p-6 shadow-xl shadow-slate-900/5 space-y-5">
            {selectedVuln ? (
              <div className="space-y-6 animate-fade-in">
                {/* Header */}
                <div className="flex items-start justify-between gap-4 pb-4 border-b border-slate-100">
                  <div className="space-y-1">
                    <div className="flex items-center gap-2 flex-wrap">
                      <Badge
                        className={cn(
                          'text-[10px] font-bold uppercase tracking-wider',
                          selectedVuln.severity === 'CRITICAL'
                            ? 'bg-rose-600 text-white'
                            : 'bg-orange-600 text-white'
                        )}
                      >
                        {selectedVuln.severity}
                      </Badge>
                      <Badge variant="outline" className="text-[10px] font-mono font-bold text-dex-blue bg-blue-50 border-blue-200">
                        {selectedVuln.cwe}
                      </Badge>
                      <span className="text-[11px] text-slate-400 font-mono">{selectedVuln.vulnerability_id}</span>
                    </div>
                    <h3 className="text-lg font-black text-slate-900 leading-tight">
                      {selectedVuln.title}
                    </h3>
                  </div>

                  {!selectedVuln.status?.toLowerCase().includes('fixed') ? (
                    <Button
                      onClick={() => handleOpenAutoFixSingle(selectedVuln)}
                      disabled={actionLoading}
                      className="h-9 px-4 text-xs font-bold bg-dex-blue hover:bg-dex-blue-hover text-white rounded-xl shadow-sm shrink-0 cursor-pointer"
                    >
                      <Wrench className="w-3.5 h-3.5 mr-1.5" />
                      <span>Auto-Fix Flaw</span>
                    </Button>
                  ) : (
                    <Badge className="bg-emerald-50 text-emerald-700 border-emerald-200 text-xs font-bold py-1 px-3">
                      <CheckCircle2 className="w-3.5 h-3.5 mr-1" />
                      Surgically Closed
                    </Badge>
                  )}
                </div>

                {/* File Location Box */}
                <div className="p-3.5 bg-slate-50 border border-slate-200/90 rounded-2xl font-mono text-xs text-slate-700 flex items-center justify-between">
                  <div>
                    <span className="text-slate-400">Target File: </span>
                    <span className="font-bold">{(selectedVuln.affected_files || [selectedVuln.file || ''])[0]}</span>
                    <span className="text-dex-blue font-bold"> #L{selectedVuln.line_number || selectedVuln.line || 1}</span>
                  </div>
                  <span className="text-[10px] px-2 py-0.5 rounded-full bg-slate-200 text-slate-700 font-bold uppercase font-sans">
                    {selectedVuln.method || 'AST Scanner'}
                  </span>
                </div>

                {/* Description & Impact */}
                <div className="space-y-3.5 text-xs leading-relaxed">
                  <div>
                    <h4 className="font-bold text-slate-900 mb-1 uppercase tracking-wider text-[11px]">
                      Vulnerability Description
                    </h4>
                    <p className="text-slate-600 bg-slate-50 p-3.5 rounded-xl border border-slate-100">
                      {selectedVuln.description}
                    </p>
                  </div>

                  {selectedVuln.impact && (
                    <div>
                      <h4 className="font-bold text-slate-900 mb-1 uppercase tracking-wider text-[11px]">
                        Business &amp; Exploitation Impact
                      </h4>
                      <p className="text-slate-600 bg-slate-50 p-3.5 rounded-xl border border-slate-100">
                        {selectedVuln.impact}
                      </p>
                    </div>
                  )}

                  {selectedVuln.recommended_fix && (
                    <div>
                      <h4 className="font-bold text-emerald-900 mb-1 uppercase tracking-wider text-[11px]">
                        Remediation &amp; AST Patch Guidance
                      </h4>
                      <p className="text-emerald-800 bg-emerald-50/70 p-3.5 rounded-xl border border-emerald-200">
                        {selectedVuln.recommended_fix}
                      </p>
                    </div>
                  )}
                </div>

                {/* PoC Exploit Script */}
                {selectedVuln.poc_reproduction && (
                  <div>
                    <div className="flex items-center justify-between mb-1.5">
                      <h4 className="font-bold text-slate-900 text-xs uppercase tracking-wider text-[11px]">
                        Proof-of-Concept Exploit (PoC)
                      </h4>
                      <span className="text-[10px] font-mono text-slate-400">cURL / Shell</span>
                    </div>
                    <div className="relative rounded-2xl overflow-hidden bg-[#090D16] p-4 text-emerald-400 font-mono text-xs border border-slate-800">
                      <button
                        type="button"
                        onClick={() => {
                          navigator.clipboard.writeText(selectedVuln.poc_reproduction || '');
                          showToast({ title: 'PoC Copied', description: 'Exploit payload copied to clipboard', tone: 'info' });
                        }}
                        className="absolute right-3 top-3 p-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-300 hover:text-white transition"
                        title="Copy PoC Payload"
                      >
                        <Copy className="w-3.5 h-3.5" />
                      </button>
                      <pre className="overflow-x-auto whitespace-pre-wrap">{selectedVuln.poc_reproduction}</pre>
                    </div>
                  </div>
                )}
              </div>
            ) : (
              <div className="py-32 text-center text-slate-400 text-xs">
                Select a vulnerability finding from the left panel to inspect detailed telemetry, AST code locus, and PoC commands.
              </div>
            )}
          </div>
        </div>
      )}

      {/* ── Subtab 2: Specifications & Test Suites ─────────────────────────── */}
      {activeSubtab === 'specs' && (
        <div className="bg-white border border-slate-200/90 rounded-3xl p-6 sm:p-8 shadow-xl shadow-slate-900/5 space-y-6">
          <div className="flex flex-col sm:flex-row items-start sm:items-center justify-between gap-4 pb-4 border-b border-slate-100">
            <div>
              <h2 className="text-base font-bold text-slate-900">Security Specifications &amp; Traceability</h2>
              <p className="text-xs text-slate-500 mt-0.5">
                Formal FSD-linked traceability specifications and generated executable security test suites.
              </p>
            </div>
            <div className="flex items-center gap-3">
              <div className="relative w-56">
                <Search className="w-3.5 h-3.5 text-slate-400 absolute left-3 top-2.5" />
                <Input
                  type="text"
                  placeholder="Search specs..."
                  value={specSearch}
                  onChange={(e) => setSpecSearch(e.target.value)}
                  className="pl-8 text-xs h-9 bg-slate-50 rounded-xl"
                />
              </div>
              <a
                href={`/api/v1/security/sessions/${sessionId}/download/test-suite`}
                className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-bold text-dex-blue bg-blue-50 border border-blue-200 rounded-xl hover:bg-blue-100 transition shadow-2xs"
              >
                <Download className="w-3.5 h-3.5" />
                <span>Python pytest Suite</span>
              </a>
              <a
                href={`/api/v1/security/sessions/${sessionId}/download/frontend-suite`}
                className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-bold text-indigo-700 bg-indigo-50 border border-indigo-200 rounded-xl hover:bg-indigo-100 transition shadow-2xs"
              >
                <Download className="w-3.5 h-3.5" />
                <span>Node.js Suite</span>
              </a>
            </div>
          </div>

          <div className="space-y-3">
            {filteredSpecs.length === 0 ? (
              <div className="py-12 text-center text-slate-400 text-xs italic">
                No formal security specifications found.
              </div>
            ) : (
              filteredSpecs.map((s) => (
                <div
                  key={s.spec_id}
                  className="p-4 border border-slate-200 rounded-2xl bg-slate-50/40 hover:bg-slate-50 transition space-y-2 shadow-2xs"
                >
                  <div className="flex items-center justify-between">
                    <div className="flex items-center gap-2 flex-wrap">
                      <span className="font-mono font-bold text-xs text-dex-blue">{s.spec_id}</span>
                      <Badge variant="outline" className="text-[10px] font-bold text-slate-700 bg-white">
                        {s.cwe || 'CWE'}
                      </Badge>
                      <Badge className="bg-blue-50 text-dex-blue border-blue-200 text-[10px] font-bold">
                        {s.priority || 'P0'}
                      </Badge>
                      <span className="text-xs font-bold text-slate-900">{s.title}</span>
                    </div>
                    <Badge className="bg-emerald-50 text-emerald-700 border-emerald-200 text-[10px] font-bold flex items-center gap-1">
                      <CheckCircle2 className="w-3 h-3" />
                      {s.status || 'PASSED'}
                    </Badge>
                  </div>
                  <p className="text-xs text-slate-600">{s.acceptance_criteria}</p>
                  <div className="text-[11px] text-slate-400 font-mono">Scope: {s.endpoint}</div>
                </div>
              ))
            )}
          </div>
        </div>
      )}

      {/* ── Subtab 3: Surgical Auto-Fix & Replay ───────────────────────────── */}
      {activeSubtab === 'remediate' && (
        <div className="bg-white border border-slate-200/90 rounded-3xl p-6 sm:p-8 shadow-xl shadow-slate-900/5 space-y-6">
          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 pb-4 border-b border-slate-100">
            <div>
              <h2 className="text-base font-bold text-slate-900">Surgical Auto-Fix &amp; Verification Replay</h2>
              <p className="text-xs text-slate-500 mt-0.5">
                Deterministic code remediation with AST syntax guarantees and atomic rollback safety.
              </p>
            </div>
            <div className="flex items-center gap-3">
              <Button
                onClick={handleOpenAutoFixAll}
                disabled={actionLoading}
                className="h-10 text-xs font-bold bg-dex-blue hover:bg-dex-blue-hover text-white rounded-xl shadow-md shadow-blue-500/20 cursor-pointer"
              >
                <Wrench className="w-3.5 h-3.5 mr-1.5" />
                Launch Surgical Remediation
              </Button>
              <Button
                onClick={handleVerifyFixes}
                disabled={actionLoading}
                variant="outline"
                className="h-10 text-xs font-bold text-emerald-700 border-emerald-200 hover:bg-emerald-50 rounded-xl"
              >
                <RefreshCw className="w-3.5 h-3.5 mr-1.5" />
                Replay Verification
              </Button>
            </div>
          </div>

          <div className="space-y-4">
            <div className="p-5 bg-slate-50 border border-slate-200 rounded-2xl space-y-3 text-xs leading-relaxed">
              <h4 className="font-bold text-slate-900 text-sm">Remediation Architecture Standards:</h4>
              <ul className="list-disc pl-5 space-y-2 text-slate-600">
                <li>
                  <strong>CWE-89 (SQL Injection)</strong>: Rewrites unparameterized string formatting into SQLAlchemy <code>text(:param)</code> with bound parameter dictionaries.
                </li>
                <li>
                  <strong>CWE-78 (OS Command Injection)</strong>: Enforces <code>shell=False</code> and tokenizes arguments via <code>shlex.split</code> to prevent secondary command chaining.
                </li>
                <li>
                  <strong>CWE-502 (Insecure Deserialization)</strong>: Replaces dangerous Python <code>pickle.loads</code> with secure JSON parsers.
                </li>
                <li>
                  <strong>CWE-798 (Hardcoded Secrets)</strong>: Extracts plaintext secrets into environment variable references via <code>os.getenv(...)</code>.
                </li>
                <li>
                  <strong>AST Syntax Verification</strong>: Guarantees zero syntax regressions before writing files to disk with atomic rollback on error.
                </li>
              </ul>
            </div>
          </div>
        </div>
      )}

      {/* ── Subtab 4: OWASP Top 10 Compliance ──────────────────────────────── */}
      {activeSubtab === 'owasp' && (
        <div className="bg-white border border-slate-200/90 rounded-3xl p-6 sm:p-8 shadow-xl shadow-slate-900/5 space-y-6">
          <div className="pb-4 border-b border-slate-100">
            <h2 className="text-base font-bold text-slate-900">OWASP Top 10 (2021) Compliance Matrix</h2>
            <p className="text-xs text-slate-500 mt-0.5">
              Official compliance evaluation across all 10 core application security risk categories.
            </p>
          </div>

          <div className="divide-y divide-slate-100">
            {owaspList.map((o) => {
              const isComp = o.status === 'COMPLIANT';
              return (
                <div
                  key={o.category_code}
                  className="py-4 flex items-center justify-between text-xs hover:bg-slate-50/50 px-2 rounded-xl transition"
                >
                  <div className="flex items-center gap-3">
                    <span className="font-mono font-bold text-dex-blue bg-blue-50 px-2.5 py-1 rounded-lg border border-blue-100">
                      {o.category_code}
                    </span>
                    <span className="font-bold text-slate-900 text-sm">{o.category_name}</span>
                  </div>

                  <div className="flex items-center gap-4">
                    <span className="text-slate-500 font-mono font-semibold">{o.finding_count} finding(s)</span>
                    <Badge
                      className={cn(
                        'text-[10px] font-bold px-3 py-1',
                        isComp
                          ? 'bg-emerald-50 text-emerald-700 border-emerald-200'
                          : 'bg-rose-50 text-rose-700 border-rose-200'
                      )}
                    >
                      {o.status}
                    </Badge>
                  </div>
                </div>
              );
            })}
          </div>
        </div>
      )}

      {/* ── Subtab 5: Attack Surface Explorer ──────────────────────────────── */}
      {activeSubtab === 'surface' && (
        <div className="bg-white border border-slate-200/90 rounded-3xl p-6 sm:p-8 shadow-xl shadow-slate-900/5 space-y-6">
          <div className="pb-4 border-b border-slate-100">
            <h2 className="text-base font-bold text-slate-900">Attack Surface &amp; Discovered API Routes</h2>
            <p className="text-xs text-slate-500 mt-0.5">
              Catalog of discovered API endpoints, HTTP routes, and dynamic fuzzing entrypoints.
            </p>
          </div>

          <div className="space-y-2.5">
            {surfaceList.length === 0 ? (
              <div className="py-16 text-center text-slate-400 text-xs italic">
                No active routes discovered in codebase manifest.
              </div>
            ) : (
              surfaceList.map((r, idx) => (
                <div
                  key={idx}
                  className="p-3.5 border border-slate-200/90 rounded-2xl flex items-center justify-between text-xs bg-slate-50/50 hover:bg-slate-50 transition shadow-2xs"
                >
                  <div className="flex items-center gap-3">
                    <Badge className="bg-blue-100 text-dex-blue font-mono font-bold text-[10px] px-2 py-0.5">
                      {r.method}
                    </Badge>
                    <span className="font-mono font-bold text-slate-900">{r.path}</span>
                  </div>

                  <div className="flex items-center gap-3">
                    {r.requires_auth ? (
                      <Badge className="bg-emerald-50 text-emerald-700 border-emerald-200 text-[10px] font-semibold flex items-center gap-1">
                        <Lock className="w-3 h-3" /> Auth Guarded
                      </Badge>
                    ) : (
                      <Badge className="bg-amber-50 text-amber-700 border-amber-200 text-[10px] font-semibold">
                        Public Route
                      </Badge>
                    )}
                    <span className="text-[11px] text-slate-400 font-mono hidden sm:inline">{r.file}</span>
                  </div>
                </div>
              ))
            )}
          </div>
        </div>
      )}

      {/* ── Subtab 6: Attestation Report ───────────────────────────────────── */}
      {activeSubtab === 'audit' && (
        <div className="bg-white border border-slate-200/90 rounded-3xl p-6 sm:p-8 shadow-xl shadow-slate-900/5 space-y-6">
          <div className="flex items-center justify-between pb-4 border-b border-slate-100">
            <div>
              <h2 className="text-base font-bold text-slate-900">Executive Attestation Report</h2>
              <p className="text-xs text-slate-500 mt-0.5">
                Formal penetration testing audit verdict under Colakin DeX Security Standard.
              </p>
            </div>
            <div className="flex items-center gap-2">
              <Button
                variant="outline"
                size="sm"
                onClick={() => exportSecurityPdfReport(session)}
                className="h-9 text-xs font-semibold rounded-xl"
              >
                <Download className="w-3.5 h-3.5 mr-1.5 text-dex-blue" />
                PDF Report
              </Button>
              <Button
                variant="outline"
                size="sm"
                onClick={() => exportSecurityWordReport(session)}
                className="h-9 text-xs font-semibold rounded-xl"
              >
                <Download className="w-3.5 h-3.5 mr-1.5 text-indigo-600" />
                Word Report
              </Button>
              <Button
                variant="outline"
                size="sm"
                onClick={() => handleExportReport('html')}
                className="h-9 text-xs font-semibold rounded-xl"
              >
                <Download className="w-3.5 h-3.5 mr-1.5 text-emerald-600" />
                HTML Report
              </Button>
            </div>
          </div>

          <div className="prose prose-slate max-w-none text-xs leading-relaxed">
            <pre className="bg-slate-50 p-6 rounded-2xl border border-slate-200 font-mono text-[11px] overflow-x-auto whitespace-pre-wrap text-slate-700">
              {session.report_markdown || 'Audit report is being compiled by engine...'}
            </pre>
          </div>
        </div>
      )}

      {/* Embedded Live DevOps Terminal */}
      <LiveTerminal
        logs={logs}
        isOpen={isTerminalOpen}
        onToggle={() => setIsTerminalOpen(!isTerminalOpen)}
        onClear={() => setLogs([])}
      />

      {/* Self-Healing AutoFix Modal */}
      <AutoFixModal
        isOpen={isAutoFixModalOpen}
        onClose={() => setIsAutoFixModalOpen(false)}
        vulnId={selectedAutoFixVulnId}
        vulnTitle={selectedAutoFixVuln?.title}
        vulnerability={selectedAutoFixVuln}
        vulnerabilities={allVulns}
        sessionId={sessionId}
        autoTriggerAll={selectedAutoFixVulnId === 'BATCH_ALL'}
        onConfirmFix={handleConfirmAutoFix}
        onConfirmFixAll={handleConfirmAutoFixAll}
        onBackgroundStateChange={setBgAutofixState}
        onDefectRemediated={handleDefectRemediated}
      />
    </div>
  );
};

export default SecurityWorkspaceView;
