import React, { useState, useEffect, useRef } from 'react';
import {
  Wrench,
  CheckCircle2,
  Sparkles,
  Terminal,
  FileCode,
  AlertTriangle,
  Minimize2,
  GitBranch,
  GitPullRequest,
  GitMerge,
  ExternalLink,
  ShieldCheck,
  Server,
  Copy,
  Check,
  ShieldAlert,
} from 'lucide-react';
import {
  Dialog,
  DialogContent,
  DialogHeader,
  DialogTitle,
  DialogDescription,
  DialogFooter,
} from '../ui/dialog';
import { Button } from '../ui/button';
import { Badge } from '../ui/badge';
import { Spinner } from '../ui/spinner';
import { CopyButton } from '../shared/SuitePrimitives';
import { cn } from '@/lib/utils';
import type { AutoFixPullRequestInfo } from '@/services/securityStudioService';
import type { SecurityVulnerability } from '@/types/security';

export interface DefectMeta {
  defect_id?: string;
  test_id?: string;
  vuln_id?: string;
  vulnerability_id?: string;
  suite?: string;
  suite_name?: string;
  title?: string;
  severity?: string;
  category?: string;
  cwe?: string;
  error_message?: string;
  file?: string;
  line?: number;
  line_number?: number;
  suggested_fix?: string;
  recommended_fix?: string;
  reproduction_cmd?: string;
  poc_reproduction?: string;
  affected_files?: string[];
  description?: string;
  impact?: string;
}

export type AutoFixLogCallback = (
  newLogs: string[],
  nextLine?: number,
  modifiedFiles?: string[],
  progressMeta?: {
    phase?: number;
    phaseLabel?: string;
    remediatedCount?: number;
    totalDefects?: number;
    branchName?: string | null;
    commitSha?: string | null;
    deployed?: boolean;
    pr?: AutoFixPullRequestInfo | null;
  }
) => void;

interface AutoFixModalProps {
  isOpen: boolean;
  onClose: () => void;
  vulnId?: string;
  testId?: string; // backwards compatibility
  vulnTitle?: string;
  testTitle?: string; // backwards compatibility
  vulnerability?: DefectMeta | SecurityVulnerability | null;
  defect?: DefectMeta | null; // backwards compatibility
  vulnerabilities?: SecurityVulnerability[];
  sessionId?: string;
  autoTriggerAll?: boolean;
  onConfirmFix?: (vulnId: string, onLogs?: AutoFixLogCallback) => Promise<any>;
  onConfirmFixAll?: (onLogs?: AutoFixLogCallback) => Promise<any>;
  onApplyFix?: (vulnIds?: string[]) => Promise<any>;
  onVerifyFixes?: () => Promise<any>;
  onDefectRemediated?: (vulnId: string) => void;
  onBackgroundStateChange?: (state: { active: boolean; testId: string; phaseLabel: string }) => void;
}

interface SelfHealingPhase {
  id: number;
  name: string;
  shortDesc: string;
}

const PHASES: SelfHealingPhase[] = [
  { id: 1, name: 'Branch Isolation', shortDesc: 'Creating isolated git branch autofix/sec-...' },
  { id: 2, name: 'AST Traversal', shortDesc: 'Traversing codebase AST signatures & locating taint locus' },
  { id: 3, name: 'Patch & Commit', shortDesc: 'Synthesizing verified AST patch & committing to branch' },
  { id: 4, name: 'Branch Deploy', shortDesc: 'Deploying branch & probing endpoint health' },
  { id: 5, name: 'Security Retest', shortDesc: 'Executing real-time security re-verification on branch' },
  { id: 6, name: 'PR, Merge & Main Deploy', shortDesc: 'Merging verified fixes, switching to main & redeploying' },
];

export const AutoFixModal: React.FC<AutoFixModalProps> = ({
  isOpen,
  onClose,
  vulnId,
  testId,
  vulnTitle,
  testTitle,
  vulnerability,
  defect,
  vulnerabilities: _vulnerabilities,
  sessionId: _sessionId,
  autoTriggerAll = false,
  onConfirmFix,
  onConfirmFixAll,
  onApplyFix,
  onVerifyFixes: _onVerifyFixes,
  onDefectRemediated,
  onBackgroundStateChange,
}) => {
  const activeVulnId =
    vulnId ||
    testId ||
    (vulnerability as any)?.vulnerability_id ||
    (vulnerability as any)?.defect_id ||
    (defect as any)?.vulnerability_id ||
    (defect as any)?.test_id ||
    'BATCH_ALL';

  const [activeAction, setActiveAction] = useState<'single' | 'batch' | null>(null);
  const isFixing = activeAction !== null;
  const isSingleFixing = activeAction === 'single';
  const isBatchFixing = activeAction === 'batch';
  const [currentPhase, setCurrentPhase] = useState<number>(0);
  const [fixLogs, setFixLogs] = useState<string[]>([]);
  const [modifiedFiles, setModifiedFiles] = useState<string[]>([]);
  const [synthesizedDiff, setSynthesizedDiff] = useState<string>('');
  const [activeTab, setActiveTab] = useState<'terminal' | 'diff' | 'pr'>('terminal');
  const [isCompleted, setIsCompleted] = useState<boolean>(false);
  const [batchResultStatus, setBatchResultStatus] = useState<
    'success' | 'partial' | 'noop' | 'unfixable_infrastructure' | 'failed' | null
  >(null);
  const [resultSummary, setResultSummary] = useState<string>('');
  const [remediatedProgress, setRemediatedProgress] = useState<{ remediated: number; total: number } | null>(null);

  // Git Branch Isolation, Deployment & PR state
  const [branchName, setBranchName] = useState<string | null>(null);
  const [baseBranch, setBaseBranch] = useState<string>('main');
  const [commitSha, setCommitSha] = useState<string | null>(null);
  const [isDeployed, setIsDeployed] = useState<boolean>(false);
  const [prData, setPrData] = useState<AutoFixPullRequestInfo | null>(null);
  const [copiedPR, setCopiedPR] = useState<boolean>(false);

  const terminalEndRef = useRef<HTMLDivElement>(null);
  const autoTriggeredRef = useRef<boolean>(false);
  const lastVulnIdRef = useRef<string>(activeVulnId);

  useEffect(() => {
    if (terminalEndRef.current) {
      terminalEndRef.current.scrollIntoView({ behavior: 'smooth' });
    }
  }, [fixLogs.length]);

  // Reset state when switching vulnerability while idle
  useEffect(() => {
    if (activeVulnId !== lastVulnIdRef.current && !isFixing) {
      lastVulnIdRef.current = activeVulnId;
      setCurrentPhase(0);
      setFixLogs([]);
      setModifiedFiles([]);
      setSynthesizedDiff('');
      setActiveTab('terminal');
      setIsCompleted(false);
      setBatchResultStatus(null);
      setResultSummary('');
      setBranchName(null);
      setBaseBranch('main');
      setCommitSha(null);
      setIsDeployed(false);
      setPrData(null);
      setCopiedPR(false);
      setRemediatedProgress(null);
      autoTriggeredRef.current = false;
    }
  }, [activeVulnId, isFixing]);

  useEffect(() => {
    if (
      isOpen &&
      (autoTriggerAll || activeVulnId === 'BATCH_ALL') &&
      onConfirmFixAll &&
      !autoTriggeredRef.current &&
      !isFixing
    ) {
      autoTriggeredRef.current = true;
      void handleFixAll();
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [isOpen, autoTriggerAll, activeVulnId]);

  useEffect(() => {
    const phaseName = PHASES.find((p) => p.id === currentPhase)?.name || 'Running';
    onBackgroundStateChange?.({
      active: isFixing,
      testId: activeVulnId,
      phaseLabel: isFixing ? `Phase ${currentPhase}/6: ${phaseName}` : '',
    });
  }, [isFixing, currentPhase, activeVulnId, onBackgroundStateChange]);

  const activeDefect: DefectMeta = (vulnerability as any) || defect || {};
  const targetFile =
    activeDefect?.file ||
    (activeDefect?.affected_files && activeDefect.affected_files[0]) ||
    'main.py';
  const targetLine = activeDefect?.line_number || activeDefect?.line || 1;
  const targetTitle =
    vulnTitle ||
    testTitle ||
    activeDefect?.title ||
    (activeVulnId === 'BATCH_ALL' ? 'Multi-Vulnerability Batch Remediation' : 'Security Vulnerability');
  const targetCwe = activeDefect?.cwe || 'CWE-89';
  const targetSeverity = activeDefect?.severity || 'HIGH';
  const suggestedFix =
    activeDefect?.recommended_fix ||
    activeDefect?.suggested_fix ||
    'Inspect the taint sink locus and synthesize parameterized, sanitizing patch.';
  const errorMsg =
    activeDefect?.description ||
    activeDefect?.error_message ||
    'Security vulnerability detected in application source code.';

  const appendAutofixLines: AutoFixLogCallback = (newLines, _nextLine, mods, progressMeta) => {
    if (progressMeta?.phase && typeof progressMeta.phase === 'number') {
      setCurrentPhase((p) => Math.max(p, progressMeta.phase!));
    }
    if (
      progressMeta?.remediatedCount !== undefined &&
      progressMeta?.totalDefects !== undefined &&
      progressMeta.totalDefects > 0
    ) {
      setRemediatedProgress({
        remediated: progressMeta.remediatedCount,
        total: progressMeta.totalDefects,
      });
    }
    if (progressMeta?.branchName) {
      setBranchName(progressMeta.branchName);
    }
    if (progressMeta?.commitSha) {
      setCommitSha(progressMeta.commitSha);
    }
    if (typeof progressMeta?.deployed === 'boolean') {
      setIsDeployed(progressMeta.deployed);
    }
    if (progressMeta?.pr) {
      setPrData(progressMeta.pr);
    }
    if (Array.isArray(mods) && mods.length > 0) {
      setModifiedFiles((prev) => Array.from(new Set([...prev, ...mods])));
    }
    if (!Array.isArray(newLines) || newLines.length === 0) return;

    setFixLogs((prev) => {
      const existing = new Set(prev.slice(-300));
      const uniqueNew = newLines.filter((l) => !existing.has(l));
      if (uniqueNew.length === 0) return prev;
      for (const l of uniqueNew) {
        if (
          l.includes('[Phase 1/6') ||
          l.includes('[Branch Isolated]') ||
          l.includes('Checked out branch:') ||
          l.includes('Branch:')
        ) {
          setCurrentPhase((p) => Math.max(p, 1));
          const match = l.match(/(?:Checked out branch|Branch):\s*([^\s]+)/i);
          if (match && match[1]) setBranchName(match[1]);
        }
        if (
          l.includes('[Phase 2/6') ||
          l.includes('[AGY-THINKING]') ||
          l.includes('[Analysis]') ||
          l.includes('AST Inspector') ||
          l.includes('taint sink')
        ) {
          setCurrentPhase((p) => Math.max(p, 2));
        }
        if (
          l.includes('[Phase 3/6') ||
          l.includes('[Patch Synthesis]') ||
          l.includes('[Auto-Fix Batch]') ||
          l.includes('Synthesizing') ||
          l.includes('[AGY-TOOL]') ||
          l.includes('write_to_file') ||
          l.includes('replace_file_content') ||
          l.includes('[Branch Committed]')
        ) {
          setCurrentPhase((p) => Math.max(p, 3));
          const commitMatch = l.match(/commit\s+([a-f0-9]{7,40})/i) || l.match(/SHA:\s*([a-f0-9]{7,40})/i);
          if (commitMatch && commitMatch[1]) setCommitSha(commitMatch[1]);
        }
        if (
          l.includes('[Phase 4/6') ||
          l.includes('[Branch Deploy') ||
          l.includes('[Auto-Fix Redeploy]') ||
          l.includes('[Branch Deployed]')
        ) {
          setCurrentPhase((p) => Math.max(p, 4));
          if (l.includes('Deployed') || l.includes('healthy')) setIsDeployed(true);
        }
        if (
          l.includes('[Phase 5/6') ||
          l.includes('[Security Retest') ||
          l.includes('[Regression') ||
          l.includes('pytest') ||
          l.includes('Real-Time Re-Verification') ||
          l.includes('Pass 2')
        ) {
          setCurrentPhase((p) => Math.max(p, 5));
        }
        if (
          l.includes('[Phase 6/6') ||
          l.includes('[Verified') ||
          l.includes('VERIFIED_FIXED') ||
          l.includes('[PR') ||
          l.includes('[Git Merge') ||
          l.includes('[Main Branch Sync') ||
          l.includes('[Final Switch & Deploy') ||
          l.includes('[Live Deployment]') ||
          l.includes('Branch Protection Guardrail') ||
          l.includes('100% PASS')
        ) {
          setCurrentPhase(6);
          if (l.includes('[Final Switch & Deploy]') || l.includes('[Live Deployment]')) setIsDeployed(true);
        }
      }
      const merged = [...prev, ...uniqueNew];
      return merged.length > 1000 ? merged.slice(merged.length - 1000) : merged;
    });
  };

  const handleCopyPR = () => {
    if (prData?.body) {
      navigator.clipboard.writeText(prData.body);
      setCopiedPR(true);
      setTimeout(() => setCopiedPR(false), 2000);
    }
  };

  const handleStartRepair = async () => {
    setActiveAction('single');
    setIsCompleted(false);
    setBatchResultStatus(null);
    setModifiedFiles([]);
    setCurrentPhase(1);
    const getTimestamp = () => new Date().toTimeString().split(' ')[0];

    setFixLogs([
      `[${getTimestamp()}] [AGY CLI] [Phase 1/6: Branch Isolation] Initializing branch isolation for ${activeVulnId}...`,
      `[${getTimestamp()}] [Analysis] Locus: ${targetFile}:${targetLine} (${targetCwe})`,
      `  > ${errorMsg}`,
    ]);

    try {
      let backendRes: any = null;
      if (onConfirmFix) {
        backendRes = await onConfirmFix(activeVulnId, appendAutofixLines);
      } else if (onApplyFix) {
        backendRes = await onApplyFix([activeVulnId]);
      }

      if (Array.isArray(backendRes?.modified_files) && backendRes.modified_files.length > 0) {
        setModifiedFiles(backendRes.modified_files);
      }
      if (backendRes?.logs && Array.isArray(backendRes.logs)) {
        appendAutofixLines(backendRes.logs);
      }

      if (backendRes?.branch_name) setBranchName(backendRes.branch_name);
      if (backendRes?.base_branch) setBaseBranch(backendRes.base_branch);
      if (backendRes?.commit_sha) setCommitSha(backendRes.commit_sha);
      if (typeof backendRes?.deployed === 'boolean') setIsDeployed(backendRes.deployed);
      if (backendRes?.pr) setPrData(backendRes.pr);

      let finalDiff = '';
      if (backendRes?.patch || backendRes?.patch_diff) {
        finalDiff = backendRes.patch || backendRes.patch_diff;
      } else if (Array.isArray(backendRes?.patches) && backendRes.patches.length > 0) {
        finalDiff = backendRes.patches
          .map((p: any) => `--- ${p.file}\n+++ ${p.file}\n${p.diff || ''}`)
          .join('\n\n');
      }
      setSynthesizedDiff(finalDiff);

      const wasApplied = Boolean(backendRes?.applied || (backendRes?.modified_files && backendRes.modified_files.length > 0));
      const rawStatus = String(backendRes?.status || (wasApplied ? 'success' : 'failed')).toLowerCase();
      const isSuccess = rawStatus === 'success';
      const normalizedStatus = (
        ['success', 'partial', 'noop', 'unfixable_infrastructure'].includes(rawStatus)
          ? rawStatus
          : 'failed'
      ) as 'success' | 'partial' | 'noop' | 'unfixable_infrastructure' | 'failed';

      const summary =
        backendRes?.explanation ||
        backendRes?.message ||
        (isSuccess
          ? `Vulnerability ${activeVulnId} remediated and verified.`
          : 'Inspection finished; review workspace diagnostics.');

      setBatchResultStatus(normalizedStatus);
      setResultSummary(summary);
      setCurrentPhase(isSuccess ? 6 : wasApplied ? 5 : 2);

      if (isSuccess) {
        setIsCompleted(true);
        if (backendRes?.pr) setActiveTab('pr');
        onDefectRemediated?.(activeVulnId);
      } else if (wasApplied || normalizedStatus === 'partial') {
        onDefectRemediated?.(activeVulnId);
      }
    } catch (e: any) {
      setBatchResultStatus('failed');
      setResultSummary(e?.message || 'Unknown error');
      appendAutofixLines([`[${getTimestamp()}] [Error] ${e?.message || 'Unknown error'}`]);
    } finally {
      setActiveAction(null);
    }
  };

  const handleFixAll = async () => {
    if (!onConfirmFixAll && !onApplyFix) return;
    setActiveAction('batch');
    setIsCompleted(false);
    setBatchResultStatus(null);
    setModifiedFiles([]);
    setResultSummary('');
    setCurrentPhase(1);
    const getTimestamp = () => new Date().toTimeString().split(' ')[0];

    setFixLogs([
      `[${getTimestamp()}] [AGY CLI] [Phase 1/6: Branch Isolation] Starting autonomous batch remediation in isolated branch...`,
      `[${getTimestamp()}] [Analysis] Aggregating security vulnerability package & dispatching to background worker...`,
    ]);

    try {
      let res: any = null;
      if (onConfirmFixAll) {
        res = await onConfirmFixAll(appendAutofixLines);
      } else if (onApplyFix) {
        res = await onApplyFix();
      }

      if (Array.isArray(res?.modified_files) && res.modified_files.length > 0) {
        setModifiedFiles(res.modified_files);
      }
      const backendLogs = Array.isArray(res?.logs) ? res.logs : [];
      if (backendLogs.length > 0) {
        appendAutofixLines(backendLogs);
      }
      if (res?.branch_name) setBranchName(res.branch_name);
      if (res?.base_branch) setBaseBranch(res.base_branch);
      if (res?.commit_sha) setCommitSha(res.commit_sha);
      if (typeof res?.deployed === 'boolean') setIsDeployed(res.deployed);
      if (res?.pr) setPrData(res.pr);

      let finalDiff = '';
      if (res?.patch || res?.patch_diff) {
        finalDiff = res.patch || res.patch_diff;
      } else if (Array.isArray(res?.patches) && res.patches.length > 0) {
        finalDiff = res.patches
          .map((p: any) => `--- ${p.file}\n+++ ${p.file}\n${p.diff || ''}`)
          .join('\n\n');
      }
      if (finalDiff) setSynthesizedDiff(finalDiff);

      const wasApplied = Boolean(res?.applied || (res?.modified_files && res.modified_files.length > 0));
      const rawStatus = String(res?.status || (wasApplied ? 'success' : 'failed')).toLowerCase();
      const normalizedStatus = (
        ['success', 'partial', 'noop', 'unfixable_infrastructure'].includes(rawStatus)
          ? rawStatus
          : 'failed'
      ) as 'success' | 'partial' | 'noop' | 'unfixable_infrastructure' | 'failed';

      const summary =
        res?.message ||
        res?.explanation ||
        (normalizedStatus === 'success'
          ? `All fixable security vulnerabilities remediated (${res?.remediated_count ?? 0} verified).`
          : normalizedStatus === 'partial'
          ? `Remediated ${res?.remediated_count ?? 0} defect(s); remaining defects preserved in branch for review.`
          : 'Batch auto-fix finished.');

      setBatchResultStatus(normalizedStatus);
      setResultSummary(summary);
      setCurrentPhase(
        normalizedStatus === 'success' || normalizedStatus === 'partial' ? 6 : wasApplied ? 5 : 2
      );

      if (normalizedStatus === 'success' || normalizedStatus === 'partial') {
        setIsCompleted(true);
        if (res?.pr) setActiveTab('pr');
        onDefectRemediated?.(activeVulnId);
      } else if (wasApplied) {
        onDefectRemediated?.(activeVulnId);
      }
    } catch (err: any) {
      setBatchResultStatus('failed');
      setResultSummary(err?.message || 'Batch self-healing error');
      appendAutofixLines([`[${getTimestamp()}] [Error] ${err?.message || 'Unknown error'}`]);
    } finally {
      setActiveAction(null);
    }
  };

  return (
    <Dialog open={isOpen} onOpenChange={(open) => !open && onClose()}>
      <DialogContent className="sm:max-w-2xl p-0 gap-0 overflow-hidden rounded-3xl border-slate-200/90 shadow-2xl">
        <DialogHeader className="shrink-0 p-4 sm:p-6 pb-3.5 border-b border-slate-200/80 bg-white relative text-left">
          <div className="absolute top-0 left-0 right-0 h-[3px] bg-dex-blue" />
          <div className="flex items-start gap-2.5 pr-8 min-w-0">
            <div className="p-2 rounded-xl bg-blue-50 text-dex-blue border border-blue-200 shrink-0">
              <Wrench className="w-4 h-4 sm:w-5 sm:h-5" aria-hidden="true" />
            </div>
            <div className="min-w-0 flex-1">
              <div className="flex flex-wrap items-center gap-1.5">
                <DialogTitle className="text-sm sm:text-base font-bold text-slate-900">
                  AGY CLI Autonomous Security Self-Healing
                </DialogTitle>
                <Badge variant="outline" className="text-[10px] font-bold bg-blue-50 text-blue-700 border-blue-200">
                  Branch Isolation &amp; PR Flow
                </Badge>
                {prData?.html_url && (
                  <a
                    href={prData.html_url}
                    target="_blank"
                    rel="noreferrer"
                    className="text-[10px] font-bold bg-indigo-50 text-indigo-700 hover:text-indigo-900 border border-indigo-200 px-2 py-0.5 rounded-full flex items-center gap-1 transition-colors"
                  >
                    <span>PR #{prData.number || 'GitHub'}</span>
                    <ExternalLink className="w-2.5 h-2.5" />
                  </a>
                )}
              </div>
              <DialogDescription className="mt-1 break-words line-clamp-2">
                <strong className="font-mono text-blue-700 bg-blue-50 px-1.5 py-0.5 rounded border border-blue-200/70">
                  {activeVulnId}
                </strong>{' '}
                <span>({targetTitle})</span>
              </DialogDescription>
            </div>
          </div>
        </DialogHeader>

        <div className="flex-1 min-h-0 p-4 sm:p-6 space-y-3.5 overflow-y-auto overflow-x-hidden min-w-0 max-h-[75vh]">
          {/* Defect Metadata Card */}
          <div className="p-3.5 rounded-2xl bg-slate-50/90 border border-slate-200/90 text-xs text-slate-700 space-y-2">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <span className="font-bold text-slate-900 flex items-center gap-1.5">
                <Sparkles className="w-4 h-4 text-dex-blue" aria-hidden="true" />
                <span>AST Root-Cause Security Remediation &amp; Git Branch Flow</span>
              </span>
              <div className="flex items-center gap-1.5">
                {targetCwe && (
                  <Badge variant="outline" className="text-[10px] font-mono font-bold text-dex-blue bg-white border-blue-200">
                    {targetCwe}
                  </Badge>
                )}
                {targetSeverity && (
                  <Badge
                    className={cn(
                      'text-[9px] font-bold uppercase',
                      targetSeverity === 'CRITICAL'
                        ? 'bg-rose-100 text-rose-700'
                        : targetSeverity === 'HIGH'
                        ? 'bg-orange-100 text-orange-700'
                        : 'bg-amber-100 text-amber-700'
                    )}
                  >
                    {targetSeverity}
                  </Badge>
                )}
                <span className="font-mono text-[11px] text-slate-600 bg-white px-2 py-0.5 rounded-md border border-slate-200 font-semibold">
                  {targetFile}:{targetLine}
                </span>
              </div>
            </div>
            {suggestedFix && (
              <p className="text-[11px] text-slate-600 leading-relaxed">
                <strong className="text-blue-700">Prescription:</strong> {suggestedFix}
              </p>
            )}

            {activeVulnId === 'BATCH_ALL' && remediatedProgress && (
              <div className="flex items-center justify-between px-3 py-1.5 rounded-xl bg-blue-50/80 border border-blue-200/80 text-xs text-blue-900 font-sans">
                <span className="font-semibold flex items-center gap-1.5">
                  <Wrench className="w-3.5 h-3.5 text-blue-600" />
                  <span>Batch Security Remediation Progress:</span>
                </span>
                <span className="font-mono font-bold text-blue-700 bg-white px-2 py-0.5 rounded-md border border-blue-200">
                  {remediatedProgress.remediated} / {remediatedProgress.total} Sinks Remediated
                </span>
              </div>
            )}

            {/* Branch Isolation & Deployment Metadata */}
            {branchName && (
              <div className="flex items-center gap-2 pt-2 border-t border-slate-200/70 font-mono text-[11px] flex-wrap">
                <span className="text-slate-500 font-sans font-semibold">Isolation Branch:</span>
                <span className="px-2 py-0.5 rounded bg-indigo-50 text-indigo-700 font-bold border border-indigo-200 flex items-center gap-1">
                  <GitBranch className="w-3 h-3 text-indigo-600" aria-hidden="true" />
                  <span>{branchName}</span>
                </span>
                <span className="text-slate-400 font-bold">&rarr;</span>
                <span className="px-2 py-0.5 rounded bg-slate-100 text-slate-700 font-semibold border border-slate-200">
                  {baseBranch}
                </span>

                {commitSha && (
                  <span className="px-2 py-0.5 rounded bg-slate-100 text-slate-600 border border-slate-200 font-mono text-[10px]">
                    SHA: {commitSha.slice(0, 7)}
                  </span>
                )}

                {isDeployed && (
                  <span className="ml-auto px-2 py-0.5 rounded-full bg-emerald-50 text-emerald-700 font-bold border border-emerald-200 flex items-center gap-1">
                    <Server className="w-3 h-3 text-emerald-600" aria-hidden="true" />
                    <span>Branch Deployed</span>
                  </span>
                )}
              </div>
            )}
          </div>

          {/* 6-Col Phase Stepper */}
          <div className="grid grid-cols-3 sm:grid-cols-6 gap-1.5">
            {PHASES.map((p) => {
              const isActive = currentPhase === p.id && isFixing;
              const isPast =
                currentPhase > p.id ||
                (p.id === 6 && (isCompleted || batchResultStatus === 'success' || batchResultStatus === 'partial'));

              return (
                <div
                  key={p.id}
                  title={`${p.name}: ${p.shortDesc}`}
                  className={cn(
                    'p-2 rounded-xl border text-center transition-all',
                    isPast
                      ? 'bg-emerald-50 border-emerald-300 text-emerald-800 font-medium'
                      : isActive
                      ? 'bg-blue-50 border-blue-300 text-blue-800 ring-2 ring-blue-400/20 font-semibold'
                      : 'bg-slate-50 border-slate-200/80 text-slate-400'
                  )}
                >
                  <div className="flex items-center justify-center mb-1 h-4">
                    {isPast ? (
                      <CheckCircle2 className="w-3.5 h-3.5 text-emerald-600" aria-hidden="true" />
                    ) : isActive ? (
                      <Spinner size={14} thickness={2} tone="primary" decorative />
                    ) : (
                      <span className="text-[10px] font-mono font-bold text-slate-400">{p.id}</span>
                    )}
                  </div>
                  <div className="text-[10px] font-bold truncate">{p.name}</div>
                </div>
              );
            })}
          </div>

          {/* Tab Navigation: Terminal vs Diff vs Pull Request */}
          <div className="flex items-center justify-between border-b border-slate-200">
            <div className="flex items-center gap-3">
              <button
                type="button"
                onClick={() => setActiveTab('terminal')}
                className={cn(
                  'pb-2 px-1 text-xs font-bold border-b-2 transition-all flex items-center gap-1.5 cursor-pointer',
                  activeTab === 'terminal'
                    ? 'border-dex-blue text-dex-blue'
                    : 'border-transparent text-slate-500 hover:text-slate-800'
                )}
              >
                <Terminal className="w-3.5 h-3.5" aria-hidden="true" />
                <span>Live AGY Logs ({fixLogs.length})</span>
              </button>

              <button
                type="button"
                onClick={() => setActiveTab('diff')}
                disabled={!synthesizedDiff && !isCompleted}
                className={cn(
                  'pb-2 px-1 text-xs font-bold border-b-2 transition-all flex items-center gap-1.5 cursor-pointer disabled:opacity-40 disabled:cursor-not-allowed',
                  activeTab === 'diff'
                    ? 'border-dex-blue text-dex-blue'
                    : 'border-transparent text-slate-500 hover:text-slate-800'
                )}
              >
                <FileCode className="w-3.5 h-3.5 text-emerald-600" aria-hidden="true" />
                <span>Patch Diff</span>
              </button>

              <button
                type="button"
                onClick={() => setActiveTab('pr')}
                disabled={!prData && !isCompleted}
                className={cn(
                  'pb-2 px-1 text-xs font-bold border-b-2 transition-all flex items-center gap-1.5 cursor-pointer disabled:opacity-40 disabled:cursor-not-allowed',
                  activeTab === 'pr'
                    ? 'border-dex-blue text-dex-blue'
                    : 'border-transparent text-slate-500 hover:text-slate-800'
                )}
              >
                <GitPullRequest className="w-3.5 h-3.5 text-indigo-600" aria-hidden="true" />
                <span>Pull Request</span>
                {prData && (
                  <span
                    className={cn(
                      'px-1.5 py-0.2 rounded-full text-[10px] font-mono font-bold border',
                      prData.merged
                        ? 'bg-emerald-100 text-emerald-800 border-emerald-200'
                        : 'bg-amber-100 text-amber-800 border-amber-200'
                    )}
                  >
                    {prData.merged ? 'Merged' : 'Pending'}
                  </span>
                )}
              </button>
            </div>

            <div className="flex items-center gap-2 mb-1">
              {activeTab === 'diff' && synthesizedDiff && (
                <CopyButton value={synthesizedDiff} label="Copy Diff" />
              )}
              {activeTab === 'pr' && prData?.body && (
                <button
                  type="button"
                  onClick={handleCopyPR}
                  className="text-[11px] font-medium text-slate-600 hover:text-blue-700 flex items-center gap-1 cursor-pointer transition-colors"
                >
                  {copiedPR ? <Check className="w-3.5 h-3.5 text-emerald-600" /> : <Copy className="w-3.5 h-3.5" />}
                  <span>{copiedPR ? 'Copied' : 'Copy PR Content'}</span>
                </button>
              )}
            </div>
          </div>

          {/* View Tab 1: Terminal stream of repair */}
          {activeTab === 'terminal' && (
            <div className="p-3.5 rounded-2xl bg-[#f8fafc] text-slate-800 font-mono text-[11px] max-h-56 overflow-y-auto space-y-1 border border-slate-200/90 shadow-inner">
              {fixLogs.length === 0 ? (
                <div className="text-slate-400 py-6 text-center">
                  Standby. Click &ldquo;Apply Surgical Auto-Fix&rdquo; below to start isolated repair.
                </div>
              ) : (
                fixLogs.map((l, idx) => {
                  const isVerified = l.includes('VERIFIED') || l.includes('100% PASS');
                  const isErr = l.includes('Error') || l.includes('FAIL');
                  const isBranch = l.includes('[Branch') || l.includes('[Git Merge') || l.includes('[GitHub PR');
                  const isPR = l.includes('[PR Merged') || l.includes('[PR Synthesized');
                  const isTool = l.includes('[AGY-TOOL]');
                  const isThinking = l.includes('[AGY-THINKING]');

                  return (
                    <div
                      key={idx}
                      className={cn(
                        'px-2 py-0.5 rounded break-words',
                        isVerified
                          ? 'bg-emerald-100/80 text-emerald-950 font-bold'
                          : isErr
                          ? 'bg-rose-50 text-rose-900 font-bold'
                          : isPR
                          ? 'bg-indigo-100 text-indigo-950 font-semibold'
                          : isBranch
                          ? 'bg-indigo-50/80 text-indigo-900'
                          : isTool
                          ? 'bg-blue-50 text-blue-950 font-mono'
                          : isThinking
                          ? 'text-slate-500 italic'
                          : 'text-slate-700'
                      )}
                    >
                      {l}
                    </div>
                  );
                })
              )}
              <div ref={terminalEndRef} />
            </div>
          )}

          {/* View Tab 2: Unified Diff Viewer */}
          {activeTab === 'diff' && (
            <div className="space-y-2">
              {modifiedFiles.length > 0 && (
                <div className="flex flex-wrap items-center gap-1.5 px-1">
                  <span className="text-[10px] font-bold uppercase tracking-wider text-slate-400">
                    Patched Files ({modifiedFiles.length}):
                  </span>
                  {modifiedFiles.map((f) => (
                    <span
                      key={f}
                      className="inline-flex items-center gap-1 px-2 py-0.5 rounded-md bg-emerald-50 border border-emerald-200 text-emerald-800 text-[10px] font-mono font-semibold"
                    >
                      <FileCode className="w-3 h-3 text-emerald-600 shrink-0" aria-hidden="true" />
                      <span>{f}</span>
                    </span>
                  ))}
                </div>
              )}
              <div className="p-3.5 rounded-2xl bg-[#090D16] text-emerald-400 font-mono text-[11px] max-h-56 overflow-auto border border-slate-800 shadow-inner">
                {synthesizedDiff ? (
                  <pre className="whitespace-pre-wrap break-words">{synthesizedDiff}</pre>
                ) : (
                  <div className="text-slate-400 py-6 text-center">Diff will appear once synthesized.</div>
                )}
              </div>
            </div>
          )}

          {/* View Tab 3: Pull Request & Merge Report */}
          {activeTab === 'pr' && (
            <div className="p-3.5 rounded-2xl bg-[#f8fafc] text-slate-800 text-xs max-h-60 overflow-y-auto border border-slate-200/90 shadow-inner space-y-3">
              {prData ? (
                <div className="space-y-3">
                  {/* Branch Flow & Status Header */}
                  <div className="p-3 bg-white rounded-xl border border-slate-200 shadow-xs space-y-2">
                    <div className="flex items-center justify-between flex-wrap gap-2">
                      <div className="flex items-center gap-1.5 font-mono text-xs">
                        <span className="px-2 py-0.5 rounded bg-indigo-50 text-indigo-700 font-bold border border-indigo-200 flex items-center gap-1">
                          <GitBranch className="w-3 h-3" />
                          <span>{prData.head || branchName || 'autofix/sec-...'}</span>
                        </span>
                        <span className="text-slate-400 font-bold">&rarr;</span>
                        <span className="px-2 py-0.5 rounded bg-slate-100 text-slate-700 font-bold border border-slate-200">
                          {prData.base || baseBranch || 'main'}
                        </span>
                      </div>

                      <div className="flex items-center gap-2">
                        {prData.merged ? (
                          <span className="px-2.5 py-1 rounded-full text-[10px] font-bold bg-emerald-100 text-emerald-800 border border-emerald-300 flex items-center gap-1">
                            <GitMerge className="w-3 h-3 text-emerald-700" />
                            <span>MERGED TO MAIN</span>
                          </span>
                        ) : (
                          <span className="px-2.5 py-1 rounded-full text-[10px] font-bold bg-amber-100 text-amber-800 border border-amber-300 flex items-center gap-1">
                            <ShieldCheck className="w-3 h-3 text-amber-700" />
                            <span>GUARDRAIL RETAINED</span>
                          </span>
                        )}

                        {isDeployed && (
                          <span className="px-2 py-1 rounded-full text-[10px] font-bold bg-blue-50 text-blue-700 border border-blue-200 flex items-center gap-1">
                            <Server className="w-3 h-3" />
                            <span>DEPLOYED</span>
                          </span>
                        )}
                      </div>
                    </div>

                    {prData.html_url && (
                      <div className="pt-2 flex items-center justify-between border-t border-slate-100 text-[11px]">
                        <span className="text-slate-600 font-medium">GitHub PR #{prData.number || ''}</span>
                        <a
                          href={prData.html_url}
                          target="_blank"
                          rel="noreferrer"
                          className="text-blue-600 hover:text-blue-800 font-bold flex items-center gap-1"
                        >
                          <span>Open on GitHub</span>
                          <ExternalLink className="w-3 h-3" />
                        </a>
                      </div>
                    )}
                  </div>

                  {/* PR Title & Commit SHA */}
                  <div className="p-3 bg-white rounded-xl border border-slate-200 space-y-1">
                    <span className="text-[10px] font-bold text-slate-400 uppercase tracking-wider block">PR Title</span>
                    <h4 className="font-bold text-slate-900 text-xs leading-snug">{prData.title}</h4>
                    {prData.merge_commit_sha && (
                      <span className="text-[11px] text-slate-500 font-mono block">
                        Commit SHA: <strong className="text-slate-700">{prData.merge_commit_sha}</strong>
                      </span>
                    )}
                  </div>

                  {/* PR Markdown Body Preview */}
                  <div className="p-3 bg-white rounded-xl border border-slate-200 space-y-1.5 font-mono text-[11px]">
                    <span className="text-[10px] font-bold text-slate-400 uppercase tracking-wider block font-sans">
                      PR Description &amp; Verification Proof
                    </span>
                    <pre className="whitespace-pre-wrap font-mono text-[11px] text-slate-700 bg-slate-50 p-2.5 rounded-lg border border-slate-200/80 leading-relaxed max-h-48 overflow-y-auto">
                      {prData.body}
                    </pre>
                  </div>
                </div>
              ) : (
                <div className="text-slate-400 py-6 text-center space-y-2">
                  <GitPullRequest className="w-6 h-6 mx-auto opacity-40 text-slate-400" />
                  <p>Pull Request will be generated autonomously upon 100% verified security re-test passing.</p>
                </div>
              )}
            </div>
          )}

          {/* Outcome Alert Banner */}
          {(isCompleted || batchResultStatus) && (
            <div
              className={cn(
                'p-3.5 rounded-2xl border text-xs flex items-start gap-2.5',
                batchResultStatus === 'success' || prData?.merged
                  ? 'bg-emerald-50 border-emerald-200 text-emerald-900'
                  : batchResultStatus === 'partial' || (isCompleted && !prData?.merged)
                  ? 'bg-amber-50 border-amber-200 text-amber-900'
                  : 'bg-slate-50 border-slate-200 text-slate-800'
              )}
            >
              {batchResultStatus === 'success' || prData?.merged ? (
                <CheckCircle2 className="w-4 h-4 text-emerald-600 shrink-0 mt-0.5" />
              ) : (
                <AlertTriangle className="w-4 h-4 text-amber-600 shrink-0 mt-0.5" />
              )}
              <div className="min-w-0">
                <strong className="block font-bold">
                  {batchResultStatus === 'success' || prData?.merged
                    ? prData?.merged
                      ? 'Security Remediation Verified & Merged to Main'
                      : 'Security Remediation Verified'
                    : batchResultStatus === 'partial' || (isCompleted && !prData?.merged)
                    ? 'Partial Remediation Applied (Branch Retained for Review)'
                    : 'Auto-Fix Inspection Complete'}
                </strong>
                <span className="leading-relaxed">{resultSummary}</span>
              </div>
            </div>
          )}
        </div>

        <DialogFooter className="shrink-0 px-4 sm:px-6 py-3 sm:py-4 border-t border-slate-200/80 bg-white flex flex-col-reverse sm:flex-row items-stretch sm:items-center justify-between gap-2 pb-[max(0.875rem,env(safe-area-inset-bottom,0px))]">
          <Button
            type="button"
            variant="outline"
            onClick={onClose}
            className="h-10 px-4 rounded-xl font-bold text-xs gap-1.5"
          >
            {isFixing && <Minimize2 className="w-3.5 h-3.5" aria-hidden="true" />}
            <span>{isFixing ? 'Continue in Background' : isCompleted ? 'Done' : 'Close'}</span>
          </Button>

          {!isCompleted ? (
            <div className="flex flex-col sm:flex-row items-stretch sm:items-center gap-2">
              {onConfirmFixAll && (
                <Button
                  type="button"
                  onClick={handleFixAll}
                  disabled={isFixing}
                  className="h-10 px-4 rounded-xl font-bold text-xs bg-emerald-600 hover:bg-emerald-700 text-white gap-1.5"
                >
                  {isBatchFixing ? (
                    <Spinner size={14} thickness={2} tone="light" decorative />
                  ) : (
                    <Sparkles className="w-3.5 h-3.5" aria-hidden="true" />
                  )}
                  <span>{isBatchFixing ? 'Remediating All in Branch...' : 'Fix All (1-Click)'}</span>
                </Button>
              )}
              {activeVulnId !== 'BATCH_ALL' && (
                <Button
                  type="button"
                  onClick={handleStartRepair}
                  disabled={isFixing}
                  className="h-10 px-4 rounded-xl font-bold text-xs gap-1.5 bg-dex-blue hover:bg-dex-blue-hover text-white"
                >
                  {isSingleFixing ? (
                    <Spinner size={14} thickness={2} tone="light" decorative />
                  ) : (
                    <Wrench className="w-3.5 h-3.5" aria-hidden="true" />
                  )}
                  <span>{isSingleFixing ? 'Remediating in Branch...' : 'Apply Surgical Auto-Fix'}</span>
                </Button>
              )}
            </div>
          ) : prData?.merged ? (
            <Badge variant="outline" className="py-2 px-3.5 text-xs font-bold rounded-xl justify-center gap-1.5 bg-emerald-50 text-emerald-800 border-emerald-300">
              <CheckCircle2 className="w-4 h-4 text-emerald-600" aria-hidden="true" />
              <span>Verified &amp; Merged to Main</span>
            </Badge>
          ) : (
            <Badge variant="outline" className="py-2 px-3.5 text-xs font-bold rounded-xl justify-center gap-1.5 bg-amber-50 text-amber-800 border-amber-300">
              <ShieldCheck className="w-4 h-4 text-amber-700" aria-hidden="true" />
              <span>Branch Retained for Review</span>
            </Badge>
          )}
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
};

export default AutoFixModal;
