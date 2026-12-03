import React, { useState, useEffect, useCallback } from 'react';
import {
  FolderGit2,
  UploadCloud,
  FileCode2,
  CheckCircle2,
  AlertTriangle,
  Lock,
  ArrowRight,
  Search,
  Sliders,
  DollarSign,
  ShieldAlert,
  ShieldCheck,
  Loader2,
  ExternalLink,
  ChevronRight,
  Sparkles,
  Zap,
  Globe,
  Database,
  Terminal,
  X,
  FileArchive,
  RefreshCw,
  SlidersHorizontal,
} from 'lucide-react';
import {
  fetchDexProjects,
  createDexProjectSession,
  uploadZipSession,
  createGitSession,
  createOptimisticSecurityDraft,
} from '../services/securityStudioService';
import { Button } from './ui/button';
import { Input } from './ui/input';
import { Badge } from './ui/badge';
import { Card, CardContent } from './ui/card';
import { useToast } from '../context/ToastContext';
import { cn } from '@/lib/utils';
import type { SecuritySession } from '../types/security';

export const MAX_ZIP_SIZE = 20 * 1024 * 1024; // 20 MB

export interface CodeIngestionProps {
  onSessionCreated?: (sessionId: string) => void;
  onOptimisticSessionStart?: (
    draft: SecuritySession,
    createPromise: Promise<{ session_id: string; app_url?: string }>,
    options?: { autoRun?: boolean }
  ) => void;
}

const AUDIT_VECTORS = [
  { id: 'sqli', name: 'SQL Injection (AST & Taint)', desc: 'AST tainted queries & blind SQLi probes', icon: Database },
  { id: 'xss', name: 'Cross-Site Scripting (XSS)', desc: 'DOM, Stored, and Reflected sink exploits', icon: FileCode2 },
  { id: 'auth', name: 'Broken Authentication & JWT', desc: 'Token signature tampering & brute force', icon: Lock },
  { id: 'idor', name: 'BOLA / IDOR Authorization', desc: 'Horizontal privilege escalation on UUIDs', icon: ShieldAlert },
  { id: 'ssrf', name: 'SSRF & Request Forgery', desc: 'Internal subnet probing & cloud metadata', icon: Globe },
  { id: 'crypto', name: 'Sensitive Data & Secrets', desc: 'Hardcoded keys, entropy scan, plaintext PII', icon: Zap },
];

export const CodeIngestion: React.FC<CodeIngestionProps> = ({
  onSessionCreated,
  onOptimisticSessionStart,
}) => {
  const { showToast } = useToast();
  const [sourceType, setSourceType] = useState<'dex' | 'zip' | 'git'>('dex');

  // DeX Projects State
  const [projects, setProjects] = useState<any[]>([]);
  const [loadingProjects, setLoadingProjects] = useState(false);
  const [projectSearch, setProjectSearch] = useState('');
  const [selectedProjectId, setSelectedProjectId] = useState<number | null>(null);

  // ZIP State
  const [selectedFile, setSelectedFile] = useState<File | null>(null);
  const [isDragging, setIsDragging] = useState(false);

  // Git State
  const [repoUrl, setRepoUrl] = useState('');
  const [branch, setBranch] = useState('main');
  const [gitToken, setGitToken] = useState('');

  // Configuration State
  const [appUrl, setAppUrl] = useState('http://localhost:5173');
  const [backendUrl, setBackendUrl] = useState('http://localhost:8000');
  const [scanMode, setScanMode] = useState<'quick' | 'deep' | 'strict'>('quick');
  const [maxBudget, setMaxBudget] = useState<number>(5.0);
  const [submitting, setSubmitting] = useState(false);
  const [selectedVectors, setSelectedVectors] = useState<string[]>(['sqli', 'xss', 'auth', 'idor', 'ssrf', 'crypto']);

  useEffect(() => {
    if (sourceType === 'dex') {
      loadProjects();
    }
  }, [sourceType]);

  const loadProjects = async () => {
    setLoadingProjects(true);
    try {
      const data = await fetchDexProjects(projectSearch);
      setProjects(data || []);
      const firstCompleted = data?.find((p: any) => p.is_build_completed);
      if (firstCompleted && !selectedProjectId) {
        setSelectedProjectId(firstCompleted.id);
        if (firstCompleted.app_url) setAppUrl(firstCompleted.app_url);
        if (firstCompleted.backend_url) setBackendUrl(firstCompleted.backend_url);
      }
    } catch (err: any) {
      showToast({ title: 'Failed to load projects', description: err.message, tone: 'error' });
    } finally {
      setLoadingProjects(false);
    }
  };

  const handleSelectProject = (p: any) => {
    if (!p.is_build_completed) {
      showToast({
        title: 'Project Build Incomplete',
        description: 'Only build-completed and deployed DeX projects can undergo security pentesting.',
        tone: 'warning',
      });
      return;
    }
    setSelectedProjectId(p.id);
    if (p.app_url) setAppUrl(p.app_url);
    if (p.backend_url) setBackendUrl(p.backend_url);
  };

  const handleFileDrop = (e: React.DragEvent) => {
    e.preventDefault();
    setIsDragging(false);
    if (e.dataTransfer.files && e.dataTransfer.files.length > 0) {
      const f = e.dataTransfer.files[0];
      if (!f.name.endsWith('.zip')) {
        showToast({ title: 'Invalid File', description: 'Please select a .zip archive of the codebase.', tone: 'error' });
        return;
      }
      if (f.size > MAX_ZIP_SIZE) {
        showToast({ title: 'Archive Too Large', description: 'Maximum allowed zip upload size is 20MB.', tone: 'error' });
        return;
      }
      setSelectedFile(f);
    }
  };

  const handleFileSelect = (e: React.ChangeEvent<HTMLInputElement>) => {
    if (e.target.files && e.target.files.length > 0) {
      const f = e.target.files[0];
      if (!f.name.endsWith('.zip')) {
        showToast({ title: 'Invalid File', description: 'Please select a .zip archive of the codebase.', tone: 'error' });
        return;
      }
      if (f.size > MAX_ZIP_SIZE) {
        showToast({ title: 'Archive Too Large', description: 'Maximum allowed zip upload size is 20MB.', tone: 'error' });
        return;
      }
      setSelectedFile(f);
    }
  };

  const toggleVector = (id: string) => {
    setSelectedVectors((prev) =>
      prev.includes(id) ? prev.filter((v) => v !== id) : [...prev, id]
    );
  };

  const handleLaunchPipeline = async (autoRun: boolean = true) => {
    setSubmitting(true);
    let projectName = 'Autonomous Target';

    if (sourceType === 'dex') {
      const p = projects.find((x) => x.id === selectedProjectId);
      if (p) projectName = p.name || `Project #${p.id}`;
    } else if (sourceType === 'zip') {
      projectName = selectedFile?.name ? selectedFile.name.replace(/\.zip$/i, '') : 'ZIP Archive Target';
    } else if (sourceType === 'git') {
      const match = repoUrl.match(/\/([^/]+?)(?:\.git)?$/);
      projectName = match ? match[1] : 'GitHub Target';
    }

    const draft = createOptimisticSecurityDraft({
      project_name: projectName,
      source_type: sourceType === 'dex' ? 'dex_project' : sourceType,
      app_url: appUrl,
      backend_url: backendUrl,
      scan_mode: scanMode,
    });

    let createPromise: Promise<{ session_id: string; app_url?: string }>;

    try {
      if (sourceType === 'dex') {
        if (!selectedProjectId) {
          throw new Error('Please select a build-completed DeX project from the list.');
        }
        createPromise = createDexProjectSession({
          project_id: selectedProjectId,
          app_url: appUrl,
          backend_url: backendUrl,
          scan_mode: scanMode,
          max_budget: maxBudget,
        });
      } else if (sourceType === 'zip') {
        if (!selectedFile) {
          throw new Error('Please select a .zip source code archive to upload.');
        }
        const fd = new FormData();
        fd.append('file', selectedFile);
        fd.append('app_url', appUrl);
        fd.append('backend_url', backendUrl);
        fd.append('scan_mode', scanMode);
        createPromise = uploadZipSession(fd);
      } else {
        const cleanRepo = repoUrl.trim().replace(/\|+$/, '').trim();
        if (!cleanRepo || !cleanRepo.startsWith('https://')) {
          throw new Error('Please enter a valid https:// GitHub repository URL.');
        }
        createPromise = createGitSession({
          repo_url: cleanRepo,
          branch: branch.trim() || 'main',
          github_token: gitToken.trim() || undefined,
          app_url: appUrl,
          backend_url: backendUrl,
          scan_mode: scanMode,
          max_budget: maxBudget,
        });
      }

      if (onOptimisticSessionStart) {
        onOptimisticSessionStart(draft, createPromise, { autoRun });
      } else {
        const res = await createPromise;
        if (res && res.session_id) {
          showToast({
            title: 'Security Session Provisioned',
            description: `${projectName} ready for autonomous pentest.`,
            tone: 'success',
          });
          onSessionCreated?.(res.session_id);
        }
      }
    } catch (err: any) {
      showToast({ title: 'Launch Failed', description: err.message, tone: 'error' });
    } finally {
      setSubmitting(false);
    }
  };

  const filteredProjects = projects.filter((p) =>
    !projectSearch ||
    p.name?.toLowerCase().includes(projectSearch.toLowerCase()) ||
    String(p.id).includes(projectSearch)
  );

  return (
    <div className="max-w-[1440px] mx-auto p-4 sm:p-6 lg:p-8 space-y-8 animate-fade-in">
      {/* Hero Header */}
      <div className="text-center max-w-3xl mx-auto space-y-2.5">
        <div className="inline-flex items-center gap-2 px-3 py-1 rounded-full bg-blue-50 border border-blue-200/80 text-dex-blue text-xs font-bold tracking-wide shadow-2xs">
          <ShieldCheck className="w-3.5 h-3.5" />
          <span>Autonomous Quality Engineering &bull; Tier 4 Security Studio</span>
        </div>
        <h1 className="text-3xl sm:text-4xl font-black text-slate-900 tracking-tight">
          Ingest Target for Autonomous Security Audit
        </h1>
        <p className="text-xs sm:text-sm text-slate-500 font-medium max-w-2xl mx-auto">
          Audit whole-project source codebases from your DeX ecosystem, uploaded ZIP archives, or GitHub repositories for automated AST vulnerability pentesting and surgical self-healing remediation.
        </p>
      </div>

      {/* Ingestion Source Tabs */}
      <div className="flex justify-center">
        <div className="inline-flex p-1 bg-slate-100/90 rounded-2xl border border-slate-200/80 shadow-inner gap-1">
          <button
            type="button"
            onClick={() => setSourceType('dex')}
            className={cn(
              'flex items-center gap-2 px-4 sm:px-6 py-2.5 rounded-xl text-xs font-bold transition-all cursor-pointer touch-target',
              sourceType === 'dex'
                ? 'bg-white text-dex-blue shadow-xs border border-slate-200/80'
                : 'text-slate-600 hover:text-slate-900 hover:bg-white/50'
            )}
          >
            <FileCode2 className="w-4 h-4 text-dex-blue" />
            <span>DeX Ecosystem Projects</span>
          </button>
          <button
            type="button"
            onClick={() => setSourceType('zip')}
            className={cn(
              'flex items-center gap-2 px-4 sm:px-6 py-2.5 rounded-xl text-xs font-bold transition-all cursor-pointer touch-target',
              sourceType === 'zip'
                ? 'bg-white text-dex-blue shadow-xs border border-slate-200/80'
                : 'text-slate-600 hover:text-slate-900 hover:bg-white/50'
            )}
          >
            <UploadCloud className="w-4 h-4 text-indigo-600" />
            <span>Upload ZIP Archive</span>
          </button>
          <button
            type="button"
            onClick={() => setSourceType('git')}
            className={cn(
              'flex items-center gap-2 px-4 sm:px-6 py-2.5 rounded-xl text-xs font-bold transition-all cursor-pointer touch-target',
              sourceType === 'git'
                ? 'bg-white text-dex-blue shadow-xs border border-slate-200/80'
                : 'text-slate-600 hover:text-slate-900 hover:bg-white/50'
            )}
          >
            <FolderGit2 className="w-4 h-4 text-emerald-600" />
            <span>Clone GitHub Repository</span>
          </button>
        </div>
      </div>

      {/* Main Grid: Left 2 Cols (Source) + Right 1 Col (Config & Launch) */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 lg:gap-8 items-start">
        {/* Left Column (8 cols): Source Ingestion Form */}
        <div className="lg:col-span-7 xl:col-span-8 bg-white border border-slate-200/90 rounded-3xl shadow-xl shadow-slate-900/5 p-6 sm:p-8 space-y-6">
          {sourceType === 'dex' && (
            <div className="space-y-4">
              <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 pb-2 border-b border-slate-100">
                <div>
                  <h2 className="text-base font-bold text-slate-900 flex items-center gap-2">
                    <FileCode2 className="w-4 h-4 text-dex-blue" />
                    Select DeX Deployed Application
                  </h2>
                  <p className="text-xs text-slate-500 mt-0.5">
                    Choose from built and deployed applications in your active DeX environment.
                  </p>
                </div>
                <div className="flex items-center gap-2">
                  <div className="relative w-full sm:w-56">
                    <Search className="w-3.5 h-3.5 text-slate-400 absolute left-3 top-3" />
                    <Input
                      type="text"
                      placeholder="Search projects..."
                      value={projectSearch}
                      onChange={(e) => setProjectSearch(e.target.value)}
                      className="pl-8 text-xs h-9 bg-slate-50/80 rounded-xl"
                    />
                  </div>
                  <Button
                    variant="outline"
                    size="sm"
                    onClick={loadProjects}
                    disabled={loadingProjects}
                    className="h-9 px-2.5 rounded-xl text-slate-600"
                  >
                    <RefreshCw className={cn('w-3.5 h-3.5', loadingProjects && 'animate-spin')} />
                  </Button>
                </div>
              </div>

              {loadingProjects ? (
                <div className="py-16 text-center text-slate-400">
                  <Loader2 className="w-8 h-8 animate-spin mx-auto mb-2 text-dex-blue" />
                  <p className="text-xs font-semibold">Discovering DeX workspace projects...</p>
                </div>
              ) : filteredProjects.length === 0 ? (
                <div className="py-16 text-center border-2 border-dashed border-slate-200 rounded-2xl bg-slate-50/50">
                  <FileCode2 className="w-10 h-10 text-slate-300 mx-auto mb-2" />
                  <p className="text-sm font-bold text-slate-700">No matching projects found</p>
                  <p className="text-xs text-slate-400 mt-1 max-w-sm mx-auto">
                    No deployed projects found. Upload a ZIP archive or clone a GitHub repo instead.
                  </p>
                </div>
              ) : (
                <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 max-h-[460px] overflow-y-auto pr-1">
                  {filteredProjects.map((p) => {
                    const isSelected = selectedProjectId === p.id;
                    const isCompleted = p.is_build_completed;

                    return (
                      <div
                        key={p.id}
                        onClick={() => handleSelectProject(p)}
                        className={cn(
                          'p-4 rounded-2xl border text-left transition-all cursor-pointer relative group flex flex-col justify-between',
                          isSelected
                            ? 'bg-blue-50/60 border-dex-blue ring-2 ring-blue-500/20 shadow-xs'
                            : 'bg-white hover:bg-slate-50/80 border-slate-200/90 shadow-2xs',
                          !isCompleted && 'opacity-60 cursor-not-allowed'
                        )}
                      >
                        <div className="space-y-1.5">
                          <div className="flex items-start justify-between gap-2">
                            <span className="font-extrabold text-sm text-slate-900 group-hover:text-dex-blue transition-colors line-clamp-1">
                              {p.name || `Project #${p.id}`}
                            </span>
                            <Badge
                              className={cn(
                                'text-[9px] px-2 py-0.5 font-bold uppercase tracking-wider shrink-0',
                                isCompleted
                                  ? 'bg-emerald-50 text-emerald-700 border-emerald-200'
                                  : 'bg-amber-50 text-amber-700 border-amber-200'
                              )}
                            >
                              {isCompleted ? 'Built & Live' : 'Build Pending'}
                            </Badge>
                          </div>
                          <p className="text-[11px] text-slate-500 line-clamp-2 leading-relaxed">
                            {p.description || 'Full-stack application engineered via Colakin DeX.'}
                          </p>
                        </div>

                        <div className="mt-3 pt-2.5 border-t border-slate-100 flex items-center justify-between text-[11px] font-mono text-slate-400">
                          <span className="text-slate-600 font-sans font-semibold">ID: #{p.id}</span>
                          <span className="text-dex-blue font-semibold">{p.app_url || 'Port: 5173'}</span>
                        </div>
                      </div>
                    );
                  })}
                </div>
              )}
            </div>
          )}

          {sourceType === 'zip' && (
            <div className="space-y-4">
              <div>
                <h2 className="text-base font-bold text-slate-900 flex items-center gap-2">
                  <UploadCloud className="w-4 h-4 text-indigo-600" />
                  Upload Source Code Archive (.zip)
                </h2>
                <p className="text-xs text-slate-500 mt-0.5">
                  Drop a zipped codebase package (FastAPI, Flask, Express, Django, React, Vue, Next.js).
                </p>
              </div>

              <div
                onDragOver={(e) => { e.preventDefault(); setIsDragging(true); }}
                onDragLeave={() => setIsDragging(false)}
                onDrop={handleFileDrop}
                className={cn(
                  'border-2 border-dashed rounded-3xl p-8 sm:p-12 text-center transition-all duration-200 flex flex-col items-center justify-center',
                  isDragging
                    ? 'border-dex-blue bg-blue-50/50 scale-[0.99]'
                    : 'border-slate-300 bg-slate-50/50 hover:bg-slate-50'
                )}
              >
                <div className="w-14 h-14 rounded-2xl bg-indigo-50 border border-indigo-100 text-indigo-600 flex items-center justify-center mb-4 shadow-sm">
                  <UploadCloud className="w-7 h-7" />
                </div>
                <h3 className="text-sm font-bold text-slate-800">
                  Drag and drop your project ZIP file here
                </h3>
                <p className="text-xs text-slate-500 mt-1 max-w-sm">
                  Full codebase AST traversal, AST sink resolution, and Dockerfile health probes. Max file size: 20MB.
                </p>

                <div className="mt-5">
                  <label className="inline-flex items-center gap-2 px-5 py-2.5 rounded-xl bg-white border border-slate-200 text-slate-700 hover:text-slate-900 hover:bg-slate-50 text-xs font-bold shadow-xs cursor-pointer transition-all">
                    <span>Browse Local Files</span>
                    <input
                      type="file"
                      accept=".zip"
                      onChange={handleFileSelect}
                      className="hidden"
                    />
                  </label>
                </div>
              </div>

              {selectedFile && (
                <div className="p-4 rounded-2xl bg-indigo-50/60 border border-indigo-200/80 flex items-center justify-between gap-3 animate-fade-in">
                  <div className="flex items-center gap-3 min-w-0">
                    <div className="w-10 h-10 rounded-xl bg-white border border-indigo-100 flex items-center justify-center text-indigo-600 shrink-0">
                      <FileArchive className="w-5 h-5" />
                    </div>
                    <div className="min-w-0">
                      <p className="text-xs font-bold text-slate-900 truncate">{selectedFile.name}</p>
                      <p className="text-[11px] text-slate-500 font-mono">
                        {(selectedFile.size / 1024 / 1024).toFixed(2)} MB &bull; Ready to ingest
                      </p>
                    </div>
                  </div>
                  <Button
                    variant="ghost"
                    size="sm"
                    onClick={() => setSelectedFile(null)}
                    className="text-slate-400 hover:text-rose-600 h-8 w-8 p-0 rounded-full"
                  >
                    <X className="w-4 h-4" />
                  </Button>
                </div>
              )}
            </div>
          )}

          {sourceType === 'git' && (
            <div className="space-y-4">
              <div>
                <h2 className="text-base font-bold text-slate-900 flex items-center gap-2">
                  <FolderGit2 className="w-4 h-4 text-emerald-600" />
                  Clone from GitHub or GitLab
                </h2>
                <p className="text-xs text-slate-500 mt-0.5">
                  Perform shallow clone &amp; depth-1 branch analysis on public or private Git repositories.
                </p>
              </div>

              <div className="space-y-4 pt-2">
                <div className="space-y-1.5">
                  <label className="block text-xs font-bold text-slate-700 uppercase tracking-wider">
                    Repository URL (HTTPS)
                  </label>
                  <div className="relative">
                    <FolderGit2 className="w-4 h-4 text-slate-400 absolute left-3.5 top-3.5" />
                    <Input
                      type="url"
                      placeholder="https://github.com/org/repo.git"
                      value={repoUrl}
                      onChange={(e) => setRepoUrl(e.target.value)}
                      className="pl-10 h-11 bg-slate-50/80 rounded-xl"
                    />
                  </div>
                </div>

                <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
                  <div className="space-y-1.5">
                    <label className="block text-xs font-bold text-slate-700 uppercase tracking-wider">
                      Branch / Tag
                    </label>
                    <Input
                      type="text"
                      placeholder="main"
                      value={branch}
                      onChange={(e) => setBranch(e.target.value)}
                      className="h-11 bg-slate-50/80 rounded-xl"
                    />
                  </div>

                  <div className="space-y-1.5">
                    <label className="block text-xs font-bold text-slate-700 uppercase tracking-wider">
                      Personal Access Token (Optional)
                    </label>
                    <div className="relative">
                      <Lock className="w-4 h-4 text-slate-400 absolute left-3.5 top-3.5" />
                      <Input
                        type="password"
                        placeholder="ghp_xxxx (for private repos)"
                        value={gitToken}
                        onChange={(e) => setGitToken(e.target.value)}
                        className="pl-10 h-11 bg-slate-50/80 rounded-xl"
                      />
                    </div>
                  </div>
                </div>
              </div>
            </div>
          )}

          {/* Target Endpoints Card */}
          <div className="p-4 sm:p-5 rounded-2xl bg-slate-50/80 border border-slate-200/80 space-y-3">
            <div className="flex items-center justify-between">
              <span className="text-xs font-bold text-slate-800 uppercase tracking-wider flex items-center gap-1.5">
                <Globe className="w-3.5 h-3.5 text-dex-blue" />
                Live Target Endpoints (DAST Probes)
              </span>
              <span className="text-[10px] text-emerald-600 font-bold bg-emerald-50 px-2 py-0.5 rounded-full border border-emerald-200">
                Auto-Discovered
              </span>
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              <div>
                <label className="text-[11px] font-semibold text-slate-600 block mb-1">Frontend App URL</label>
                <Input
                  type="text"
                  value={appUrl}
                  onChange={(e) => setAppUrl(e.target.value)}
                  className="h-9 text-xs bg-white"
                />
              </div>
              <div>
                <label className="text-[11px] font-semibold text-slate-600 block mb-1">Backend API URL</label>
                <Input
                  type="text"
                  value={backendUrl}
                  onChange={(e) => setBackendUrl(e.target.value)}
                  className="h-9 text-xs bg-white"
                />
              </div>
            </div>
          </div>
        </div>

        {/* Right Column (4 cols): Scan Preset & Execution Launch Card */}
        <div className="lg:col-span-5 xl:col-span-4 space-y-6">
          <div className="bg-white border border-slate-200/90 rounded-3xl shadow-xl shadow-slate-900/5 p-6 space-y-6">
            <div>
              <h2 className="text-base font-bold text-slate-900 flex items-center gap-2">
                <SlidersHorizontal className="w-4 h-4 text-dex-blue" />
                Security Verification Scope
              </h2>
              <p className="text-xs text-slate-500 mt-0.5">
                Configure autonomous testing depth and AST analysis engine.
              </p>
            </div>

            {/* Scan Mode Preset Cards */}
            <div className="space-y-2.5">
              {[
                {
                  id: 'quick' as const,
                  title: 'Quick Pentest',
                  desc: 'SAST + AST taint analysis (~2 min)',
                  badge: 'Recommended',
                  tone: 'border-blue-500 bg-blue-50/50',
                },
                {
                  id: 'deep' as const,
                  title: 'Deep Penetration Test',
                  desc: 'DAST active probes + AST fuzzing (~5 min)',
                  badge: 'In-Depth',
                  tone: 'border-indigo-500 bg-indigo-50/50',
                },
                {
                  id: 'strict' as const,
                  title: 'Strict OWASP ASVS',
                  desc: 'Complete 10-category compliance attestation',
                  badge: 'Enterprise',
                  tone: 'border-amber-500 bg-amber-50/50',
                },
              ].map((m) => {
                const isSelected = scanMode === m.id;
                return (
                  <div
                    key={m.id}
                    onClick={() => setScanMode(m.id)}
                    className={cn(
                      'p-3.5 rounded-2xl border transition-all cursor-pointer flex items-center justify-between gap-3',
                      isSelected
                        ? `${m.tone} border-dex-blue ring-2 ring-blue-500/20 shadow-2xs`
                        : 'border-slate-200 hover:bg-slate-50'
                    )}
                  >
                    <div>
                      <div className="flex items-center gap-2">
                        <span className="text-xs font-bold text-slate-900">{m.title}</span>
                        <span className="text-[9px] font-bold px-1.5 py-0.5 rounded-full bg-white text-slate-600 border border-slate-200">
                          {m.badge}
                        </span>
                      </div>
                      <p className="text-[11px] text-slate-500 mt-0.5">{m.desc}</p>
                    </div>
                    <div
                      className={cn(
                        'w-4 h-4 rounded-full border flex items-center justify-center shrink-0',
                        isSelected ? 'border-dex-blue bg-dex-blue text-white' : 'border-slate-300'
                      )}
                    >
                      {isSelected && <div className="w-1.5 h-1.5 rounded-full bg-white" />}
                    </div>
                  </div>
                );
              })}
            </div>

            {/* Audit Vectors Checklist */}
            <div className="space-y-2 pt-2 border-t border-slate-100">
              <label className="text-xs font-bold text-slate-800 uppercase tracking-wider block">
                Active Attack Vectors ({selectedVectors.length} enabled)
              </label>
              <div className="grid grid-cols-2 gap-2">
                {AUDIT_VECTORS.map((v) => {
                  const isChecked = selectedVectors.includes(v.id);
                  const Icon = v.icon;
                  return (
                    <button
                      key={v.id}
                      type="button"
                      onClick={() => toggleVector(v.id)}
                      className={cn(
                        'p-2.5 rounded-xl border text-left transition-all flex items-center gap-2 cursor-pointer',
                        isChecked
                          ? 'bg-blue-50/50 border-blue-200 text-slate-900'
                          : 'bg-slate-50/50 border-slate-200/80 text-slate-400'
                      )}
                    >
                      <Icon className={cn('w-3.5 h-3.5 shrink-0', isChecked ? 'text-dex-blue' : 'text-slate-400')} />
                      <span className="text-[11px] font-bold truncate">{v.name.split(' ')[0]}</span>
                    </button>
                  );
                })}
              </div>
            </div>

            {/* Launch Actions */}
            <div className="space-y-2.5 pt-4 border-t border-slate-100">
              <Button
                type="button"
                onClick={() => handleLaunchPipeline(true)}
                disabled={submitting}
                className="w-full h-12 rounded-2xl font-bold text-sm shadow-md shadow-blue-500/20 hover:shadow-lg hover:shadow-blue-500/25 bg-dex-blue hover:bg-dex-blue-hover text-white flex items-center justify-center gap-2 transition-all duration-200 hover:-translate-y-0.5 active:translate-y-0 cursor-pointer border border-blue-500/30"
              >
                {submitting ? (
                  <>
                    <Loader2 className="w-4 h-4 animate-spin text-white" />
                    <span>Provisioning Security Target...</span>
                  </>
                ) : (
                  <>
                    <Zap className="w-4 h-4 text-white fill-white" />
                    <span>Launch Autonomous Pentest</span>
                    <ArrowRight className="w-4 h-4 text-white" />
                  </>
                )}
              </Button>

              <Button
                type="button"
                variant="outline"
                onClick={() => handleLaunchPipeline(false)}
                disabled={submitting}
                className="w-full h-10 rounded-xl text-xs font-bold text-slate-600 hover:text-slate-900 border-slate-200 hover:bg-slate-50 cursor-pointer"
              >
                Provision Workspace Only (No Auto-Run)
              </Button>
            </div>
          </div>
        </div>
      </div>
    </div>
  );
};

export default CodeIngestion;
