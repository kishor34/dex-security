import React, { useState, useEffect, useMemo, useCallback } from 'react';
import {
  History,
  Search,
  Trash2,
  CheckCircle2,
  AlertTriangle,
  ArrowRight,
  Loader2,
  RefreshCw,
  LayoutGrid,
  List,
  FolderGit2,
  UploadCloud,
  FileCode2,
  ShieldAlert,
  ShieldCheck,
  CheckSquare,
  Square,
  Plus,
  Copy,
  ExternalLink,
  Clock,
  Sparkles,
} from 'lucide-react';
import { fetchSessions, deleteSession, deleteBatchSessions } from '../services/securityStudioService';
import { Button } from './ui/button';
import { Input } from './ui/input';
import { Badge } from './ui/badge';
import {
  Dialog,
  DialogContent,
  DialogHeader,
  DialogTitle,
  DialogDescription,
  DialogFooter,
} from './ui/dialog';
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from './ui/select';
import { useToast } from '../context/ToastContext';
import { cn } from '@/lib/utils';
import type { SecuritySession } from '../types/security';

interface RecentRunsScreenProps {
  onSelectSession: (sessionId: string) => void;
  onNewAudit: () => void;
  sessions?: SecuritySession[];
  onRefresh?: () => Promise<void>;
  onOptimisticDelete?: (session: any) => Promise<void>;
  onOptimisticBatchDelete?: (sessionIds: string[]) => Promise<any>;
  activeSessionId?: string | null;
  onTotalCountChange?: (total: number) => void;
}

export const RecentRunsScreen: React.FC<RecentRunsScreenProps> = ({
  onSelectSession,
  onNewAudit,
  sessions: initialSessions,
  onRefresh,
  onOptimisticDelete,
  onOptimisticBatchDelete,
  activeSessionId,
  onTotalCountChange,
}) => {
  const { showToast } = useToast();
  const [sessions, setSessions] = useState<SecuritySession[]>(initialSessions || []);
  const [loading, setLoading] = useState(!initialSessions || initialSessions.length === 0);
  const [search, setSearch] = useState('');
  const [statusFilter, setStatusFilter] = useState<'ALL' | 'PASS' | 'FAIL' | 'RUNNING'>('ALL');
  const [sourceFilter, setSourceFilter] = useState<string>('ALL');
  const [sortBy, setSortBy] = useState<'updated_desc' | 'created_desc' | 'score_desc' | 'score_asc'>('updated_desc');
  const [viewMode, setViewMode] = useState<'grid' | 'table'>('grid');
  const [selectedIds, setSelectedIds] = useState<string[]>([]);
  const [sessionToDelete, setSessionToDelete] = useState<SecuritySession | null>(null);
  const [isBulkDeleteModalOpen, setIsBulkDeleteModalOpen] = useState(false);
  const [isDeleting, setIsDeleting] = useState(false);

  const loadSessions = useCallback(async () => {
    setLoading(true);
    try {
      const data = await fetchSessions(search, 'all', 100, 0);
      setSessions(data || []);
      onTotalCountChange?.(data?.length || 0);
    } catch (err: any) {
      showToast({ title: 'Failed to load runs', description: err.message, tone: 'error' });
    } finally {
      setLoading(false);
    }
  }, [search, showToast, onTotalCountChange]);

  useEffect(() => {
    loadSessions();
  }, [loadSessions]);

  const filteredSessions = useMemo(() => {
    return sessions
      .filter((s) => {
        // Search filter
        const q = search.toLowerCase();
        const matchSearch =
          !q ||
          s.project_name?.toLowerCase().includes(q) ||
          s.session_id.toLowerCase().includes(q) ||
          s.app_url?.toLowerCase().includes(q);

        if (!matchSearch) return false;

        // Status filter
        if (statusFilter !== 'ALL') {
          if (statusFilter === 'RUNNING' && s.status !== 'running') return false;
          if (statusFilter === 'PASS' && s.quality_gate !== 'PASS') return false;
          if (statusFilter === 'FAIL' && s.quality_gate !== 'FAIL') return false;
        }

        // Source filter
        if (sourceFilter !== 'ALL') {
          if (sourceFilter === 'dex' && s.source_type !== 'dex_project') return false;
          if (sourceFilter === 'zip' && s.source_type !== 'zip') return false;
          if (sourceFilter === 'git' && s.source_type !== 'git') return false;
        }

        return true;
      })
      .sort((a, b) => {
        if (sortBy === 'score_desc') return (b.score || 0) - (a.score || 0);
        if (sortBy === 'score_asc') return (a.score || 0) - (b.score || 0);
        if (sortBy === 'created_desc') {
          return new Date(b.created_at || 0).getTime() - new Date(a.created_at || 0).getTime();
        }
        return new Date(b.updated_at || b.created_at || 0).getTime() - new Date(a.updated_at || a.created_at || 0).getTime();
      });
  }, [sessions, search, statusFilter, sourceFilter, sortBy]);

  const handleSelectAll = () => {
    if (selectedIds.length === filteredSessions.length) {
      setSelectedIds([]);
    } else {
      setSelectedIds(filteredSessions.map((s) => s.session_id));
    }
  };

  const toggleSelect = (e: React.MouseEvent, sid: string) => {
    e.stopPropagation();
    setSelectedIds((prev) =>
      prev.includes(sid) ? prev.filter((id) => id !== sid) : [...prev, sid]
    );
  };

  const confirmSingleDelete = async () => {
    if (!sessionToDelete) return;
    setIsDeleting(true);
    const target = sessionToDelete;
    const prevSessions = sessions;

    // Optimistic UI update
    setSessions((prev) => prev.filter((s) => s.session_id !== target.session_id));
    setSessionToDelete(null);

    try {
      if (onOptimisticDelete) {
        await onOptimisticDelete(target);
      } else {
        await deleteSession(target.session_id);
      }
      showToast({
        title: 'Audit Removed',
        description: `${target.project_name || target.session_id} deleted.`,
        tone: 'success',
      });
    } catch (err: any) {
      setSessions(prevSessions);
      showToast({ title: 'Delete Failed', description: err.message, tone: 'error' });
    } finally {
      setIsDeleting(false);
    }
  };

  const confirmBulkDelete = async () => {
    if (selectedIds.length === 0) return;
    setIsDeleting(true);
    const targetIds = [...selectedIds];
    const prevSessions = sessions;

    // Optimistic UI update
    setSessions((prev) => prev.filter((s) => !targetIds.includes(s.session_id)));
    setSelectedIds([]);
    setIsBulkDeleteModalOpen(false);

    try {
      if (onOptimisticBatchDelete) {
        await onOptimisticBatchDelete(targetIds);
      } else {
        await deleteBatchSessions(targetIds);
      }
      showToast({
        title: `${targetIds.length} Audits Deleted`,
        description: 'Audit history and report artifacts cleared.',
        tone: 'success',
      });
    } catch (err: any) {
      setSessions(prevSessions);
      showToast({ title: 'Batch Delete Failed', description: err.message, tone: 'error' });
    } finally {
      setIsDeleting(false);
    }
  };

  const getSourceBadge = (type: string) => {
    if (type === 'zip') {
      return (
        <span className="inline-flex items-center gap-1 text-[10px] font-bold text-indigo-700 bg-indigo-50 px-2 py-0.5 rounded-full border border-indigo-200">
          <UploadCloud className="w-3 h-3" /> ZIP Archive
        </span>
      );
    }
    if (type === 'git') {
      return (
        <span className="inline-flex items-center gap-1 text-[10px] font-bold text-emerald-700 bg-emerald-50 px-2 py-0.5 rounded-full border border-emerald-200">
          <FolderGit2 className="w-3 h-3" /> GitHub Repo
        </span>
      );
    }
    return (
      <span className="inline-flex items-center gap-1 text-[10px] font-bold text-dex-blue bg-blue-50 px-2 py-0.5 rounded-full border border-blue-200">
        <FileCode2 className="w-3 h-3" /> DeX Project
      </span>
    );
  };

  return (
    <div className="max-w-[1440px] mx-auto p-4 sm:p-6 lg:p-8 space-y-6 animate-fade-in">
      {/* Page Header */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 pb-4 border-b border-slate-200/80">
        <div>
          <div className="flex items-center gap-2">
            <h1 className="text-2xl font-black text-slate-900 tracking-tight flex items-center gap-2">
              <History className="w-6 h-6 text-dex-blue" />
              Security Audit History &amp; Attestations
            </h1>
            <Badge className="bg-dex-blue text-white font-mono font-bold text-xs px-2 py-0.5">
              {filteredSessions.length}
            </Badge>
          </div>
          <p className="text-xs text-slate-500 mt-1">
            Historical pentest audit logs, quality gate verdicts, and AST remediation attestations.
          </p>
        </div>

        <div className="flex items-center gap-2.5">
          <Button
            onClick={onNewAudit}
            className="h-10 px-4 rounded-xl text-xs font-bold bg-dex-blue hover:bg-dex-blue-hover text-white shadow-md shadow-blue-500/20 flex items-center gap-1.5 cursor-pointer"
          >
            <Plus className="w-4 h-4" />
            <span>New Security Audit</span>
          </Button>

          <Button
            variant="outline"
            size="sm"
            onClick={loadSessions}
            disabled={loading}
            className="h-10 w-10 p-0 rounded-xl text-slate-600 hover:bg-slate-50 cursor-pointer"
            title="Refresh history"
          >
            <RefreshCw className={cn('w-4 h-4', loading && 'animate-spin')} />
          </Button>
        </div>
      </div>

      {/* Toolbar: Search, Filters, View Mode Toggle */}
      <div className="flex flex-col lg:flex-row items-stretch lg:items-center justify-between gap-3 bg-white border border-slate-200/90 rounded-2xl p-3 shadow-sm">
        {/* Search */}
        <div className="relative flex-1 min-w-[220px]">
          <Search className="w-3.5 h-3.5 text-slate-400 absolute left-3 top-3" />
          <Input
            type="text"
            placeholder="Search by project name, session ID, or app URL..."
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            className="pl-8 text-xs h-9 bg-slate-50/80 rounded-xl"
          />
        </div>

        {/* Filter Pills */}
        <div className="flex items-center gap-2 flex-wrap">
          {/* Status filter */}
          <div className="flex p-0.5 bg-slate-100 rounded-xl border border-slate-200/80">
            {(['ALL', 'PASS', 'FAIL', 'RUNNING'] as const).map((s) => (
              <button
                key={s}
                type="button"
                onClick={() => setStatusFilter(s)}
                className={cn(
                  'px-2.5 py-1 text-[11px] font-bold rounded-lg transition-all cursor-pointer',
                  statusFilter === s
                    ? 'bg-white text-slate-900 shadow-2xs'
                    : 'text-slate-600 hover:text-slate-900'
                )}
              >
                {s === 'ALL' ? 'All Status' : s}
              </button>
            ))}
          </div>

          {/* Source filter */}
          <Select value={sourceFilter} onValueChange={setSourceFilter}>
            <SelectTrigger className="h-9 w-36 text-xs bg-slate-50 rounded-xl">
              <SelectValue placeholder="Source" />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value="ALL">All Sources</SelectItem>
              <SelectItem value="dex">DeX Projects</SelectItem>
              <SelectItem value="zip">ZIP Archives</SelectItem>
              <SelectItem value="git">GitHub Repos</SelectItem>
            </SelectContent>
          </Select>

          {/* Sort By */}
          <Select value={sortBy} onValueChange={(val: any) => setSortBy(val)}>
            <SelectTrigger className="h-9 w-40 text-xs bg-slate-50 rounded-xl">
              <SelectValue placeholder="Sort by" />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value="updated_desc">Recently Updated</SelectItem>
              <SelectItem value="created_desc">Creation Date</SelectItem>
              <SelectItem value="score_desc">Score: High to Low</SelectItem>
              <SelectItem value="score_asc">Score: Low to High</SelectItem>
            </SelectContent>
          </Select>

          {/* View Mode Toggle */}
          <div className="flex p-0.5 bg-slate-100 rounded-xl border border-slate-200/80">
            <button
              type="button"
              onClick={() => setViewMode('grid')}
              className={cn(
                'p-1.5 rounded-lg transition-all cursor-pointer',
                viewMode === 'grid' ? 'bg-white text-dex-blue shadow-2xs' : 'text-slate-400 hover:text-slate-700'
              )}
              title="Grid Cards View"
            >
              <LayoutGrid className="w-4 h-4" />
            </button>
            <button
              type="button"
              onClick={() => setViewMode('table')}
              className={cn(
                'p-1.5 rounded-lg transition-all cursor-pointer',
                viewMode === 'table' ? 'bg-white text-dex-blue shadow-2xs' : 'text-slate-400 hover:text-slate-700'
              )}
              title="Table View"
            >
              <List className="w-4 h-4" />
            </button>
          </div>
        </div>
      </div>

      {/* Batch Actions Floating Toolbar */}
      {selectedIds.length > 0 && (
        <div className="p-3 bg-blue-50 border border-blue-200/90 rounded-2xl flex items-center justify-between gap-4 animate-fade-in shadow-sm">
          <div className="flex items-center gap-3">
            <button
              type="button"
              onClick={handleSelectAll}
              className="flex items-center gap-1.5 text-xs font-bold text-dex-blue cursor-pointer"
            >
              {selectedIds.length === filteredSessions.length ? (
                <CheckSquare className="w-4 h-4" />
              ) : (
                <Square className="w-4 h-4" />
              )}
              <span>
                {selectedIds.length === filteredSessions.length ? 'Deselect All' : 'Select All'}
              </span>
            </button>
            <span className="text-xs font-bold text-slate-700">
              {selectedIds.length} audit(s) selected
            </span>
          </div>

          <Button
            size="sm"
            onClick={() => setIsBulkDeleteModalOpen(true)}
            className="h-8 text-xs font-bold bg-rose-600 hover:bg-rose-700 text-white rounded-xl shadow-sm"
          >
            <Trash2 className="w-3.5 h-3.5 mr-1.5" />
            <span>Delete Selected ({selectedIds.length})</span>
          </Button>
        </div>
      )}

      {/* Session Content */}
      {loading ? (
        <div className="py-24 text-center text-slate-400">
          <Loader2 className="w-8 h-8 animate-spin mx-auto mb-2 text-dex-blue" />
          <p className="text-xs font-semibold">Loading audit history...</p>
        </div>
      ) : filteredSessions.length === 0 ? (
        <div className="py-20 text-center border-2 border-dashed border-slate-200 rounded-3xl bg-slate-50/50">
          <History className="w-12 h-12 text-slate-300 mx-auto mb-3" />
          <h3 className="text-base font-bold text-slate-800">No Security Audits Found</h3>
          <p className="text-xs text-slate-500 mt-1 max-w-sm mx-auto">
            No audits match your filters. Ingest a new codebase to launch your first autonomous pentest.
          </p>
          <Button
            onClick={onNewAudit}
            className="mt-5 h-10 px-5 rounded-xl text-xs font-bold bg-dex-blue hover:bg-dex-blue-hover text-white shadow-md shadow-blue-500/20"
          >
            <Plus className="w-4 h-4 mr-1.5" />
            <span>Launch First Audit</span>
          </Button>
        </div>
      ) : viewMode === 'grid' ? (
        /* Grid View */
        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-5">
          {filteredSessions.map((s) => {
            const isSelected = selectedIds.includes(s.session_id);
            const isActive = activeSessionId === s.session_id;
            const summary = s.results?.summary || { critical: 0, high: 0, medium: 0, low: 0, fixed: 0, total: 0 };
            const gate = s.quality_gate || 'PASS';

            return (
              <div
                key={s.session_id}
                onClick={() => onSelectSession(s.session_id)}
                className={cn(
                  'bg-white border rounded-3xl p-5 shadow-xl shadow-slate-900/5 hover:shadow-2xl hover:shadow-slate-900/10 transition-all cursor-pointer relative group flex flex-col justify-between space-y-4 hover:-translate-y-0.5',
                  isSelected && 'border-dex-blue ring-2 ring-blue-500/20',
                  isActive && 'ring-2 ring-dex-blue',
                  !isSelected && !isActive && 'border-slate-200/90'
                )}
              >
                {/* Top card row */}
                <div className="space-y-2">
                  <div className="flex items-start justify-between gap-2">
                    <div className="flex items-center gap-2">
                      <button
                        type="button"
                        onClick={(e) => toggleSelect(e, s.session_id)}
                        className="text-slate-400 hover:text-dex-blue cursor-pointer"
                      >
                        {isSelected ? (
                          <CheckSquare className="w-4 h-4 text-dex-blue" />
                        ) : (
                          <Square className="w-4 h-4" />
                        )}
                      </button>
                      {getSourceBadge(s.source_type)}
                    </div>

                    <div className="flex items-center gap-1.5">
                      <Badge
                        className={cn(
                          'text-[10px] font-bold uppercase tracking-wider',
                          gate === 'PASS'
                            ? 'bg-emerald-50 text-emerald-700 border-emerald-200'
                            : 'bg-rose-50 text-rose-700 border-rose-200'
                        )}
                      >
                        {gate}
                      </Badge>
                      <button
                        type="button"
                        onClick={(e) => {
                          e.stopPropagation();
                          setSessionToDelete(s);
                        }}
                        className="p-1 rounded-lg text-slate-300 hover:text-rose-600 hover:bg-rose-50 transition cursor-pointer"
                        title="Delete audit session"
                      >
                        <Trash2 className="w-3.5 h-3.5" />
                      </button>
                    </div>
                  </div>

                  <div>
                    <h3 className="font-extrabold text-base text-slate-900 group-hover:text-dex-blue transition-colors line-clamp-1">
                      {s.project_name || 'Application Target'}
                    </h3>
                    <p className="text-[11px] font-mono text-slate-400 truncate">
                      ID: {s.session_id}
                    </p>
                  </div>
                </div>

                {/* Score & Flaw Breakdown */}
                <div className="space-y-2.5 pt-2 border-t border-slate-100">
                  <div className="flex items-center justify-between text-xs font-bold">
                    <span className="text-slate-500">Security Score:</span>
                    <span className="text-slate-900 font-mono text-sm">
                      {(s.score || 100).toFixed(1)} / 100
                    </span>
                  </div>

                  {/* Progress bar */}
                  <div className="w-full bg-slate-100 h-2 rounded-full overflow-hidden">
                    <div
                      className={cn(
                        'h-full rounded-full transition-all duration-500',
                        gate === 'PASS' ? 'bg-emerald-500' : 'bg-rose-500'
                      )}
                      style={{ width: `${Math.max(5, Math.min(100, s.score || 100))}%` }}
                    />
                  </div>

                  {/* Flaw count badges */}
                  <div className="grid grid-cols-4 gap-1.5 text-center pt-1">
                    <div className="bg-rose-50 border border-rose-100 rounded-xl p-1 text-[10px]">
                      <span className="text-rose-600 font-bold block">{summary.critical}</span>
                      <span className="text-[9px] text-rose-400">Crit</span>
                    </div>
                    <div className="bg-orange-50 border border-orange-100 rounded-xl p-1 text-[10px]">
                      <span className="text-orange-600 font-bold block">{summary.high}</span>
                      <span className="text-[9px] text-orange-400">High</span>
                    </div>
                    <div className="bg-amber-50 border border-amber-100 rounded-xl p-1 text-[10px]">
                      <span className="text-amber-600 font-bold block">{summary.medium + summary.low}</span>
                      <span className="text-[9px] text-amber-400">Med</span>
                    </div>
                    <div className="bg-emerald-50 border border-emerald-100 rounded-xl p-1 text-[10px]">
                      <span className="text-emerald-600 font-bold block">{summary.fixed}</span>
                      <span className="text-[9px] text-emerald-400">Fixed</span>
                    </div>
                  </div>
                </div>

                {/* Footer timestamp & CTA */}
                <div className="pt-2 border-t border-slate-100 flex items-center justify-between text-[11px] text-slate-400">
                  <span className="flex items-center gap-1 font-mono">
                    <Clock className="w-3 h-3" />
                    {new Date(s.created_at || Date.now()).toLocaleDateString()}
                  </span>
                  <span className="text-dex-blue font-bold group-hover:translate-x-1 transition-transform inline-flex items-center gap-1">
                    Open Workspace <ArrowRight className="w-3 h-3" />
                  </span>
                </div>
              </div>
            );
          })}
        </div>
      ) : (
        /* Table View */
        <div className="bg-white border border-slate-200/90 rounded-3xl overflow-hidden shadow-xl shadow-slate-900/5">
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs border-collapse">
              <thead>
                <tr className="bg-slate-50 border-b border-slate-200/80 text-[11px] font-bold uppercase tracking-wider text-slate-500">
                  <th className="p-4 w-10">
                    <button
                      type="button"
                      onClick={handleSelectAll}
                      className="text-slate-400 hover:text-dex-blue"
                    >
                      {selectedIds.length === filteredSessions.length ? (
                        <CheckSquare className="w-4 h-4 text-dex-blue" />
                      ) : (
                        <Square className="w-4 h-4" />
                      )}
                    </button>
                  </th>
                  <th className="p-4">Target Application</th>
                  <th className="p-4">Source</th>
                  <th className="p-4">Score &amp; Gate</th>
                  <th className="p-4">Flaw Breakdown</th>
                  <th className="p-4">Created Date</th>
                  <th className="p-4 text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100">
                {filteredSessions.map((s) => {
                  const isSelected = selectedIds.includes(s.session_id);
                  const summary = s.results?.summary || { critical: 0, high: 0, medium: 0, low: 0, fixed: 0, total: 0 };
                  const gate = s.quality_gate || 'PASS';

                  return (
                    <tr
                      key={s.session_id}
                      onClick={() => onSelectSession(s.session_id)}
                      className="hover:bg-slate-50/80 transition-colors cursor-pointer"
                    >
                      <td className="p-4" onClick={(e) => e.stopPropagation()}>
                        <button
                          type="button"
                          onClick={(e) => toggleSelect(e, s.session_id)}
                          className="text-slate-400 hover:text-dex-blue"
                        >
                          {isSelected ? (
                            <CheckSquare className="w-4 h-4 text-dex-blue" />
                          ) : (
                            <Square className="w-4 h-4" />
                          )}
                        </button>
                      </td>
                      <td className="p-4">
                        <div className="font-bold text-slate-900 text-sm">{s.project_name || 'Application Target'}</div>
                        <div className="text-[11px] font-mono text-slate-400">{s.session_id}</div>
                      </td>
                      <td className="p-4">{getSourceBadge(s.source_type)}</td>
                      <td className="p-4">
                        <div className="flex items-center gap-2">
                          <span className="font-bold font-mono text-slate-900">
                            {(s.score || 100).toFixed(1)}
                          </span>
                          <Badge
                            className={cn(
                              'text-[9px] font-bold uppercase',
                              gate === 'PASS'
                                ? 'bg-emerald-50 text-emerald-700 border-emerald-200'
                                : 'bg-rose-50 text-rose-700 border-rose-200'
                            )}
                          >
                            {gate}
                          </Badge>
                        </div>
                      </td>
                      <td className="p-4">
                        <div className="flex items-center gap-1.5 font-mono text-[11px]">
                          <span className="text-rose-600 font-bold">{summary.critical} Crit</span>
                          <span className="text-slate-300">&bull;</span>
                          <span className="text-orange-600 font-bold">{summary.high} High</span>
                          <span className="text-slate-300">&bull;</span>
                          <span className="text-emerald-600 font-bold">{summary.fixed} Fixed</span>
                        </div>
                      </td>
                      <td className="p-4 text-slate-500 font-mono text-[11px]">
                        {new Date(s.created_at || Date.now()).toLocaleDateString()}
                      </td>
                      <td className="p-4 text-right" onClick={(e) => e.stopPropagation()}>
                        <button
                          type="button"
                          onClick={() => setSessionToDelete(s)}
                          className="p-1.5 rounded-lg text-slate-400 hover:text-rose-600 hover:bg-rose-50 transition"
                          title="Delete audit"
                        >
                          <Trash2 className="w-4 h-4" />
                        </button>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* Single Delete Confirmation Modal */}
      <Dialog open={!!sessionToDelete} onOpenChange={(open) => !open && setSessionToDelete(null)}>
        <DialogContent className="max-w-md rounded-3xl p-6">
          <DialogHeader className="space-y-2">
            <DialogTitle className="text-base font-bold text-slate-900">
              Delete Security Audit?
            </DialogTitle>
            <DialogDescription className="text-xs text-slate-500">
              Are you sure you want to delete audit <span className="font-mono font-bold text-slate-800">{sessionToDelete?.session_id}</span>? This will remove all SARIF reports, test suites, and attestation logs.
            </DialogDescription>
          </DialogHeader>
          <DialogFooter className="mt-4 flex items-center justify-end gap-2">
            <Button variant="ghost" size="sm" onClick={() => setSessionToDelete(null)}>
              Cancel
            </Button>
            <Button
              variant="destructive"
              size="sm"
              disabled={isDeleting}
              onClick={confirmSingleDelete}
              className="bg-rose-600 hover:bg-rose-700 text-white rounded-xl"
            >
              {isDeleting ? 'Deleting...' : 'Delete Audit'}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      {/* Bulk Delete Confirmation Modal */}
      <Dialog open={isBulkDeleteModalOpen} onOpenChange={setIsBulkDeleteModalOpen}>
        <DialogContent className="max-w-md rounded-3xl p-6">
          <DialogHeader className="space-y-2">
            <DialogTitle className="text-base font-bold text-slate-900">
              Delete {selectedIds.length} Selected Audits?
            </DialogTitle>
            <DialogDescription className="text-xs text-slate-500">
              This action cannot be undone. All selected audit histories and generated artifacts will be permanently purged.
            </DialogDescription>
          </DialogHeader>
          <DialogFooter className="mt-4 flex items-center justify-end gap-2">
            <Button variant="ghost" size="sm" onClick={() => setIsBulkDeleteModalOpen(false)}>
              Cancel
            </Button>
            <Button
              variant="destructive"
              size="sm"
              disabled={isDeleting}
              onClick={confirmBulkDelete}
              className="bg-rose-600 hover:bg-rose-700 text-white rounded-xl"
            >
              {isDeleting ? 'Purging...' : `Delete ${selectedIds.length} Audits`}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </div>
  );
};

export default RecentRunsScreen;
