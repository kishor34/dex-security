import React, { useState, useEffect, useRef, useCallback } from 'react';
import {
  Shield,
  History,
  FolderGit2,
  Sliders,
  LogOut,
  User,
  Activity,
  CheckCircle2,
  ChevronDown,
  Layers,
  Sparkles,
  Loader2,
  Hash,
} from 'lucide-react';
import { AuthProvider, useAuthContext } from './context/AuthContext';
import { ToastProvider, useToast } from './context/ToastContext';
import { LoginPage } from './components/LoginPage';
import { LandingPage } from './components/landing/LandingPage';
import { ConnectionBanner, NotFoundPage } from './components/ConnectionBanner';
import { CodeIngestion } from './components/CodeIngestion';
import { SecurityWorkspaceView } from './components/SecurityWorkspaceView';
import { RecentRunsScreen } from './components/RecentRunsScreen';
import { CopyButton } from './components/shared/SuitePrimitives';
import {
  fetchSession,
  fetchSessions,
  pingHealthApi,
  deleteSession,
  deleteBatchSessions,
} from './services/securityStudioService';
import type { SecuritySession, SecuritySubtab } from './types/security';
import { resetScroll } from './lib/scroll';
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from './components/ui/dropdown-menu';
import { cn } from '@/lib/utils';

type ViewMode = 'ingest' | 'workspace' | 'runs' | 'landing';
type PublicView = 'landing' | 'login' | 'register';

function parsePublicView(): PublicView {
  if (typeof window === 'undefined') return 'landing';
  const pathname = window.location.pathname;
  if (pathname === '/login') return 'login';
  if (pathname === '/register' || pathname === '/signup') return 'register';
  return 'landing';
}

function parseCurrentUrl(): {
  viewMode: ViewMode;
  sessionId: string | null;
  subtab: SecuritySubtab | null;
} {
  if (typeof window === 'undefined') {
    return { viewMode: 'ingest', sessionId: null, subtab: null };
  }
  const pathname = window.location.pathname;

  if (pathname === '/landing') {
    return { viewMode: 'landing', sessionId: null, subtab: null };
  }

  if (pathname.startsWith('/runs')) {
    return { viewMode: 'runs', sessionId: null, subtab: null };
  }

  const workspaceMatch = pathname.match(/^\/workspace\/([^/?#]+)(?:\/([^/?#]+))?/);
  if (workspaceMatch) {
    const rawSessionId = decodeURIComponent(workspaceMatch[1]);
    const validSubtabs: SecuritySubtab[] = ['specs', 'pentest', 'audit', 'remediate', 'owasp', 'surface', 'history'];
    const subtab = (workspaceMatch[2] && validSubtabs.includes(workspaceMatch[2] as SecuritySubtab))
      ? (workspaceMatch[2] as SecuritySubtab)
      : 'pentest';
    return { viewMode: 'workspace', sessionId: rawSessionId, subtab };
  }

  return { viewMode: 'ingest', sessionId: null, subtab: null };
}

function buildAppUrl(view: ViewMode, sessionId: string | null, subtab: SecuritySubtab | null): string {
  if (view === 'landing') {
    return '/landing';
  }
  if (view === 'runs') {
    return '/runs';
  }
  if (view === 'workspace' && sessionId) {
    const tabSuffix = subtab && subtab !== 'pentest' ? `/${subtab}` : '';
    return `/workspace/${encodeURIComponent(sessionId)}${tabSuffix}`;
  }
  return '/';
}

const SecurityAppContent: React.FC = () => {
  const { user, isAuthenticated, isCheckingSession, logout } = useAuthContext();
  const { showToast } = useToast();

  const initialRoute = parseCurrentUrl();
  const [publicView, setPublicView] = useState<PublicView>(() => parsePublicView());
  const [activeSessionId, setActiveSessionId] = useState<string | null>(initialRoute.sessionId);
  const [viewMode, setViewMode] = useState<ViewMode>(initialRoute.viewMode);
  const [sessionData, setSessionData] = useState<SecuritySession | null>(null);
  const [activeSubtab, setActiveSubtab] = useState<SecuritySubtab>(initialRoute.subtab || 'pentest');
  const [recentSessions, setRecentSessions] = useState<SecuritySession[]>([]);
  const [totalRunsCount, setTotalRunsCount] = useState<number | null>(null);
  const [isApiOnline, setIsApiOnline] = useState<boolean>(true);
  const headerRef = useRef<HTMLElement>(null);
  const activeSessionRef = useRef<string | null>(null);

  useEffect(() => {
    activeSessionRef.current = activeSessionId;
  }, [activeSessionId]);

  const userDisplayName = React.useMemo(() => {
    if (!user) return 'Security Admin';
    const isBadName = (n?: string | null) =>
      !n || n.trim().toLowerCase() === 'user' || n.trim().toLowerCase() === 'none';
    if (!isBadName(user.name)) return user.name!;
    if (!isBadName(user.full_name)) return user.full_name!;
    if (user.first_name && user.first_name.trim()) {
      return `${user.first_name} ${user.last_name || ''}`.trim();
    }
    if (user.email) {
      return user.email
        .split('@')[0]
        .replace(/[._]/g, ' ')
        .replace(/\b\w/g, (c) => c.toUpperCase());
    }
    return 'Security Admin';
  }, [user]);

  // JS scroll-hide fallback for header
  useEffect(() => {
    if (typeof CSS !== 'undefined' && CSS.supports('container-type', 'scroll-state')) {
      return;
    }
    let lastY = window.scrollY;
    const onScroll = () => {
      const bar = headerRef.current;
      if (!bar) return;
      const maxScroll = Math.max(0, document.documentElement.scrollHeight - window.innerHeight);
      const y = Math.max(0, Math.min(window.scrollY, maxScroll));
      if (y === lastY) return;
      bar.classList.toggle('is-hidden', y > lastY && y > bar.offsetHeight + 12);
      lastY = y;
    };
    window.addEventListener('scroll', onScroll, { passive: true });
    return () => window.removeEventListener('scroll', onScroll);
  }, []);

  const refreshRecentSessions = useCallback(async () => {
    try {
      const data = await fetchSessions('', 'all', 20, 0);
      setRecentSessions(data || []);
      setTotalRunsCount(data?.length || 0);
    } catch {
      // fallback
    }
  }, []);

  useEffect(() => {
    if (!isAuthenticated) return;
    refreshRecentSessions();
  }, [isAuthenticated, refreshRecentSessions]);

  // Visibility-aware API health monitor
  useEffect(() => {
    if (!isAuthenticated) return;
    let cancelled = false;

    const checkHealth = async () => {
      if (cancelled) return;
      if (typeof document !== 'undefined' && document.hidden) return;
      const ok = await pingHealthApi();
      if (cancelled) return;
      setIsApiOnline(ok);
      window.dispatchEvent(new CustomEvent('dex-api-health', { detail: ok }));
    };

    checkHealth();
    const interval = setInterval(checkHealth, 45000);
    const onVisibility = () => {
      if (typeof document !== 'undefined' && !document.hidden) {
        checkHealth();
      }
    };
    document.addEventListener('visibilitychange', onVisibility);
    return () => {
      cancelled = true;
      clearInterval(interval);
      document.removeEventListener('visibilitychange', onVisibility);
    };
  }, [isAuthenticated]);

  useEffect(() => {
    resetScroll();
  }, [viewMode, activeSessionId]);

  const navigateView = useCallback(
    (target: ViewMode, options?: { sessionId?: string; subtab?: SecuritySubtab; replace?: boolean }) => {
      resetScroll();
      setViewMode(target);
      const targetSessionId = options?.sessionId !== undefined ? options.sessionId : activeSessionId;
      const targetSubtab = options?.subtab !== undefined ? options.subtab : activeSubtab;

      if (target === 'workspace' && targetSessionId) {
        setActiveSessionId(targetSessionId);
        if (options?.subtab) {
          setActiveSubtab(options.subtab);
        }
      }

      const nextUrl = buildAppUrl(target, targetSessionId, targetSubtab);
      if (typeof window !== 'undefined' && window.location.pathname !== nextUrl) {
        if (options?.replace) {
          window.history.replaceState(
            { viewMode: target, sessionId: targetSessionId, subtab: targetSubtab },
            '',
            nextUrl
          );
        } else {
          window.history.pushState(
            { viewMode: target, sessionId: targetSessionId, subtab: targetSubtab },
            '',
            nextUrl
          );
        }
      }
    },
    [activeSessionId, activeSubtab]
  );

  // Popstate history navigation
  useEffect(() => {
    const onPopState = () => {
      setPublicView(parsePublicView());
      const parsed = parseCurrentUrl();
      setViewMode(parsed.viewMode);
      if (parsed.viewMode === 'workspace' && parsed.sessionId) {
        setActiveSessionId(parsed.sessionId);
        if (parsed.subtab) {
          setActiveSubtab(parsed.subtab);
        }
        if (!sessionData || sessionData.session_id !== parsed.sessionId) {
          fetchSession(parsed.sessionId).then(setSessionData).catch(() => {});
        }
      }
    };
    window.addEventListener('popstate', onPopState);
    return () => window.removeEventListener('popstate', onPopState);
  }, [sessionData]);

  // Initial deep link hydration
  useEffect(() => {
    if (!isAuthenticated) return;
    const parsed = parseCurrentUrl();
    if (parsed.viewMode === 'workspace' && parsed.sessionId) {
      setActiveSessionId(parsed.sessionId);
      if (parsed.subtab) setActiveSubtab(parsed.subtab);
      fetchSession(parsed.sessionId)
        .then(setSessionData)
        .catch(() => {
          showToast({
            title: 'Session Not Found',
            description: `Could not load security audit session ${parsed.sessionId}.`,
            tone: 'error',
          });
          navigateView('runs', { replace: true });
        });
    }
  }, [isAuthenticated, showToast, navigateView]);

  // Optimistic session launch: Enters workspace in 0ms with instant draft
  const handleOptimisticSessionStart = useCallback(
    async (
      draft: SecuritySession,
      createSessionPromise: Promise<{ session_id: string; app_url?: string }>,
      options?: { autoRun?: boolean }
    ) => {
      resetScroll();
      setActiveSessionId(draft.session_id);
      setSessionData(draft);
      setViewMode('workspace');
      setActiveSubtab('pentest');
      navigateView('workspace', { sessionId: draft.session_id, subtab: 'pentest' });

      try {
        const { session_id, app_url } = await createSessionPromise;

        let resolvedSession: SecuritySession;
        try {
          resolvedSession = await fetchSession(session_id);
        } catch {
          resolvedSession = {
            ...draft,
            session_id,
            app_url: app_url || draft.app_url,
            status: 'running',
          };
        }

        if (activeSessionRef.current === draft.session_id) {
          setActiveSessionId(session_id);
          setSessionData(resolvedSession);
          navigateView('workspace', { sessionId: session_id, subtab: 'pentest', replace: true });
        }

        refreshRecentSessions();
        showToast({
          tone: 'success',
          title: options?.autoRun ? 'Security Pentest Running' : 'Workspace Ready',
          description: `Autonomous audit running for ${draft.project_name || session_id}.`,
          durationMs: 3000,
        });
      } catch (err: any) {
        if (activeSessionRef.current === draft.session_id) {
          setActiveSessionId(null);
          setSessionData(null);
          setViewMode('ingest');
          navigateView('ingest', { replace: true });
        }
        showToast({
          tone: 'error',
          title: 'Launch Failed',
          description: err.message || 'Unable to provision security audit session.',
          durationMs: 5000,
        });
      }
    },
    [showToast, navigateView, refreshRecentSessions]
  );

  const handleSelectRecentSession = useCallback(
    async (sessionId: string) => {
      resetScroll();
      setActiveSessionId(sessionId);
      setViewMode('workspace');
      setActiveSubtab('pentest');
      navigateView('workspace', { sessionId, subtab: 'pentest' });

      try {
        const full = await fetchSession(sessionId);
        if (full && activeSessionRef.current === sessionId) {
          setSessionData(full);
        }
      } catch {
        // retain state
      }
    },
    [navigateView]
  );

  const handleResetToIngest = useCallback(() => {
    resetScroll();
    setActiveSessionId(null);
    setSessionData(null);
    setViewMode('ingest');
    setActiveSubtab('pentest');
    navigateView('ingest');
  }, [navigateView]);

  const navigatePublicView = useCallback((target: PublicView) => {
    resetScroll();
    setPublicView(target);
    const nextPath = target === 'landing' ? '/' : `/${target}`;
    if (typeof window !== 'undefined' && window.location.pathname !== nextPath) {
      window.history.pushState({ publicView: target }, '', nextPath);
    }
  }, []);

  // Normalize /login and /register URLs after authentication completes
  useEffect(() => {
    if (!isAuthenticated || typeof window === 'undefined') return;
    if (window.location.pathname === '/login' || window.location.pathname === '/register' || window.location.pathname === '/signup') {
      window.history.replaceState({ viewMode: 'ingest' }, '', '/');
    }
  }, [isAuthenticated]);

  const handleLogout = useCallback(async () => {
    setActiveSessionId(null);
    setSessionData(null);
    setViewMode('ingest');
    setPublicView('landing');
    await logout();
  }, [logout]);

  if (isCheckingSession) {
    return (
      <>
        <ConnectionBanner />
        <div className="min-h-dvh flex flex-col items-center justify-center p-6 bg-[#f8fafc] text-slate-700">
          <div className="w-12 h-12 rounded-2xl bg-white border border-slate-200/90 shadow-md shadow-blue-500/10 flex items-center justify-center mb-3">
            <img
              src="/assets/dex-icon-blue.svg"
              alt="DeX Logo"
              className="w-8 h-8 object-contain animate-pulse"
            />
          </div>
          <Loader2 className="w-6 h-6 text-dex-blue animate-spin mb-2" />
          <p className="text-xs font-bold text-slate-800">Authenticating DeX Security Studio...</p>
          <p className="text-[11px] text-slate-400 mt-0.5">Connecting to Colakin Autonomous Engine</p>
        </div>
      </>
    );
  }

  if (!isAuthenticated) {
    if (publicView === 'login' || publicView === 'register') {
      return (
        <>
          <ConnectionBanner />
          <LoginPage
            initialMode={publicView}
            onBackToOverview={() => navigatePublicView('landing')}
          />
        </>
      );
    }
    return (
      <>
        <ConnectionBanner />
        <LandingPage
          onLogin={() => navigatePublicView('login')}
          onStartFree={() => navigatePublicView('register')}
        />
      </>
    );
  }

  if (viewMode === 'landing') {
    return (
      <>
        <ConnectionBanner />
        <LandingPage
          isAuthenticated
          onOpenStudio={() => navigateView('ingest')}
          onLogin={() => navigateView('ingest')}
          onStartFree={() => navigateView('ingest')}
        />
      </>
    );
  }

  return (
    <div className="min-h-dvh flex flex-col bg-[#f8fafc] text-slate-900 selection:bg-dex-blue selection:text-white">
      <ConnectionBanner />

      {/* Modern Compact Scroll-Aware Top Bar */}
      <header
        ref={headerRef}
        className="top-bar border-b border-slate-200/80 bg-white/95 backdrop-blur-md px-3 sm:px-6 h-14 flex items-center shadow-2xs"
      >
        <div className="max-w-[1440px] w-full mx-auto flex items-center justify-between gap-2 sm:gap-4">
          {/* Left: Brand Identity */}
          <button
            type="button"
            onClick={() => navigateView('ingest')}
            className="flex items-center gap-2.5 text-left group cursor-pointer min-w-0 shrink-0 touch-target"
            title="DeX Security Studio Home"
          >
            <div className="w-9 h-9 rounded-xl bg-white border border-slate-200/90 shadow-xs flex items-center justify-center shrink-0 transition-transform group-hover:scale-105">
              <img
                src="/assets/dex-icon-blue.svg"
                alt="DeX Logo"
                className="w-5.5 h-5.5 object-contain"
              />
            </div>
            <div className="min-w-0">
              <div className="flex items-center gap-1.5">
                <span className="font-black text-sm tracking-tight text-slate-900 whitespace-nowrap">
                  Colakin <span className="text-dex-blue">DeX</span> Security
                </span>
                <span className="hidden sm:inline-flex px-2 py-0.5 rounded-full text-[9px] font-extrabold uppercase tracking-wider bg-dex-blue text-white">
                  Studio
                </span>
              </div>
              <p className="text-[10px] text-slate-400 font-medium hidden xl:block leading-none mt-0.5">
                Autonomous Pentest &bull; Surgical Remediation
              </p>
            </div>
          </button>

          {/* Center: Desktop Navigation */}
          <nav
            aria-label="Primary"
            className="hidden md:flex items-center p-1 bg-slate-100/90 rounded-2xl border border-slate-200/80 shadow-inner gap-1"
          >
            <button
              type="button"
              onClick={() => navigateView('ingest')}
              aria-current={viewMode === 'ingest' ? 'page' : undefined}
              className={cn(
                'relative flex items-center gap-1.5 px-3.5 py-1.5 rounded-xl text-xs font-bold transition-all cursor-pointer touch-target',
                viewMode === 'ingest'
                  ? 'bg-white text-slate-900 shadow-xs border border-slate-200/80'
                  : 'text-slate-600 hover:text-slate-900 hover:bg-white/50'
              )}
            >
              <Sparkles
                className={cn('w-3.5 h-3.5', viewMode === 'ingest' ? 'text-dex-blue' : 'text-slate-400')}
                aria-hidden="true"
              />
              <span>New Audit</span>
            </button>

            <button
              type="button"
              onClick={() => navigateView('runs')}
              aria-current={viewMode === 'runs' ? 'page' : undefined}
              className={cn(
                'relative flex items-center gap-1.5 px-3.5 py-1.5 rounded-xl text-xs font-bold transition-all cursor-pointer touch-target',
                viewMode === 'runs'
                  ? 'bg-white text-slate-900 shadow-xs border border-slate-200/80'
                  : 'text-slate-600 hover:text-slate-900 hover:bg-white/50'
              )}
            >
              <History
                className={cn('w-3.5 h-3.5', viewMode === 'runs' ? 'text-dex-blue' : 'text-slate-400')}
                aria-hidden="true"
              />
              <span>Recent Audits</span>
              {(totalRunsCount !== null ? totalRunsCount : recentSessions.length) > 0 && (
                <span
                  className={cn(
                    'px-1.5 py-0.2 rounded-full text-[10px] font-mono font-extrabold tabular-nums',
                    viewMode === 'runs' ? 'bg-dex-blue text-white' : 'bg-slate-200/90 text-slate-700'
                  )}
                >
                  {totalRunsCount !== null ? totalRunsCount : recentSessions.length}
                </span>
              )}
            </button>

            {activeSessionId && (
              <button
                type="button"
                onClick={() => navigateView('workspace')}
                aria-current={viewMode === 'workspace' ? 'page' : undefined}
                className={cn(
                  'relative flex items-center gap-1.5 px-3.5 py-1.5 rounded-xl text-xs font-bold transition-all cursor-pointer touch-target',
                  viewMode === 'workspace'
                    ? 'bg-white text-dex-blue shadow-xs border border-blue-200/80'
                    : 'text-slate-600 hover:text-slate-900 hover:bg-white/50'
                )}
              >
                <Activity
                  className={cn('w-3.5 h-3.5 text-dex-blue', viewMode === 'workspace' && 'animate-pulse')}
                  aria-hidden="true"
                />
                <span>Workspace</span>
              </button>
            )}
          </nav>

          {/* Right Tools: Session Chip, API Pulse, Profile Dropdown */}
          <div className="flex items-center gap-2 shrink-0">
            {activeSessionId && !activeSessionId.startsWith('opt_') && (
              <div className="hidden xl:flex items-center gap-1.5 pl-3 pr-1.5 py-1 rounded-full bg-slate-50 border border-slate-200/90 text-[11px] font-mono shadow-2xs">
                <span className="text-slate-400 font-sans font-semibold">Session:</span>
                <span className="text-dex-blue font-bold truncate max-w-[115px]">
                  {activeSessionId}
                </span>
                <CopyButton
                  value={activeSessionId}
                  iconOnly
                  ariaLabel="Copy active session ID"
                  className="h-6 w-6 p-1 rounded-full"
                />
              </div>
            )}

            {/* API Status Pill */}
            <div
              className={cn(
                'inline-flex items-center gap-1.5 px-2.5 py-1 rounded-full text-[11px] font-bold border shadow-2xs',
                isApiOnline
                  ? 'bg-emerald-50 text-emerald-700 border-emerald-200/80'
                  : 'bg-amber-50 text-amber-700 border-amber-200/80'
              )}
              title={isApiOnline ? 'Colakin Security Studio API Online (Port 8027)' : 'Reconnecting to API'}
            >
              <span
                className={cn(
                  'w-2 h-2 rounded-full shrink-0',
                  isApiOnline ? 'bg-emerald-500 animate-pulse' : 'bg-amber-500'
                )}
              />
              <span className="hidden sm:inline">{isApiOnline ? 'API Online (8027)' : 'Connecting'}</span>
            </div>

            {/* Account & Profile Menu */}
            <DropdownMenu>
              <DropdownMenuTrigger asChild>
                <button
                  type="button"
                  aria-label="Account and session menu"
                  className="flex items-center gap-2 pl-2 border-l border-slate-200/80 cursor-pointer group touch-target rounded-xl pr-1 py-1 hover:bg-slate-50 transition-colors"
                >
                  <div className="w-8 h-8 rounded-full bg-blue-50 group-hover:bg-blue-100 border border-blue-200 flex items-center justify-center text-dex-blue font-bold text-xs transition-colors">
                    {userDisplayName.charAt(0).toUpperCase()}
                  </div>
                  <div className="hidden lg:block text-left">
                    <div className="flex items-center gap-1">
                      <span className="text-xs font-bold text-slate-900 leading-tight max-w-[110px] truncate">
                        {userDisplayName}
                      </span>
                      <ChevronDown className="w-3 h-3 text-slate-400" aria-hidden="true" />
                    </div>
                    <div className="text-[10px] text-slate-400 font-mono leading-tight max-w-[130px] truncate">
                      {user?.email || ''}
                    </div>
                  </div>
                </button>
              </DropdownMenuTrigger>
              <DropdownMenuContent
                align="end"
                className="w-64 p-2 rounded-2xl shadow-xl border border-slate-200/90"
              >
                <div className="px-3 py-2.5 bg-slate-50/90 rounded-xl mb-1.5 border border-slate-100">
                  <p className="text-xs font-bold text-slate-900">{userDisplayName}</p>
                  <p className="text-[11px] text-slate-500 font-mono truncate">{user?.email}</p>
                  <div className="mt-1.5 flex items-center gap-1.5 flex-wrap">
                    <span className="px-2 py-0.5 rounded-full text-[9px] font-bold bg-blue-50 text-dex-blue border border-blue-100">
                      {user?.role || 'Security Admin'}
                    </span>
                    <span className="px-2 py-0.5 rounded-full text-[9px] font-semibold bg-slate-100 text-slate-600">
                      {user?.workspace_tier || 'Enterprise'}
                    </span>
                  </div>
                </div>

                {activeSessionId && (
                  <>
                    <div className="px-2.5 py-2 rounded-xl bg-blue-50/50 border border-blue-100/80 flex items-center justify-between gap-2 mb-1">
                      <div className="min-w-0">
                        <span className="text-[10px] font-bold uppercase tracking-wider text-slate-400 flex items-center gap-1">
                          <Hash className="w-3 h-3 text-dex-blue" aria-hidden="true" />
                          Active Session
                        </span>
                        <p className="text-[11px] font-mono font-bold text-dex-blue truncate">
                          {activeSessionId}
                        </p>
                      </div>
                      <CopyButton
                        value={activeSessionId}
                        iconOnly
                        ariaLabel="Copy active session ID"
                      />
                    </div>
                    <DropdownMenuSeparator className="my-1" />
                  </>
                )}

                <DropdownMenuItem
                  onClick={handleLogout}
                  className="text-rose-600 focus:text-rose-700 focus:bg-rose-50 cursor-pointer rounded-xl font-semibold text-xs py-2.5 touch-target"
                >
                  <LogOut className="w-4 h-4 mr-2" aria-hidden="true" />
                  <span>Sign Out</span>
                </DropdownMenuItem>
              </DropdownMenuContent>
            </DropdownMenu>
          </div>
        </div>
      </header>

      {/* Main Content Area */}
      <main className="flex-1 w-full pb-20 md:pb-6">
        {viewMode === 'ingest' && (
          <CodeIngestion
            onOptimisticSessionStart={handleOptimisticSessionStart}
            onSessionCreated={(sid) => navigateView('workspace', { sessionId: sid })}
          />
        )}

        {viewMode === 'runs' && (
          <RecentRunsScreen
            sessions={recentSessions}
            onSelectSession={handleSelectRecentSession}
            onNewAudit={() => navigateView('ingest')}
            onRefresh={refreshRecentSessions}
            activeSessionId={activeSessionId}
            onTotalCountChange={setTotalRunsCount}
          />
        )}

        {viewMode === 'workspace' && (
          activeSessionId ? (
            <SecurityWorkspaceView
              key={activeSessionId}
              sessionId={activeSessionId}
              session={sessionData || undefined}
              initialSubtab={activeSubtab}
              onBackToIngest={handleResetToIngest}
              onSessionUpdated={(updated) => {
                setSessionData(updated);
                refreshRecentSessions();
              }}
            />
          ) : (
            <div className="flex flex-col items-center justify-center min-h-[50vh] gap-3 text-slate-500">
              <Loader2 className="w-8 h-8 animate-spin text-dex-blue" aria-hidden="true" />
              <p className="text-sm font-medium">Loading security workspace session...</p>
            </div>
          )
        )}
      </main>

      {/* Desktop Compact Footer */}
      <footer className="hidden md:block border-t border-slate-200/80 bg-white py-3.5 text-xs text-slate-500">
        <div className="max-w-[1440px] mx-auto px-6 flex items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <img
              src="/assets/dex-icon-blue.svg"
              alt=""
              aria-hidden="true"
              className="w-4 h-4 object-contain opacity-75"
            />
            <span>
              &copy; {new Date().getFullYear()} Colakin AI &bull; DeX Autonomous Security Engineering
            </span>
          </div>
          <span className="text-[11px] text-slate-400">
            Powered by Colakin CLI &bull; OWASP ASVS Attestation &bull; AST Self-Healing
          </span>
        </div>
      </footer>

      {/* Mobile Bottom Thumb-Zone Navigation Bar */}
      <nav
        aria-label="Mobile navigation"
        className="md:hidden fixed bottom-0 left-0 right-0 z-40 bg-white/95 backdrop-blur-md border-t border-slate-200/90 shadow-[0_-4px_20px_-4px_rgba(15,23,42,0.08)] mobile-bottom-bar pt-1.5"
      >
        <div className="grid grid-flow-col auto-cols-fr gap-1 max-w-md mx-auto">
          <button
            type="button"
            onClick={() => navigateView('ingest')}
            aria-current={viewMode === 'ingest' ? 'page' : undefined}
            className={cn(
              'relative flex flex-col items-center justify-center gap-0.5 py-1.5 px-2 rounded-xl text-[11px] font-bold transition-colors cursor-pointer min-h-[44px]',
              viewMode === 'ingest'
                ? 'text-dex-blue bg-blue-50/80'
                : 'text-slate-500 hover:text-slate-900'
            )}
          >
            {viewMode === 'ingest' && (
              <span className="w-6 h-0.5 rounded-full bg-dex-blue mb-0.5" aria-hidden="true" />
            )}
            <Sparkles className="w-4 h-4" aria-hidden="true" />
            <span>New Audit</span>
          </button>

          <button
            type="button"
            onClick={() => navigateView('runs')}
            aria-current={viewMode === 'runs' ? 'page' : undefined}
            className={cn(
              'relative flex flex-col items-center justify-center gap-0.5 py-1.5 px-2 rounded-xl text-[11px] font-bold transition-colors cursor-pointer min-h-[44px]',
              viewMode === 'runs'
                ? 'text-dex-blue bg-blue-50/80'
                : 'text-slate-500 hover:text-slate-900'
            )}
          >
            {viewMode === 'runs' && (
              <span className="w-6 h-0.5 rounded-full bg-dex-blue mb-0.5" aria-hidden="true" />
            )}
            <div className="relative">
              <History className="w-4 h-4" aria-hidden="true" />
              {(totalRunsCount !== null ? totalRunsCount : recentSessions.length) > 0 && (
                <span className="absolute -top-1.5 -right-2.5 min-w-[16px] h-4 px-1 rounded-full bg-dex-blue text-white text-[9px] font-mono font-extrabold flex items-center justify-center tabular-nums">
                  {totalRunsCount !== null ? totalRunsCount : recentSessions.length}
                </span>
              )}
            </div>
            <span>Recent Audits</span>
          </button>

          {activeSessionId && (
            <button
              type="button"
              onClick={() => navigateView('workspace')}
              aria-current={viewMode === 'workspace' ? 'page' : undefined}
              className={cn(
                'relative flex flex-col items-center justify-center gap-0.5 py-1.5 px-2 rounded-xl text-[11px] font-bold transition-colors cursor-pointer min-h-[44px]',
                viewMode === 'workspace'
                  ? 'text-dex-blue bg-blue-50/80'
                  : 'text-slate-500 hover:text-slate-900'
              )}
            >
              {viewMode === 'workspace' && (
                <span className="w-6 h-0.5 rounded-full bg-dex-blue mb-0.5" aria-hidden="true" />
              )}
              <Activity
                className={cn('w-4 h-4', viewMode === 'workspace' && 'animate-pulse')}
                aria-hidden="true"
              />
              <span>Workspace</span>
            </button>
          )}
        </div>
      </nav>
    </div>
  );
};

export default function App() {
  return (
    <ToastProvider>
      <AuthProvider>
        <SecurityAppContent />
      </AuthProvider>
    </ToastProvider>
  );
}
