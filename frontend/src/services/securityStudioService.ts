import type {
  SecuritySession,
  SecuritySpec,
  SecurityVulnerability,
  OwaspComplianceItem,
  AttackSurfaceData,
} from '../types/security';
import {
  prepareAleHeadersAndBody,
  parseAleResponseJson,
  clearServerKeyCache,
} from './encryptionService';

const API_BASE = '/api/v1';

interface RefreshSubscriber {
  resolve: (token: string) => void;
  reject: (err: any) => void;
}

let isRefreshing = false;
let refreshSubscribers: RefreshSubscriber[] = [];

function subscribeTokenRefresh(resolve: (token: string) => void, reject: (err: any) => void) {
  refreshSubscribers.push({ resolve, reject });
}

function onRefreshed(token: string) {
  refreshSubscribers.forEach((sub) => {
    try {
      sub.resolve(token);
    } catch {
      // ignore
    }
  });
  refreshSubscribers = [];
}

function onRefreshFailed(err: any) {
  refreshSubscribers.forEach((sub) => {
    try {
      sub.reject(err);
    } catch {
      // ignore
    }
  });
  refreshSubscribers = [];
}

export function handleSessionEnded() {
  localStorage.removeItem('dex_token');
  localStorage.removeItem('dex_access_token');
  localStorage.removeItem('dex_qa_token');
  localStorage.removeItem('dex_refresh_token');
  localStorage.removeItem('dex_user');
  localStorage.removeItem('dex_auth_expires_at');
  window.dispatchEvent(new CustomEvent('dex:session_ended'));
}

function getStoredToken(): string | null {
  return (
    localStorage.getItem('dex_token') ||
    localStorage.getItem('dex_access_token') ||
    localStorage.getItem('dex_qa_token')
  );
}

function getAuthHeaders(): HeadersInit {
  const token = getStoredToken();
  const headers: Record<string, string> = {
    Accept: 'application/json',
  };
  if (token) {
    headers['Authorization'] = `Bearer ${token}`;
  }
  return headers;
}

async function fetchWithAle(
  url: string,
  options: RequestInit = {},
  aleOpts: { skipRequestEncryption?: boolean; skipResponseEncryption?: boolean } = {}
): Promise<Response> {
  const method = (options.method || 'GET').toUpperCase();
  const isFormData = typeof FormData !== 'undefined' && options.body instanceof FormData;
  const baseHeaders: Record<string, string> = {
    ...(getAuthHeaders() as Record<string, string>),
    ...(!isFormData && options.body !== undefined ? { 'Content-Type': 'application/json' } : {}),
    ...((options.headers as Record<string, string>) || {}),
  };

  let prepared = await prepareAleHeadersAndBody(API_BASE, method, baseHeaders, options.body, aleOpts);
  let response = await fetch(url, {
    ...options,
    method,
    credentials: options.credentials || 'include',
    headers: prepared.headers,
    body: prepared.body,
  });

  if (response.status === 400 && prepared.payloadEncrypted) {
    const errBody = await response.clone().json().catch(() => ({}));
    if (errBody?.error === 'ALE_DECRYPTION_FAILED') {
      clearServerKeyCache();
      prepared = await prepareAleHeadersAndBody(API_BASE, method, baseHeaders, options.body, aleOpts);
      response = await fetch(url, {
        ...options,
        method,
        credentials: options.credentials || 'include',
        headers: prepared.headers,
        body: prepared.body,
      });
    }
  }

  return response;
}

export async function refreshTokenApi(refreshToken?: string) {
  const token = refreshToken || localStorage.getItem('dex_refresh_token');
  if (!token) {
    throw new Error('No refresh token available');
  }

  const response = await fetchWithAle(`${API_BASE}/auth/refresh`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ refresh_token: token }),
  });

  if (!response.ok) {
    const errJson = await response.json().catch(() => ({}));
    throw new Error(errJson.detail || `Token refresh failed (${response.status})`);
  }

  const data = await parseAleResponseJson<any>(response);
  if (data?.access_token) {
    localStorage.setItem('dex_token', data.access_token);
    localStorage.setItem('dex_access_token', data.access_token);
    localStorage.setItem('dex_qa_token', data.access_token);
    if (data.refresh_token) {
      localStorage.setItem('dex_refresh_token', data.refresh_token);
    }
    if (data.expires_in) {
      localStorage.setItem('dex_auth_expires_at', String(Date.now() + data.expires_in * 1000));
    }
  }
  return data;
}

async function tryRefreshAccessToken(): Promise<string> {
  const refreshToken = localStorage.getItem('dex_refresh_token');
  if (!refreshToken) {
    handleSessionEnded();
    throw new Error('Authentication required.');
  }

  if (!isRefreshing) {
    isRefreshing = true;
    try {
      const data = await refreshTokenApi(refreshToken);
      isRefreshing = false;
      onRefreshed(data.access_token);
      return data.access_token;
    } catch (err) {
      isRefreshing = false;
      handleSessionEnded();
      onRefreshFailed(err);
      throw err;
    }
  }

  return new Promise<string>((resolve, reject) => {
    subscribeTokenRefresh(resolve, reject);
  });
}

async function request<T>(url: string, options: RequestInit = {}): Promise<T> {
  const response = await fetchWithAle(url, options);

  if (response.status === 401) {
    const isAuthEndpoint = url.includes('/auth/login') || url.includes('/auth/register');
    if (isAuthEndpoint) {
      const errJson = await response.json().catch(() => ({}));
      const msg = typeof errJson.detail === 'string' ? errJson.detail : 'Authentication failed.';
      throw new Error(msg);
    }
    if (url.includes('/auth/refresh')) {
      handleSessionEnded();
      throw new Error('Session expired. Please sign in again.');
    }

    await tryRefreshAccessToken();
    const retryResponse = await fetchWithAle(url, options);
    if (!retryResponse.ok) {
      const retryErr = await retryResponse.json().catch(() => ({}));
      const msg =
        typeof retryErr.detail === 'string'
          ? retryErr.detail
          : `HTTP ${retryResponse.status}: ${retryResponse.statusText}`;
      throw new Error(msg);
    }
    return parseAleResponseJson<T>(retryResponse);
  }

  if (!response.ok) {
    let errorDetail = `HTTP ${response.status}: ${response.statusText}`;
    try {
      const errJson = await response.json();
      if (errJson.detail) {
        errorDetail = typeof errJson.detail === 'string' ? errJson.detail : JSON.stringify(errJson.detail);
      } else if (errJson.message) {
        errorDetail = String(errJson.message);
      }
    } catch {
      // ignore
    }
    throw new Error(errorDetail);
  }

  return parseAleResponseJson<T>(response);
}

// ── Auth Services ────────────────────────────────────────────────────────────
export async function loginApi(email: string, password: string, remember_me: boolean = false) {
  return request<any>(`${API_BASE}/auth/login`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ email, password, remember_me }),
  });
}

export async function registerApi(payload: any) {
  return request<any>(`${API_BASE}/auth/register`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
}

export async function fetchCurrentUser() {
  return request<any>(`${API_BASE}/auth/me`);
}

export async function logoutApi() {
  try {
    if (getStoredToken()) {
      await fetchWithAle(`${API_BASE}/auth/logout`, { method: 'POST' }, { skipResponseEncryption: true });
    }
  } catch {
    // ignore logout network errors
  } finally {
    handleSessionEnded();
  }
}

// ── Projects Discovery ───────────────────────────────────────────────────────
export async function fetchDexProjects(q: string = '', status: string = 'all') {
  const params = new URLSearchParams();
  if (q) params.set('q', q);
  if (status !== 'all') params.set('status', status);
  return request<any[]>(`${API_BASE}/security/projects?${params.toString()}`);
}

// ── Session Creation ─────────────────────────────────────────────────────────
export async function createDexProjectSession(payload: {
  project_id: number;
  app_url?: string;
  backend_url?: string;
  scan_mode?: string;
  max_budget?: number;
}) {
  return request<any>(`${API_BASE}/security/sessions/dex-project`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
}

export async function uploadZipSession(formData: FormData) {
  let res = await fetchWithAle(
    `${API_BASE}/security/sessions/upload`,
    {
      method: 'POST',
      body: formData,
    },
    { skipRequestEncryption: true }
  );

  if (res.status === 401) {
    await tryRefreshAccessToken();
    res = await fetchWithAle(
      `${API_BASE}/security/sessions/upload`,
      {
        method: 'POST',
        body: formData,
      },
      { skipRequestEncryption: true }
    );
  }

  if (!res.ok) {
    const err = await res.json().catch(() => ({}));
    throw new Error(err.detail || 'Upload failed');
  }
  return parseAleResponseJson<any>(res);
}

// ── Authenticated SSE Log Streaming (Kong Bearer + Refresh Retry) ────────────
export function subscribeSecurityLogs(
  sessionId: string,
  onEvent: (data: any) => void,
  onError?: (err: Error) => void
): () => void {
  const controller = new AbortController();

  (async () => {
    const url = `${API_BASE}/security/sessions/${encodeURIComponent(sessionId)}/stream`;
    let retried = false;

    while (!controller.signal.aborted) {
      try {
        const token = getStoredToken();
        const headers: Record<string, string> = {
          Accept: 'text/event-stream',
          'Cache-Control': 'no-cache',
        };
        if (token) {
          headers['Authorization'] = `Bearer ${token}`;
        }

        const resp = await fetch(url, {
          method: 'GET',
          headers,
          credentials: 'include',
          signal: controller.signal,
        });

        if (resp.status === 401 && !retried) {
          retried = true;
          await tryRefreshAccessToken();
          continue;
        }

        if (!resp.ok || !resp.body) {
          throw new Error(`Stream connection failed (${resp.status})`);
        }

        const reader = resp.body.getReader();
        const decoder = new TextDecoder();
        let buffer = '';

        while (!controller.signal.aborted) {
          const { value, done } = await reader.read();
          if (done) break;
          buffer += decoder.decode(value, { stream: true });
          const frames = buffer.split(/\r?\n\r?\n/);
          buffer = frames.pop() || '';

          for (const frame of frames) {
            const dataLines = frame
              .split(/\r?\n/)
              .filter((line) => line.startsWith('data:'))
              .map((line) => line.slice(5).trimStart());
            if (!dataLines.length) continue;
            const rawData = dataLines.join('\n');
            try {
              onEvent(JSON.parse(rawData));
            } catch {
              // ignore heartbeat / non-JSON SSE frames
            }
          }
        }
        break;
      } catch (err) {
        if (controller.signal.aborted) break;
        if (onError) {
          onError(err instanceof Error ? err : new Error(String(err)));
        }
        break;
      }
    }
  })();

  return () => controller.abort();
}

export async function createGitSession(payload: {
  repo_url: string;
  branch?: string;
  github_token?: string;
  app_url?: string;
  backend_url?: string;
  scan_mode?: string;
  max_budget?: number;
}) {
  return request<any>(`${API_BASE}/security/sessions/git`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
}

// ── Sessions Management ──────────────────────────────────────────────────────
export async function fetchSessions(q: string = '', status: string = 'all', limit: number = 50, offset: number = 0) {
  const params = new URLSearchParams();
  if (q) params.set('q', q);
  if (status !== 'all') params.set('status', status);
  params.set('limit', String(limit));
  params.set('offset', String(offset));
  return request<SecuritySession[]>(`${API_BASE}/security/sessions?${params.toString()}`);
}

export async function fetchSession(sessionId: string) {
  return request<SecuritySession>(`${API_BASE}/security/sessions/${sessionId}`);
}

export async function deleteSession(sessionId: string) {
  return request<{ deleted: boolean }>(`${API_BASE}/security/sessions/${sessionId}`, {
    method: 'DELETE',
  });
}

export async function deleteBatchSessions(sessionIds: string[]) {
  return request<{ deleted_count: number }>(`${API_BASE}/security/sessions/batch-delete`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ session_ids: sessionIds }),
  });
}

// ── Pipeline & Stages ────────────────────────────────────────────────────────
export async function runSecurityPipeline(sessionId: string, payload?: { scan_mode?: string; max_budget?: number }) {
  return request<any>(`${API_BASE}/security/sessions/${sessionId}/run`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload || {}),
  });
}

export interface AutoFixPullRequestInfo {
  title?: string;
  body?: string;
  branch_name?: string;
  base_branch?: string;
  head?: string;
  base?: string;
  merged?: boolean;
  merge_commit_sha?: string | null;
  number?: number | null;
  url?: string | null;
  html_url?: string | null;
  status?: string;
  reason?: string;
}

export interface AutoFixResultPayload {
  status: 'completed' | 'success' | 'partial' | 'noop' | 'failed' | 'error';
  applied?: boolean;
  diffs?: string[];
  remediated_count?: number;
  total_defects?: number;
  modified_files?: string[];
  patches?: Array<{ file: string; diff: string; applied_at: string }>;
  branch_name?: string | null;
  base_branch?: string | null;
  commit_sha?: string | null;
  deployed?: boolean;
  pr?: AutoFixPullRequestInfo | null;
  verdict?: string;
  message?: string;
}

export interface AutoFixJobStatusResponse {
  job_id: string;
  session_id: string;
  mode: 'single' | 'all';
  status: 'running' | 'completed' | 'failed';
  phase: number;
  phase_label: string;
  remediated_count: number;
  total_defects: number;
  modified_files: string[];
  branch_name?: string | null;
  base_branch?: string | null;
  commit_sha?: string | null;
  deployed?: boolean;
  pr?: AutoFixPullRequestInfo | null;
  result?: AutoFixResultPayload | null;
  error?: string | null;
  logs?: string[];
  next_line?: number;
}

export type AutoFixProgressCallback = (
  newLogs: string[],
  nextLine?: number,
  modifiedFiles?: string[],
  meta?: {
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

export async function pollAutoFixJob(
  sessionId: string,
  initial: AutoFixJobStatusResponse,
  onLogs?: AutoFixProgressCallback
): Promise<AutoFixResultPayload> {
  const jobId = initial.job_id;
  let sinceLine = 0;
  const pollIntervalMs = 750;
  const maxAttempts = 400;

  for (let attempt = 0; attempt < maxAttempts; attempt++) {
    const job = await request<AutoFixJobStatusResponse>(
      `${API_BASE}/security/sessions/${sessionId}/autofix/jobs/${encodeURIComponent(jobId)}?since_line=${sinceLine}`
    );

    if (job.logs && job.logs.length > 0) {
      if (typeof job.next_line === 'number') {
        sinceLine = job.next_line;
      } else {
        sinceLine += job.logs.length;
      }
      onLogs?.(job.logs, sinceLine, job.modified_files, {
        phase: job.phase,
        phaseLabel: job.phase_label,
        remediatedCount: job.remediated_count,
        totalDefects: job.total_defects,
        branchName: job.branch_name,
        commitSha: job.commit_sha,
        deployed: job.deployed,
        pr: job.pr,
      });
    } else {
      onLogs?.([], sinceLine, job.modified_files, {
        phase: job.phase,
        phaseLabel: job.phase_label,
        remediatedCount: job.remediated_count,
        totalDefects: job.total_defects,
        branchName: job.branch_name,
        commitSha: job.commit_sha,
        deployed: job.deployed,
        pr: job.pr,
      });
    }

    if (job.status === 'completed') {
      return (
        job.result || {
          status: 'completed',
          applied: (job.modified_files || []).length > 0,
          remediated_count: job.remediated_count,
          modified_files: job.modified_files,
          branch_name: job.branch_name,
          base_branch: job.base_branch,
          commit_sha: job.commit_sha,
          deployed: job.deployed,
          pr: job.pr,
        }
      );
    }
    if (job.status === 'failed') {
      throw new Error(job.error || 'Autonomous auto-fix failed');
    }

    await new Promise((resolve) => setTimeout(resolve, pollIntervalMs));
  }

  throw new Error('Auto-fix job timed out');
}

export async function autoFixSession(
  sessionId: string,
  vulnIds?: string[],
  onLogs?: AutoFixProgressCallback
): Promise<AutoFixResultPayload> {
  const initial = await request<AutoFixJobStatusResponse>(`${API_BASE}/security/sessions/${sessionId}/autofix`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ vulnerability_ids: vulnIds }),
  });
  if (initial && initial.job_id) {
    return pollAutoFixJob(sessionId, initial, onLogs);
  }
  return initial as any;
}

export async function autoFixAllSession(
  sessionId: string,
  onLogs?: AutoFixProgressCallback
): Promise<AutoFixResultPayload> {
  const initial = await request<AutoFixJobStatusResponse>(`${API_BASE}/security/sessions/${sessionId}/autofix/all`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
  });
  if (initial && initial.job_id) {
    return pollAutoFixJob(sessionId, initial, onLogs);
  }
  return initial as any;
}

export const triggerAutoFix = autoFixSession;

export async function verifyFixes(sessionId: string) {
  return request<any>(`${API_BASE}/security/sessions/${sessionId}/verify`, {
    method: 'POST',
  });
}

// ── Data & Artifacts ─────────────────────────────────────────────────────────
export async function fetchSpecs(sessionId: string) {
  return request<SecuritySpec[]>(`${API_BASE}/security/sessions/${sessionId}/specs`);
}

export async function fetchVulnerabilities(sessionId: string) {
  return request<SecurityVulnerability[]>(`${API_BASE}/security/sessions/${sessionId}/vulnerabilities`);
}

export async function fetchDefectPackage(sessionId: string) {
  return request<any>(`${API_BASE}/security/sessions/${sessionId}/defect-package`);
}

export async function fetchSarif(sessionId: string) {
  return request<any>(`${API_BASE}/security/sessions/${sessionId}/sarif`);
}

export async function fetchOwasp(sessionId: string) {
  return request<OwaspComplianceItem[]>(`${API_BASE}/security/sessions/${sessionId}/owasp`);
}

export async function fetchSurface(sessionId: string) {
  return request<AttackSurfaceData[]>(`${API_BASE}/security/sessions/${sessionId}/surface`);
}

export async function fetchReport(sessionId: string, format: 'json' | 'html' | 'md' = 'json') {
  if (format === 'html' || format === 'md') {
    const res = await fetch(`${API_BASE}/security/sessions/${sessionId}/report?format=${format}`, {
      headers: getAuthHeaders(),
    });
    return res.text();
  }
  return request<any>(`${API_BASE}/security/sessions/${sessionId}/report`);
}

// ── Health & Diagnostics ─────────────────────────────────────────────────────
export async function pingHealthApi(): Promise<boolean> {
  try {
    const resp = await fetch(`${API_BASE}/health`, { method: 'GET' });
    return resp.ok;
  } catch {
    return false;
  }
}

export function createOptimisticSecurityDraft(partial: {
  project_name?: string;
  source_type: 'dex_project' | 'zip' | 'git';
  app_url?: string;
  backend_url?: string;
  scan_mode?: string;
}): SecuritySession {
  const optId = `opt_${Date.now().toString(36)}_${Math.random().toString(36).substring(2, 6)}`;
  return {
    session_id: optId,
    source_type: partial.source_type,
    project_name: partial.project_name || 'Autonomous Security Target',
    app_url: partial.app_url || 'http://localhost:5173',
    backend_url: partial.backend_url || 'http://localhost:8000',
    status: 'running',
    progress: 10,
    verdict: 'PENDING',
    score: 100,
    grade: 'A',
    quality_gate: 'PASS',
    scan_mode: partial.scan_mode || 'quick',
    created_at: new Date().toISOString(),
    results: {
      specs: [],
      vulnerabilities: [],
      summary: {
        critical: 0,
        high: 0,
        medium: 0,
        low: 0,
        fixed: 0,
        total: 0,
        score: 100,
        grade: 'A',
      },
      owasp: [],
      attack_surface: [],
    },
  };
}
