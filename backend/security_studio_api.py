"""
security_studio_api.py
────────────────────────────────────────────────────────────────────────
FastAPI HTTP & Server-Sent Events (SSE) server for Standalone Security Studio.
Port: 8027
Dedicated Database: dex_security_studio (PostgreSQL with SQLite fallback)

Features:
  - DeX App-Based Auth (Login, Register, Refresh, Me, Logout)
  - DeX Projects Listing with Build-Completed Gating
  - Multi-source Ingestion: DeX Project, ZIP Upload, GitHub Shallow Clone
  - Sub-100ms Real-Time SSE Log Streaming
  - 4-Stage Security Verification Pipeline (Specs, Pentest SAST/DAST, Attestation/SARIF, Surgical Auto-Fix)
"""
from __future__ import annotations

import asyncio
import contextvars
import io
import json
import os
import re
import shutil
import sys
import threading
import time
import urllib.parse
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from fastapi import Depends, FastAPI, File, Form, HTTPException, Request, Response, UploadFile, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse, PlainTextResponse, StreamingResponse
from pydantic import BaseModel
from starlette.concurrency import run_in_threadpool

BACKEND_DIR = Path(__file__).resolve().parent
STANDALONE_ROOT = BACKEND_DIR.parent
DEX_ROOT = Path(os.getenv("DEX_ROOT", str(STANDALONE_ROOT.parent)))

if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

try:
    from dotenv import load_dotenv
    env_file = STANDALONE_ROOT / ".env"
    if env_file.exists():
        load_dotenv(dotenv_path=env_file)
    dex_env = DEX_ROOT / "backend" / ".env"
    if dex_env.exists():
        load_dotenv(dotenv_path=dex_env)
except ImportError:
    pass

from auth import (
    LoginRequest,
    RegisterRequest,
    RefreshTokenRequest,
    LoginResponse,
    UserProfile,
    authenticate_user,
    register_user,
    create_access_token,
    get_current_user,
    get_optional_user,
    decode_token,
    revoke_token,
    is_revoked,
    login_blocked,
    record_login_failure,
    clear_login_failures,
    query_dex_db,
    fetch_dex_core_api,
    get_dex_core_service_token,
    ACCESS_TOKEN_EXPIRE_MINUTES,
    REMEMBER_ME_DAYS,
)
from db import db
from report_generator import generate_html_report, generate_markdown_report
from security_studio_engine import (
    security_studio_engine,
    resolve_project_ports,
    is_vm_port_open,
    find_project_workspace_paths,
    format_dex_workspace_display_path,
    safe_exists,
    safe_is_dir,
    safe_iterdir,
    safe_read_text,
)

PROJECTS_DOCS_DIR = DEX_ROOT / "projects_docs"
PROJECTS_WORKSPACES_DIR = DEX_ROOT / "projects_workspaces"

# ── Auth Guard & Whitelisting ────────────────────────────────────────────────
_current_user_var: contextvars.ContextVar = contextvars.ContextVar("security_current_user", default=None)
_PUBLIC_SUFFIXES = (
    "/health",
    "/v1/meta",
    "/v1/meta/public-key",
    "/metrics",
    "/auth/login",
    "/auth/register",
    "/auth/refresh",
    "/auth/logout",
)


async def _auth_guard(request: Request):
    path = request.url.path.rstrip("/")
    if request.method == "OPTIONS" or path.endswith(_PUBLIC_SUFFIXES) or path in ("/docs", "/openapi.json", "/redoc"):
        return
    if path.endswith("/report") or "/download/" in path:
        strict_artifacts = os.getenv("REQUIRE_STRICT_ARTIFACT_AUTH", "false").strip().lower() in ("true", "1", "yes")
        if strict_artifacts:
            user = await run_in_threadpool(get_current_user, request, None)
            _current_user_var.set(user)
            return
        try:
            user = await run_in_threadpool(get_current_user, request, None)
            _current_user_var.set(user)
        except Exception:
            _current_user_var.set(None)
        return
    user = await run_in_threadpool(get_current_user, request, None)
    _current_user_var.set(user)


def _is_super(user) -> bool:
    return bool(user) and "super admin" in str(getattr(user, "role", "")).lower()


def _owned_session(session_id: str) -> Dict[str, Any]:
    """Loads a session the caller may access; returns 404 when missing or owned by another user."""
    s = security_studio_engine.get_session(session_id)
    if not s:
        raise HTTPException(status_code=404, detail=f"Security session '{session_id}' not found.")
    user = _current_user_var.get()
    if user and not _is_super(user):
        owner = str(s.get("created_by") or "").strip().lower()
        if owner and owner != str(user.email).strip().lower():
            raise HTTPException(status_code=404, detail=f"Security session '{session_id}' not found.")
    return s


app = FastAPI(
    title="DeX Standalone Security Studio API",
    description="Autonomous 4-Stage Security Verification, Pentest, and Auto-Fix Engine",
    version="2.1.0",
    dependencies=[Depends(_auth_guard)],
    docs_url="/docs",
    openapi_url="/openapi.json",
)

from core.ale_middleware import ALEMiddleware
app.add_middleware(ALEMiddleware)


# ── Security Headers Middleware ──────────────────────────────────────────────
@app.middleware("http")
async def _security_headers(request: Request, call_next):
    resp = await call_next(request)
    resp.headers.setdefault("X-Content-Type-Options", "nosniff")
    resp.headers.setdefault("X-Frame-Options", "DENY")
    resp.headers.setdefault("Referrer-Policy", "no-referrer")
    resp.headers.setdefault("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")
    if request.url.scheme == "https":
        resp.headers.setdefault("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
    return resp

# ── CORS Middleware ──────────────────────────────────────────────────────────
cors_origins_env = os.environ.get("CORS_ORIGINS", "")
allowed_origins = [
    "http://localhost:5178",
    "http://127.0.0.1:5178",
    "http://localhost:8027",
    "http://127.0.0.1:8027",
    "http://localhost:5174",
    "http://localhost:8010",
    "http://localhost:8000",
    "http://localhost:2302",
    "https://dex-security.colakin.com",
    "https://dex-security-backend.colakin.com",
    "https://dex-app.colakin.com",
    "https://dex-api.colakin.com",
]
if cors_origins_env:
    try:
        parsed = json.loads(cors_origins_env)
        if isinstance(parsed, list):
            allowed_origins.extend(parsed)
    except Exception:
        allowed_origins.extend([o.strip() for o in cors_origins_env.split(",") if o.strip()])

app.add_middleware(
    CORSMiddleware,
    allow_origins=list(dict.fromkeys(allowed_origins)),
    allow_origin_regex=r"(?:https://([a-z0-9-]+\.)*colakin\.com|https?://(?:localhost|127\.0\.0\.1|150\.230\.41\.134):[0-9]{4,5})",
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
    expose_headers=[
        "X-Request-ID",
        "x-request-id",
        "X-Encrypted-Response",
        "x-encrypted-response",
        "Authorization",
    ],
)


# ── Request / Response Models ────────────────────────────────────────────────
class CreateDexProjectSessionRequest(BaseModel):
    project_id: int
    app_url: Optional[str] = None
    backend_url: Optional[str] = None
    scan_mode: Optional[str] = "quick"
    max_budget: Optional[float] = 5.0
    auth: Optional[bool] = False
    security_user: Optional[str] = None
    security_pass: Optional[str] = None
    instruction: Optional[str] = None
    auto_start: Optional[bool] = True


class CreateGitSessionRequest(BaseModel):
    repo_url: str
    branch: Optional[str] = None
    github_token: Optional[str] = None
    app_url: Optional[str] = None
    backend_url: Optional[str] = None
    scan_mode: Optional[str] = "quick"
    max_budget: Optional[float] = 5.0
    auto_start: Optional[bool] = True


class RunSessionRequest(BaseModel):
    scan_mode: Optional[str] = "quick"
    max_budget: Optional[float] = 5.0
    auto_fix_enabled: Optional[bool] = False


class AutoFixRequest(BaseModel):
    vulnerability_ids: Optional[List[str]] = None
    issue_description: Optional[str] = None
    branch_name: Optional[str] = None
    target_branch: Optional[str] = "main"


class BatchDeleteRequest(BaseModel):
    session_ids: List[str]


# ── Health, ALE Meta & Diagnostics ────────────────────────────────────────────
@app.get("/api/health")
@app.get("/api/v1/health")
@app.get("/health")
def get_health():
    return {
        "status": "online",
        "service": "DeX Standalone Security Studio API",
        "version": "2.1.0",
        "database": "PostgreSQL (dex_security_studio)" if db.is_postgres else "SQLite Fallback",
        "postgres_connected": db.is_postgres,
        "dex_root_connected": DEX_ROOT.exists(),
        "ale_enforced": os.getenv("ENFORCE_ALE", "false").strip().lower() in ("true", "1", "yes"),
        "timestamp": datetime.utcnow().isoformat() + "Z",
    }


@app.get("/v1/meta/public-key", tags=["Security"])
@app.get("/v1/meta", tags=["Security"])
@app.get("/api/v1/meta/public-key", tags=["Security"])
@app.get("/api/v1/meta", tags=["Security"])
def get_public_key_meta():
    """Exposes active Server RSA Public Key for client-side Application Layer Encryption (ALE)."""
    from core.encryption import encryption_service
    return {
        "public_key": encryption_service.get_public_key_pem(),
        "algorithm": "RSA-OAEP-SHA256",
        "key_size": 2048,
        "symmetric_cipher": "AES-256-GCM",
        "version": encryption_service.key_version,
        "status": "active",
    }


@app.get("/metrics", tags=["Observability"])
def get_metrics():
    """Prometheus / health metrics endpoint for Kong API Gateway and monitoring."""
    return {
        "status": "ok",
        "service": "DeX Standalone Security Studio API",
        "version": "2.1.0",
    }


def _set_auth_cookie(response: Response, token: str, max_age: int):
    response.set_cookie(
        key="dex_token",
        value=token,
        max_age=max_age,
        httponly=True,
        samesite="lax",
        path="/",
    )


# ── Authentication Endpoints ──────────────────────────────────────────────────
@app.post("/api/v1/auth/login", response_model=LoginResponse)
@app.post("/api/auth/login", response_model=LoginResponse)
def login(req: LoginRequest, request: Request, response: Response):
    client_ip = request.client.host if request and request.client else "unknown"
    rl_key = f"{client_ip}|{(req.email or '').strip().lower()}"
    if login_blocked(rl_key):
        raise HTTPException(status_code=429, detail="Too many failed sign-in attempts. Try again in 5 minutes.")

    user_dict, token = authenticate_user(req.email, req.password, remember_me=bool(req.remember_me))
    if not user_dict or not token:
        record_login_failure(rl_key)
        raise HTTPException(status_code=401, detail="Invalid email or password.")
    clear_login_failures(rl_key)

    upstream_refresh = user_dict.pop("_upstream_refresh_token", None) if isinstance(user_dict, dict) else None
    expires_in = (REMEMBER_ME_DAYS * 86400) if req.remember_me else (ACCESS_TOKEN_EXPIRE_MINUTES * 60)
    _set_auth_cookie(response, token, expires_in)
    return LoginResponse(
        access_token=token,
        token_type="bearer",
        expires_in=expires_in,
        user=user_dict,
        refresh_token=upstream_refresh or token,
    )


@app.post("/api/v1/auth/register", response_model=LoginResponse)
@app.post("/api/auth/register", response_model=LoginResponse)
def register(req: RegisterRequest, response: Response):
    user_dict, token = register_user(req)
    expires_in = 86400 * 7
    _set_auth_cookie(response, token, expires_in)
    return LoginResponse(
        access_token=token,
        token_type="bearer",
        expires_in=expires_in,
        user=user_dict,
        refresh_token=token,
    )


@app.post("/api/v1/auth/refresh", response_model=LoginResponse)
@app.post("/api/auth/refresh", response_model=LoginResponse)
def refresh_token(req: RefreshTokenRequest, response: Response):
    if req and req.refresh_token and not is_revoked(req.refresh_token):
        try:
            from core.keycloak_validator import refresh_keycloak_token
            kc_tokens = refresh_keycloak_token(req.refresh_token)
            if kc_tokens and kc_tokens.get("access_token"):
                kc_access = kc_tokens["access_token"]
                kc_claims = decode_token(kc_access)
                if kc_claims:
                    user_dict = {
                        "id": kc_claims.get("user_id") or 1,
                        "email": kc_claims.get("email") or kc_claims.get("preferred_username") or kc_claims.get("sub"),
                        "name": kc_claims.get("name") or "",
                        "role": (kc_claims.get("realm_access", {}) or {}).get("roles", ["User"])[0] if isinstance((kc_claims.get("realm_access", {}) or {}).get("roles"), list) and (kc_claims.get("realm_access", {}) or {}).get("roles") else "User",
                    }
                    expires_in = int(kc_tokens.get("expires_in") or (ACCESS_TOKEN_EXPIRE_MINUTES * 60))
                    _set_auth_cookie(response, kc_access, expires_in)
                    return LoginResponse(
                        access_token=kc_access,
                        token_type="bearer",
                        expires_in=expires_in,
                        user=user_dict,
                        refresh_token=kc_tokens.get("refresh_token") or req.refresh_token,
                    )
        except Exception:
            pass

    claims = decode_token(req.refresh_token) if req and req.refresh_token else None
    if not claims or is_revoked(req.refresh_token):
        raise HTTPException(status_code=401, detail="Invalid session token.")
    user_dict = {
        "id": claims.get("user_id"),
        "email": claims.get("email") or claims.get("sub"),
        "name": claims.get("name") or "",
        "role": claims.get("role") or "User",
    }
    expires_in = ACCESS_TOKEN_EXPIRE_MINUTES * 60
    token = create_access_token(
        user_dict,
        remember_me=bool(claims.get("remember_me")),
        sid=claims.get("sid") or claims.get("session_state"),
    )
    _set_auth_cookie(response, token, expires_in)
    return LoginResponse(
        access_token=token,
        token_type="bearer",
        expires_in=expires_in,
        user=user_dict,
        refresh_token=token,
    )


@app.get("/api/v1/auth/me", response_model=UserProfile)
@app.get("/api/auth/me", response_model=UserProfile)
def get_me(current_user: UserProfile = Depends(get_current_user)):
    return current_user


@app.post("/api/v1/auth/logout")
@app.post("/api/auth/logout")
def logout(request: Request, response: Response):
    auth_hdr = request.headers.get("Authorization") or ""
    token = auth_hdr.split(" ", 1)[1].strip() if auth_hdr.lower().startswith("bearer ") else request.cookies.get("dex_token")
    if token:
        claims = decode_token(token)
        revoke_token(token)
        if claims and (claims.get("email") or claims.get("sub")) and (claims.get("sid") or claims.get("session_state")):
            try:
                from core.keycloak_validator import logout_keycloak_user
                logout_keycloak_user(str(claims.get("email") or claims.get("sub")))
            except Exception:
                pass
    response.delete_cookie(key="dex_token", path="/")
    return {"status": "logged_out"}


# ── DeX Projects Listing (4-Tier Discovery & Optimistic Security Readiness) ───
_dex_projects_cache: Dict[str, Any] = {}


def sanitize_github_url(url: Optional[str], project_name: str = "") -> Optional[str]:
    """Cleans up repository URLs, removing wireframe identifiers and trailing git extensions."""
    if not url:
        return None
    url_str = str(url).strip()
    if not url_str or not (url_str.startswith("http://") or url_str.startswith("https://")):
        return None
    url_str = url_str.rstrip("/").removesuffix(".git")
    cleaned = re.sub(r"-wireframe-\d+(?:-\d+)?", "", url_str, flags=re.IGNORECASE)
    cleaned = re.sub(r"-wireframe", "", cleaned, flags=re.IGNORECASE)
    return cleaned


def evaluate_project_build(
    project_id_or_row: Any,
    p_row_opt: Optional[Dict[str, Any]] = None,
) -> Tuple[bool, str, str, Optional[str], Optional[str], Optional[str]]:
    """
    Evaluates whether a DeX project has completed its build and has an active deployment.
    Accepts either (project_id, p_row) or (p_row,).
    Returns (is_build_completed, build_status, build_type, app_url, backend_url, source_dir).
    """
    if isinstance(project_id_or_row, dict):
        p_row = project_id_or_row
        project_id = int(p_row.get("id") or 0)
    else:
        project_id = int(project_id_or_row or 0)
        p_row = p_row_opt or {}

    raw_status = (p_row.get("status") or "").strip().lower()
    p_name = p_row.get("name") or f"project_{project_id}"
    workspace_path = (p_row.get("workspace_path") or "").strip()
    vm_host = os.getenv("COLAKIN_VM_HOST", "150.230.41.134")

    f_port, b_port = resolve_project_ports(project_id, p_name)

    workspace_dirs = find_project_workspace_paths(
        project_id,
        p_name,
        workspace_path=workspace_path,
        org_id=p_row.get("organization_id"),
    )

    source_dir: Optional[str] = None
    for wdir in workspace_dirs:
        if wdir and safe_exists(wdir) and safe_is_dir(wdir):
            source_dir = str(wdir)
            try:
                dep_json = wdir / "deployment.json"
                if safe_exists(dep_json):
                    raw = safe_read_text(dep_json)
                    if raw:
                        d_data = json.loads(raw)
                        f_cand = (d_data.get("frontend") or {}).get("port")
                        b_cand = (d_data.get("backend") or {}).get("port")
                        if f_cand:
                            f_port = int(f_cand)
                        if b_cand:
                            b_port = int(b_cand)
            except Exception:
                pass
            break

    if not source_dir:
        doc_dir = PROJECTS_DOCS_DIR / str(project_id)
        if safe_exists(doc_dir):
            source_dir = str(doc_dir)

    # Check route_url / frontend_url / app_url / vercel_url (STRICTLY NO WIREFRAME URL)
    raw_vercel = ""
    for cand_url in [
        p_row.get("route_url"),
        p_row.get("frontend_url"),
        p_row.get("app_url"),
        p_row.get("vercel_url"),
        p_row.get("preview_url"),
    ]:
        if cand_url and isinstance(cand_url, str):
            c_str = cand_url.strip()
            if (c_str.startswith("http://") or c_str.startswith("https://")) and "wireframe" not in c_str.lower():
                raw_vercel = c_str
                break

    valid_deployed_url: Optional[str] = None
    if raw_vercel and (raw_vercel.startswith("http://") or raw_vercel.startswith("https://")):
        if "wireframe" not in raw_vercel.lower():
            valid_deployed_url = raw_vercel.rstrip("/") + "/"
            try:
                parsed_v = urllib.parse.urlparse(valid_deployed_url)
                if parsed_v.port and not f_port:
                    f_port = parsed_v.port
            except Exception:
                pass

    # Strictly reject undeployed projects
    if not valid_deployed_url and raw_status in ("building", "pending", "draft", "failed"):
        return False, "pending", "dex_project", None, None, source_dir

    if not valid_deployed_url and f_port:
        if raw_status in ("deployed", "live", "production", "completed") or is_vm_port_open(vm_host, f_port, timeout=0.6):
            valid_deployed_url = f"http://{vm_host}:{f_port}/"

    is_deployed = bool(valid_deployed_url) or raw_status in ("deployed", "live", "production", "completed")
    if is_deployed and (valid_deployed_url or f_port):
        target_frontend = valid_deployed_url or f"http://{vm_host}:{f_port}/"
        target_host = vm_host
        try:
            parsed_h = urllib.parse.urlparse(target_frontend).hostname
            if parsed_h and parsed_h not in ("0.0.0.0", "dex-app.colakin.com"):
                target_host = parsed_h
        except Exception:
            pass

        target_backend = None
        raw_b = (p_row.get("backend_url") or "").strip()
        if raw_b and (raw_b.startswith("http://") or raw_b.startswith("https://")) and "wireframe" not in raw_b.lower():
            target_backend = raw_b
        elif b_port:
            target_backend = f"http://{target_host}:{b_port}"
        elif f_port:
            for cand in [f_port + 4, f_port + 1, f_port - 1, f_port + 2]:
                if cand > 1024 and is_vm_port_open(target_host, cand, timeout=0.5):
                    b_port = cand
                    target_backend = f"http://{target_host}:{b_port}"
                    break

        return True, "completed", "deployed", target_frontend, target_backend, source_dir

    return False, "pending", "pending", None, None, source_dir


def scan_disk_dex_projects() -> List[Dict[str, Any]]:
    """Directly scans disk for deployed and active DeX projects."""
    vm_host = os.getenv("COLAKIN_VM_HOST", "150.230.41.134")
    scanned_projects: List[Dict[str, Any]] = []
    seen_ids = set()
    seen_names = set()
    seen_paths = set()

    search_dirs: List[Path] = [
        Path("/mnt/data/dex-v1-projects/org-default/projects"),
        Path("/mnt/data/dex-v1-projects/default/projects"),
        Path("/mnt/data/dex-v1-projects/1/projects"),
        Path("/mnt/data/dex/projects_workspaces"),
        PROJECTS_WORKSPACES_DIR,
        DEX_ROOT / "projects_workspaces",
    ]

    ignored_names = {".git", "node_modules", ".next", "dist", "build", "__pycache__", ".vscode", ".idea"}

    for s_dir in search_dirs:
        if not safe_exists(s_dir) or not safe_is_dir(s_dir):
            continue

        try:
            for item in safe_iterdir(s_dir):
                if not safe_is_dir(item) or item.name in ignored_names:
                    continue

                abs_path_str = str(item.resolve())
                if abs_path_str in seen_paths:
                    continue
                seen_paths.add(abs_path_str)

                folder_name = item.name
                clean_slug = folder_name.rstrip("-").strip()

                pid: Optional[int] = None
                p_name: Optional[str] = None
                p_category: str = "Web Application"
                f_port: Optional[int] = None
                b_port: Optional[int] = None
                github_url: Optional[str] = None
                raw_status: str = ""
                vercel_url: Optional[str] = None

                dep_json = item / "deployment.json"
                if safe_exists(dep_json):
                    try:
                        raw = safe_read_text(dep_json)
                        if raw:
                            d_data = json.loads(raw)
                            if not f_port and (d_data.get("frontend") or {}).get("port"):
                                f_port = int(d_data["frontend"]["port"])
                            if not b_port and (d_data.get("backend") or {}).get("port"):
                                b_port = int(d_data["backend"]["port"])
                            if not pid and d_data.get("project_id"):
                                pid = int(d_data["project_id"])
                            if not p_name and d_data.get("name"):
                                p_name = str(d_data["name"])
                    except Exception:
                        pass

                for sync_name in [".dex-sync.json", "project.json", ".dex.json"]:
                    sync_file = item / sync_name
                    if safe_exists(sync_file):
                        try:
                            raw = safe_read_text(sync_file)
                            if raw:
                                s_data = json.loads(raw)
                                if not pid and s_data.get("id"):
                                    pid = int(s_data["id"])
                                if not p_name and s_data.get("name"):
                                    p_name = str(s_data["name"])
                        except Exception:
                            pass

                if not github_url:
                    git_cfg = item / ".git" / "config"
                    if safe_exists(git_cfg):
                        try:
                            cfg_txt = safe_read_text(git_cfg)
                            m = re.search(r'url\s*=\s*(https?://[^\s]+)', cfg_txt)
                            if m:
                                github_url = m.group(1).rstrip(".git")
                        except Exception:
                            pass

                if not pid:
                    continue

                try:
                    p_rows = query_dex_db("SELECT id, name, category, status, vercel_url, github_url FROM projects WHERE id = ?", (pid,))
                    if p_rows:
                        p_rec = p_rows[0]
                        p_name = p_name or p_rec.get("name")
                        p_category = p_rec.get("category") or p_category
                        raw_status = (p_rec.get("status") or "").lower()
                        vercel_url = p_rec.get("vercel_url")
                        github_url = github_url or p_rec.get("github_url")
                except Exception:
                    pass

                if not p_name:
                    p_name = clean_slug.replace("project-", "").replace("default_", "").replace("_", " ").replace("-", " ").title()
                    if not p_name or p_name.isdigit():
                        p_name = f"Project #{pid}"

                name_key = p_name.strip().lower()
                if pid in seen_ids or name_key in seen_names:
                    continue
                seen_ids.add(pid)
                seen_names.add(name_key)

                if not f_port or not b_port:
                    res_f, res_b = resolve_project_ports(pid, p_name)
                    f_port = f_port or res_f
                    b_port = b_port or res_b

                has_valid_v = bool(vercel_url and "wireframe" not in vercel_url.lower())
                is_comp = raw_status in ("deployed", "live", "completed", "production") or has_valid_v or bool(f_port and is_vm_port_open(vm_host, f_port, timeout=0.6))
                b_status = "completed" if is_comp else "pending"
                p_status = "deployed" if is_comp else (raw_status or "pending")

                target_host = vm_host
                if has_valid_v and vercel_url:
                    try:
                        parsed_h = urllib.parse.urlparse(vercel_url).hostname
                        if parsed_h and parsed_h not in ("0.0.0.0", "dex-app.colakin.com"):
                            target_host = parsed_h
                    except Exception:
                        pass

                if not b_port and f_port:
                    for cand in [f_port + 1, f_port - 1, f_port + 2]:
                        if cand > 1024 and is_vm_port_open(target_host, cand, timeout=0.5):
                            b_port = cand
                            break

                app_url = vercel_url if (is_comp and has_valid_v) else (f"http://{target_host}:{f_port}/" if (is_comp and f_port) else None)
                backend_url = f"http://{target_host}:{b_port}" if (is_comp and b_port) else None

                scanned_projects.append({
                    "id": pid,
                    "name": p_name,
                    "description": f"Autonomous DeX Application #{pid} ({p_name})",
                    "category": p_category,
                    "status": p_status,
                    "build_status": b_status,
                    "is_build_completed": is_comp,
                    "is_deployed": is_comp,
                    "app_url": app_url,
                    "backend_url": backend_url,
                    "github_url": sanitize_github_url(github_url, p_name),
                    "vercel_url": vercel_url,
                    "project_type": "workspace_artifacts" if is_comp else "pending",
                    "created_at": datetime.utcnow().isoformat(),
                    "source_dir": format_dex_workspace_display_path(str(item), pid),
                })
        except Exception as e:
            print(f"[Security API] Notice scanning {s_dir}: {e}")

    return scanned_projects


def _filter_and_paginate_projects(
    projects_list: List[Dict[str, Any]],
    *,
    q: str = "",
    status: str = "all",
) -> List[Dict[str, Any]]:
    """Applies search and build status filtering to DeX projects."""
    if not q and status == "all":
        return projects_list

    q_low = (q or "").strip().lower()
    st_low = (status or "all").strip().lower()
    filtered: List[Dict[str, Any]] = []

    for p in projects_list:
        if q_low and not (
            q_low in str(p.get("name") or "").lower()
            or q_low in str(p.get("id") or "").lower()
            or q_low in str(p.get("category") or "").lower()
            or q_low in str(p.get("description") or "").lower()
            or q_low in str(p.get("app_url") or "").lower()
        ):
            continue

        is_comp = bool(p.get("is_build_completed"))
        if st_low == "completed" and not is_comp:
            continue
        if st_low == "pending" and is_comp:
            continue
        filtered.append(p)

    return filtered


@app.get("/api/v1/security/projects")
@app.get("/api/security/projects")
@app.get("/api/dex/projects")
@app.get("/api/v1/qa/projects")
@app.get("/api/projects")
def list_dex_projects(
    request: Request = None,
    q: str = "",
    status: str = "all",
    refresh: int = 0,
    current_user: Optional[UserProfile] = Depends(get_optional_user),
):
    """
    Lists DeX projects scoped to the logged-in user and organization:
      1. Forwarding Bearer token to DeX Core API (/api/v1/projects) with service account fallback
      2. Direct DeX PostgreSQL Database (filtered by user's organization)
      3. Direct DeX SQLite Database (fallback)
      4. Safe disk workspace scan if API and DB are both unavailable
    """
    global _dex_projects_cache
    now = time.time()
    force_refresh = bool(refresh)
    try:
        if request and request.query_params.get("refresh") in ("1", "true", "True"):
            force_refresh = True
    except Exception:
        pass

    token = None
    if request and hasattr(request, "headers") and request.headers:
        auth_hdr = request.headers.get("Authorization") or request.headers.get("authorization")
        if auth_hdr and "bearer " in auth_hdr.lower():
            token = auth_hdr.split(" ", 1)[1].strip()

    cache_key = f"{token[:25] if token else ''}_{getattr(current_user, 'email', 'anon')}_{getattr(current_user, 'organization_id', 1)}"
    if not force_refresh and isinstance(_dex_projects_cache, dict) and cache_key in _dex_projects_cache:
        c_entry = _dex_projects_cache[cache_key]
        if now - c_entry.get("timestamp", 0) < 20.0 and c_entry.get("data"):
            return _filter_and_paginate_projects(c_entry["data"], q=q, status=status)

    projects_list: List[Dict[str, Any]] = []
    seen_ids = set()

    # ── Tier 1: Query DeX Core API directly ────────────────────────────────────
    try:
        dex_api_projects = fetch_dex_core_api("/api/v1/projects", token=token, timeout=3.0)
        if not dex_api_projects or not isinstance(dex_api_projects, list):
            dex_api_projects = fetch_dex_core_api("/projects", token=token, timeout=3.0)

        if dex_api_projects and isinstance(dex_api_projects, list) and len(dex_api_projects) > 0:
            for p in dex_api_projects:
                pid = p.get("id")
                if not pid or pid in seen_ids:
                    continue
                seen_ids.add(pid)

                # Enrich with DeX DB record in case the API returned partial fields
                try:
                    db_rows = query_dex_db("SELECT vercel_url, status, workspace_path FROM projects WHERE id = ?", (pid,))
                    if db_rows:
                        db_p = db_rows[0]
                        if not p.get("vercel_url") and db_p.get("vercel_url"):
                            p["vercel_url"] = db_p["vercel_url"]
                        if (p.get("status") or "").lower() in ("draft", "building", "") and (db_p.get("status") or "").lower() in ("deployed", "live", "completed", "production"):
                            p["status"] = db_p["status"]
                        if not p.get("workspace_path") and db_p.get("workspace_path"):
                            p["workspace_path"] = db_p["workspace_path"]
                except Exception:
                    pass

                is_comp, b_status, b_type, app_url, backend_url, s_dir = evaluate_project_build(pid, p)
                clean_app_url = app_url
                if clean_app_url and "wireframe" in clean_app_url.lower():
                    clean_app_url = None

                clean_vercel = p.get("vercel_url") or p.get("preview_url")
                if clean_vercel and "wireframe" in clean_vercel.lower():
                    clean_vercel = None

                clean_github = sanitize_github_url(p.get("github_url") or p.get("git_repo_url"), p.get("name") or "")

                realtime_route = p.get("route_url") or p.get("frontend_url")
                if realtime_route and "wireframe" in realtime_route.lower():
                    realtime_route = None

                realtime_frontend = realtime_route or clean_app_url
                if realtime_frontend and "wireframe" in realtime_frontend.lower():
                    realtime_frontend = None

                realtime_backend = p.get("backend_url") or backend_url
                if realtime_backend and "wireframe" in realtime_backend.lower():
                    realtime_backend = None

                f_port = p.get("frontend_port")
                b_port = p.get("backend_port")
                if not f_port and realtime_frontend:
                    try:
                        p_u = urllib.parse.urlparse(realtime_frontend)
                        if p_u.port:
                            f_port = p_u.port
                    except Exception:
                        pass
                if not b_port and realtime_backend:
                    try:
                        p_b = urllib.parse.urlparse(realtime_backend)
                        if p_b.port:
                            b_port = p_b.port
                    except Exception:
                        pass

                is_truly_deployed = bool(p.get("is_deployed") or is_comp or (realtime_frontend and "wireframe" not in realtime_frontend.lower()))

                projects_list.append({
                    "id": pid,
                    "name": p.get("name") or f"Project #{pid}",
                    "description": p.get("description") or f"DeX Project #{pid}",
                    "category": p.get("category") or "Web Application",
                    "status": p.get("status") or ("completed" if is_truly_deployed else "pending"),
                    "build_status": "completed" if is_truly_deployed else b_status,
                    "is_build_completed": is_truly_deployed,
                    "is_deployed": is_truly_deployed,
                    "route_url": realtime_route or realtime_frontend if is_truly_deployed else None,
                    "frontend_url": realtime_frontend if is_truly_deployed else None,
                    "backend_url": realtime_backend if is_truly_deployed else None,
                    "app_url": realtime_frontend if is_truly_deployed else None,
                    "frontend_port": f_port if is_truly_deployed else None,
                    "backend_port": b_port if is_truly_deployed else None,
                    "github_url": clean_github,
                    "vercel_url": clean_vercel if is_truly_deployed else None,
                    "project_type": b_type,
                    "created_at": str(p.get("created_at") or datetime.utcnow().isoformat()),
                    "source_dir": format_dex_workspace_display_path(s_dir or p.get("workspace_path"), pid),
                })

            if projects_list:
                projects_list.sort(key=lambda p: (1 if p.get("is_build_completed") else 0, p.get("id") or 0), reverse=True)
                _dex_projects_cache[cache_key] = {"data": projects_list, "timestamp": time.time()}
                return _filter_and_paginate_projects(projects_list, q=q, status=status)
    except Exception as e:
        print(f"[Security API] Notice: DeX Core API query skipped: {e}")

    # ── Tier 2 & 3: Query DeX Database (PostgreSQL dex_db or SQLite) ───────────
    try:
        configured_super_admins = [e.strip().lower() for e in os.getenv("SUPER_ADMIN_EMAILS", "").split(",") if e.strip()]
        is_super = _is_super(current_user) or (bool(current_user) and getattr(current_user, "email", "").lower() in configured_super_admins)
        user_org_id = getattr(current_user, "organization_id", None) if current_user else None

        rows = []
        if not is_super and user_org_id:
            rows = query_dex_db(
                "SELECT id, name, description, category, status, github_url, vercel_url, created_at, organization_id, created_by_id, workspace_path "
                "FROM projects WHERE organization_id = ? ORDER BY id DESC",
                (user_org_id,)
            )
        if not rows:
            rows = query_dex_db(
                "SELECT id, name, description, category, status, github_url, vercel_url, created_at, organization_id, created_by_id, workspace_path "
                "FROM projects ORDER BY id DESC"
            )

        if rows:
            for p_dict in rows:
                pid = p_dict["id"]
                if pid in seen_ids:
                    continue
                seen_ids.add(pid)
                is_comp, b_status, b_type, app_url, backend_url, s_dir = evaluate_project_build(pid, p_dict)

                clean_vercel = p_dict.get("vercel_url")
                if clean_vercel and "wireframe" in clean_vercel.lower():
                    clean_vercel = None

                clean_app_url = app_url
                if clean_app_url and "wireframe" in clean_app_url.lower():
                    clean_app_url = None

                clean_github = sanitize_github_url(p_dict.get("github_url"), p_dict.get("name") or "")

                f_port = None
                b_port = None
                if clean_app_url:
                    try:
                        p_u = urllib.parse.urlparse(clean_app_url)
                        if p_u.port:
                            f_port = p_u.port
                    except Exception:
                        pass
                if backend_url:
                    try:
                        p_b = urllib.parse.urlparse(backend_url)
                        if p_b.port:
                            b_port = p_b.port
                    except Exception:
                        pass

                projects_list.append({
                    "id": pid,
                    "name": p_dict.get("name") or f"Project #{pid}",
                    "description": p_dict.get("description") or f"DeX Project #{pid}",
                    "category": p_dict.get("category") or "Web Application",
                    "status": p_dict.get("status") or ("completed" if is_comp else "pending"),
                    "build_status": b_status,
                    "is_build_completed": is_comp,
                    "is_deployed": is_comp,
                    "route_url": clean_app_url if is_comp else None,
                    "frontend_url": clean_app_url if is_comp else None,
                    "backend_url": backend_url if is_comp else None,
                    "app_url": clean_app_url if is_comp else None,
                    "frontend_port": f_port if is_comp else None,
                    "backend_port": b_port if is_comp else None,
                    "github_url": clean_github,
                    "vercel_url": clean_vercel if is_comp else None,
                    "project_type": b_type,
                    "created_at": str(p_dict.get("created_at") or datetime.utcnow().isoformat()),
                    "source_dir": format_dex_workspace_display_path(s_dir or p_dict.get("workspace_path"), pid),
                })

            if projects_list:
                projects_list.sort(key=lambda p: (1 if p.get("is_build_completed") else 0, p.get("id") or 0), reverse=True)
                _dex_projects_cache[cache_key] = {"data": projects_list, "timestamp": time.time()}
                return _filter_and_paginate_projects(projects_list, q=q, status=status)
    except Exception as e:
        print(f"[Security API] Notice: DeX DB query notice: {e}")

    # ── Tier 4: Safe Disk Workspace Scan ───────────────────────────────────────
    try:
        disk_projects = scan_disk_dex_projects()
        for dp in disk_projects:
            pid = dp["id"]
            if pid not in seen_ids:
                seen_ids.add(pid)
                projects_list.append(dp)
    except Exception as e:
        print(f"[Security API] Notice during disk project scan: {e}")

    projects_list.sort(key=lambda p: (1 if p.get("is_build_completed") else 0, p.get("id") or 0), reverse=True)
    if projects_list:
        _dex_projects_cache[cache_key] = {"data": projects_list, "timestamp": time.time()}

    return _filter_and_paginate_projects(projects_list, q=q, status=status)


# ── Ingestion & Session Creation ──────────────────────────────────────────────
@app.post("/api/v1/security/sessions/dex-project")
@app.post("/api/sessions/dex-project")
@app.post("/api/v1/qa/sessions/dex-project")
def create_dex_project_session(
    req: CreateDexProjectSessionRequest,
    request: Request = None,
    current_user: Optional[UserProfile] = Depends(get_optional_user)
):
    """Initializes a Security Pentest session for an existing DeX project with multi-tier metadata resolution."""
    target_project: Optional[Dict[str, Any]] = None

    token = None
    if request and hasattr(request, "headers") and request.headers:
        auth_hdr = request.headers.get("Authorization") or request.headers.get("authorization")
        if auth_hdr and "bearer " in auth_hdr.lower():
            token = auth_hdr.split(" ", 1)[1].strip()

    # 1. First attempt: Query DeX Core API for authoritative project metadata
    try:
        api_p = fetch_dex_core_api(f"/api/v1/projects/{req.project_id}", token=token, timeout=3.0)
        if not api_p or not isinstance(api_p, dict) or not api_p.get("id"):
            api_p = fetch_dex_core_api(f"/projects/{req.project_id}", token=token, timeout=3.0)
        if api_p and isinstance(api_p, dict) and api_p.get("id"):
            target_project = api_p
    except Exception:
        pass

    # 2. Second attempt: Direct DeX DB query
    if not target_project:
        try:
            rows = query_dex_db(
                "SELECT id, name, description, category, status, github_url, vercel_url, workspace_path, organization_id "
                "FROM projects WHERE id = ?", (req.project_id,)
            )
            if rows:
                target_project = rows[0]
        except Exception:
            pass

    # 3. Third attempt: Match from list_dex_projects()
    if not target_project:
        for p in list_dex_projects(request=request, current_user=current_user):
            if p.get("id") == req.project_id:
                target_project = p
                break

    if not target_project:
        target_project = {"id": req.project_id, "name": f"Project #{req.project_id}", "status": "completed"}

    try:
        is_comp, b_status, b_type, evaluated_url, evaluated_b_url, source_dir = evaluate_project_build(req.project_id, target_project)
    except Exception as eb:
        print(f"[Security API] Notice during evaluate_project_build: {eb}")
        is_comp, b_status, b_type, evaluated_url, evaluated_b_url, source_dir = False, "pending", "dex_project", None, None, target_project.get("workspace_path")

    # Enforce Build Completed requirement for Security pentesting
    if not is_comp:
        raise HTTPException(
            status_code=400,
            detail=f"Cannot initiate Security Pentest for '{target_project.get('name', f'Project #{req.project_id}')}': "
                   f"The project is currently {b_status.upper()} / not yet deployed in DeX. "
                   f"Only Build Completed projects with an active live deployment can undergo Security verification."
        )

    if not source_dir and target_project.get("source_dir"):
        source_dir = target_project["source_dir"]
    if not source_dir and target_project.get("workspace_path"):
        source_dir = target_project["workspace_path"]

    t_app = req.app_url or evaluated_url or target_project.get("app_url") or target_project.get("route_url") or target_project.get("vercel_url")
    t_back = req.backend_url or evaluated_b_url or target_project.get("backend_url")
    creator = current_user.email if current_user else "anonymous"

    session_id = security_studio_engine.create_session(
        "dex_project",
        project_id=req.project_id,
        project_name=target_project.get("name"),
        app_url=t_app,
        backend_url=t_back,
        scan_mode=req.scan_mode or "quick",
        created_by=creator,
    )

    security_studio_engine.ingest_dex_project(
        session_id,
        req.project_id,
        target_project.get("name"),
        github_url=target_project.get("github_url") or target_project.get("git_repo_url"),
        workspace_path=source_dir or target_project.get("workspace_path"),
        source_dir=source_dir,
    )

    if getattr(req, "auto_start", True):
        security_studio_engine.launch_full_security_suite(
            session_id,
            scan_mode=req.scan_mode or "quick",
            max_budget=req.max_budget or 5.0
        )

    return {
        "session_id": session_id,
        "project_id": req.project_id,
        "project_name": target_project.get("name"),
        "status": "running" if getattr(req, "auto_start", True) else "created",
        "app_url": t_app,
        "backend_url": t_back,
    }


@app.post("/api/v1/security/sessions/upload")
@app.post("/api/sessions/upload")
async def upload_zip_session(
    file: UploadFile = File(...),
    app_url: Optional[str] = Form("http://localhost:5173"),
    backend_url: Optional[str] = Form("http://localhost:8000"),
    scan_mode: Optional[str] = Form("quick"),
    auto_start: Optional[bool] = Form(True),
    current_user: Optional[UserProfile] = Depends(get_optional_user)
):
    max_mb = 25
    content = await file.read(max_mb * 1024 * 1024 + 1)
    if len(content) > max_mb * 1024 * 1024:
        raise HTTPException(status_code=413, detail=f"ZIP exceeds max size of {max_mb} MB.")

    import zipfile as _zip
    if not _zip.is_zipfile(io.BytesIO(content)):
        raise HTTPException(status_code=400, detail="The uploaded file is not a valid ZIP archive.")

    creator = current_user.email if current_user else "anonymous"
    clean_name = Path(file.filename or "Archive").stem

    session_id = security_studio_engine.create_session(
        "zip",
        project_name=clean_name,
        app_url=app_url,
        backend_url=backend_url,
        scan_mode=scan_mode or "quick",
        created_by=creator,
    )
    security_studio_engine.ingest_zip(session_id, content)

    if auto_start:
        security_studio_engine.launch_full_security_suite(session_id, scan_mode=scan_mode or "quick")

    return {
        "session_id": session_id,
        "filename": file.filename,
        "status": "running" if auto_start else "created",
    }


@app.post("/api/v1/security/sessions/git")
@app.post("/api/sessions/git")
def create_git_session(
    req: CreateGitSessionRequest,
    current_user: Optional[UserProfile] = Depends(get_optional_user)
):
    repo = (req.repo_url or "").strip().rstrip("|").strip()
    if not repo.startswith("https://"):
        raise HTTPException(status_code=400, detail="Repository must be a valid https:// Git URL.")

    match = re.search(r"github\.com[:/]([^/]+)/([^/.]+)", repo)
    p_name = match.group(2).removesuffix(".git") if match else "Git Project"

    creator = current_user.email if current_user else "anonymous"
    token = req.github_token or GitHubService.get_github_token()

    session_id = security_studio_engine.create_session(
        "git",
        project_name=p_name,
        app_url=req.app_url,
        backend_url=req.backend_url,
        scan_mode=req.scan_mode or "quick",
        created_by=creator,
        github_url=repo,
        github_token=token,
    )
    cloned = security_studio_engine.ingest_git(session_id, repo, req.branch, token=token)
    if not cloned:
        session = security_studio_engine.get_session(session_id)
        if session:
            session["status"] = "failed"
            db.save_session(session)
        raise HTTPException(
            status_code=400,
            detail=f"Failed to clone repository '{repo}'. Verify the repository URL, branch, and GitHub Personal Access Token."
        )

    if getattr(req, "auto_start", True):
        security_studio_engine.launch_full_security_suite(
            session_id,
            scan_mode=req.scan_mode or "quick",
            max_budget=req.max_budget or 5.0
        )

    return {
        "session_id": session_id,
        "repo_url": repo,
        "status": "running" if getattr(req, "auto_start", True) else "created",
    }


# ── Session Management Endpoints ──────────────────────────────────────────────
@app.get("/api/v1/security/sessions")
@app.get("/api/sessions")
def list_sessions(q: str = "", status: str = "all", limit: int = 50, offset: int = 0):
    user = _current_user_var.get()
    creator = None if (user and _is_super(user)) else (user.email if user else None)
    return db.list_sessions(created_by=creator, limit=limit, offset=offset, q=q, status_filter=status)


@app.get("/api/v1/security/sessions/{session_id}")
@app.get("/api/sessions/{session_id}")
def get_session(session_id: str):
    return _owned_session(session_id)


@app.delete("/api/v1/security/sessions/{session_id}")
@app.delete("/api/sessions/{session_id}")
def delete_session(session_id: str):
    _owned_session(session_id)
    deleted = db.delete_session(session_id)
    security_studio_engine.sessions.pop(session_id, None)
    return {"deleted": deleted}


@app.post("/api/v1/security/sessions/batch-delete")
@app.post("/api/sessions/batch-delete")
def batch_delete(req: BatchDeleteRequest):
    owned_ids: List[str] = []
    for sid in req.session_ids:
        try:
            _owned_session(sid)
            owned_ids.append(sid)
        except HTTPException:
            continue
    count = db.delete_batch_sessions(owned_ids) if owned_ids else 0
    for sid in owned_ids:
        security_studio_engine.sessions.pop(sid, None)
    return {"deleted_count": count}


# ── Pipeline & Stage Operations ───────────────────────────────────────────────
@app.post("/api/v1/security/sessions/{session_id}/run")
@app.post("/api/sessions/{session_id}/run")
def run_security_pipeline(session_id: str, req: Optional[RunSessionRequest] = None):
    s = _owned_session(session_id)

    mode = req.scan_mode if req and req.scan_mode else s.get("scan_mode", "quick")
    budget = req.max_budget if req and req.max_budget else 5.0

    security_studio_engine.launch_full_security_suite(session_id, scan_mode=mode, max_budget=budget)
    return {"status": "started", "session_id": session_id}


@app.get("/api/v1/security/sessions/{session_id}/stream")
@app.get("/api/sessions/{session_id}/stream")
def stream_logs(session_id: str):
    _owned_session(session_id)
    return StreamingResponse(
        security_studio_engine.sse_stream(session_id),
        media_type="text/event-stream",
        headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
    )


@app.post("/api/v1/security/sessions/{session_id}/autofix")
@app.post("/api/sessions/{session_id}/autofix")
@app.post("/security/sessions/{session_id}/autofix")
def trigger_autofix(session_id: str, req: Optional[AutoFixRequest] = None):
    _owned_session(session_id)
    vids = req.vulnerability_ids if req else None
    b_name = req.branch_name if req else None
    t_branch = (req.target_branch if req and req.target_branch else "main")
    job = security_studio_engine.start_autofix_job(
        session_id=session_id,
        vuln_ids=vids,
        branch_name=b_name,
        target_branch=t_branch,
    )
    return job


@app.post("/api/v1/security/sessions/{session_id}/autofix/all")
@app.post("/api/v1/security/sessions/{session_id}/autofix-all")
@app.post("/api/sessions/{session_id}/autofix/all")
@app.post("/api/sessions/{session_id}/autofix-all")
@app.post("/security/sessions/{session_id}/autofix/all")
@app.post("/security/sessions/{session_id}/autofix-all")
def trigger_autofix_all(session_id: str, req: Optional[AutoFixRequest] = None):
    _owned_session(session_id)
    b_name = req.branch_name if req else None
    t_branch = (req.target_branch if req and req.target_branch else "main")
    job = security_studio_engine.start_autofix_all_job(
        session_id=session_id,
        branch_name=b_name,
        target_branch=t_branch,
    )
    return job


@app.get("/api/v1/security/sessions/{session_id}/autofix/status")
@app.get("/api/sessions/{session_id}/autofix/status")
@app.get("/security/sessions/{session_id}/autofix/status")
def get_autofix_status(session_id: str):
    _owned_session(session_id)
    job = security_studio_engine.get_autofix_job(session_id)
    if not job:
        raise HTTPException(status_code=404, detail="No active or recent auto-fix job found for this session")
    return job


@app.get("/api/v1/security/sessions/{session_id}/autofix/jobs/{job_id}")
@app.get("/api/sessions/{session_id}/autofix/jobs/{job_id}")
@app.get("/security/sessions/{session_id}/autofix/jobs/{job_id}")
def get_autofix_job_status(session_id: str, job_id: str, since_line: int = 0):
    _owned_session(session_id)
    job = security_studio_engine.get_autofix_job(session_id, job_id=job_id)
    if not job:
        raise HTTPException(status_code=404, detail=f"Auto-fix job '{job_id}' not found")

    q = security_studio_engine.log_queues.get(session_id, [])
    new_logs = [item.get("message", "") for item in q[since_line:]]
    resp = dict(job)
    resp["logs"] = new_logs
    resp["next_line"] = len(q)
    return resp


@app.post("/api/v1/security/sessions/{session_id}/verify")
@app.post("/api/sessions/{session_id}/verify")
@app.post("/security/sessions/{session_id}/verify")
def verify_fixes(session_id: str):
    _owned_session(session_id)
    return security_studio_engine.verify_fixes(session_id)


# ── Data Retrieval & Artifact Downloads ───────────────────────────────────────
@app.get("/api/v1/security/sessions/{session_id}/specs")
@app.get("/api/sessions/{session_id}/specs")
def get_specs(session_id: str):
    s = _owned_session(session_id)
    return s.get("results", {}).get("specs", [])


@app.get("/api/v1/security/sessions/{session_id}/vulnerabilities")
@app.get("/api/sessions/{session_id}/vulnerabilities")
def get_vulnerabilities(session_id: str):
    s = _owned_session(session_id)
    return s.get("results", {}).get("vulnerabilities", [])


@app.get("/api/v1/security/sessions/{session_id}/defect-package")
@app.get("/api/sessions/{session_id}/defect-package")
def get_defect_package(session_id: str, download: bool = False):
    s = _owned_session(session_id)
    pkg = s.get("results", {}).get("defect_package", {})
    if download:
        content = json.dumps(pkg, indent=2)
        return Response(
            content=content,
            media_type="application/json",
            headers={"Content-Disposition": f'attachment; filename="security_defect_package_{session_id}.json"'},
        )
    return pkg


@app.get("/api/v1/security/sessions/{session_id}/sarif")
@app.get("/api/sessions/{session_id}/sarif")
def get_sarif(session_id: str, download: bool = False):
    _owned_session(session_id)
    sarif = security_studio_engine.generate_sarif(session_id)
    if download:
        content = json.dumps(sarif, indent=2)
        return Response(
            content=content,
            media_type="application/json",
            headers={"Content-Disposition": f'attachment; filename="security_report_{session_id}.sarif"'},
        )
    return sarif


@app.get("/api/v1/security/sessions/{session_id}/owasp")
@app.get("/api/sessions/{session_id}/owasp")
def get_owasp(session_id: str):
    s = _owned_session(session_id)
    return s.get("results", {}).get("owasp", [])


@app.get("/api/v1/security/sessions/{session_id}/surface")
@app.get("/api/sessions/{session_id}/surface")
def get_surface(session_id: str):
    s = _owned_session(session_id)
    return s.get("results", {}).get("attack_surface", [])


@app.get("/api/v1/security/sessions/{session_id}/report")
@app.get("/api/sessions/{session_id}/report")
def get_report(session_id: str, format: str = "json"):
    s = _owned_session(session_id)

    vulns = s.get("results", {}).get("vulnerabilities", [])
    owasp = s.get("results", {}).get("owasp", [])

    if format == "html":
        return HTMLResponse(content=generate_html_report(s, vulns, owasp))
    elif format == "markdown" or format == "md":
        return PlainTextResponse(content=generate_markdown_report(s, vulns, owasp))
    else:
        return {
            "session_id": session_id,
            "markdown": generate_markdown_report(s, vulns, owasp),
            "score": s.get("score"),
            "grade": s.get("grade"),
            "quality_gate": s.get("quality_gate"),
        }


@app.get("/api/v1/security/sessions/{session_id}/download/{file_type}")
@app.get("/api/sessions/{session_id}/download/{file_type}")
def download_artifact(session_id: str, file_type: str):
    _owned_session(session_id)

    s_dir = SESSIONS_DIR / session_id
    if file_type == "test-suite":
        f = s_dir / f"security_test_suite_{session_id}.py"
        if not f.exists():
            raise HTTPException(status_code=404, detail="Test suite not generated")
        return Response(content=f.read_text(encoding="utf-8"), media_type="text/x-python", headers={"Content-Disposition": f'attachment; filename="{f.name}"'})
    elif file_type == "frontend-suite":
        f = s_dir / f"security_test_suite_frontend_{session_id}.js"
        if not f.exists():
            raise HTTPException(status_code=404, detail="Frontend suite not generated")
        return Response(content=f.read_text(encoding="utf-8"), media_type="application/javascript", headers={"Content-Disposition": f'attachment; filename="{f.name}"'})
    elif file_type == "test-plan":
        f = s_dir / f"security_test_plan_{session_id}.md"
        if not f.exists():
            raise HTTPException(status_code=404, detail="Test plan not generated")
        return Response(content=f.read_text(encoding="utf-8"), media_type="text/markdown", headers={"Content-Disposition": f'attachment; filename="{f.name}"'})
    elif file_type == "html-report":
        vulns = s.get("results", {}).get("vulnerabilities", [])
        owasp = s.get("results", {}).get("owasp", [])
        html = generate_html_report(s, vulns, owasp)
        return Response(content=html, media_type="text/html", headers={"Content-Disposition": f'attachment; filename="security_report_{session_id}.html"'})

    raise HTTPException(status_code=400, detail="Invalid file type")


if __name__ == "__main__":
    import uvicorn
    port = int(os.getenv("PORT", "8027"))
    print(f"========================================================")
    print(f"  DeX Standalone Security Studio API Launching on {port} ")
    print(f"========================================================")
    uvicorn.run("security_studio_api:app", host="0.0.0.0", port=port, reload=False)
