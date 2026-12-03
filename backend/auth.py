"""
auth.py
────────────────────────────────────────────────────────────────────────
Optimistic DeX Authentication Module for Standalone Security Studio.

Authentication Hierarchy:
  1. DeX Backend API (http://localhost:8000/api/v1/auth/*) - Full Keycloak & Core flow
  2. Direct DeX Database (dex_v2_fallback.db / Postgres) - Direct bcrypt verification
  3. Environment Bootstrap Admin (Optional SECURITY_BOOTSTRAP_ADMIN_EMAIL / BCRYPT)
"""
from __future__ import annotations

import os
import sqlite3
import time
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import bcrypt
import requests
from fastapi import Depends, HTTPException, Request, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
import jwt
from pydantic import BaseModel

BACKEND_DIR = Path(__file__).resolve().parent
if BACKEND_DIR.parent == Path(BACKEND_DIR.root) or str(BACKEND_DIR) in ("/app", "/app/"):
    STANDALONE_ROOT = BACKEND_DIR
    DEX_ROOT = Path(os.getenv("DEX_ROOT", "/app"))
else:
    STANDALONE_ROOT = BACKEND_DIR.parent
    DEX_ROOT = Path(os.getenv("DEX_ROOT", str(STANDALONE_ROOT.parent)))

try:
    from dotenv import load_dotenv
    env_file = STANDALONE_ROOT / ".env"
    if env_file.exists():
        load_dotenv(dotenv_path=env_file)
    dex_env = DEX_ROOT / "backend" / ".env"
    if dex_env.exists():
        load_dotenv(dotenv_path=dex_env)
except Exception:
    pass

DEX_SQLITE_PATH = DEX_ROOT / "backend" / "dex_v2_fallback.db"
DEX_BACKEND_URL = os.getenv("DEX_BACKEND_URL", "http://localhost:8000")
DEX_REMOTE_BACKEND_URL = os.getenv("DEX_REMOTE_BACKEND_URL", "https://dex-api.colakin.com")
DEX_DATABASE_URL = os.getenv("DEX_DATABASE_URL", "")

_raw_candidates = [
    DEX_BACKEND_URL,
    DEX_REMOTE_BACKEND_URL,
    os.getenv("VITE_DEX_BACKEND_URL"),
    "https://dex-api.colakin.com",
    f"http://{os.getenv('COLAKIN_VM_HOST', '150.230.41.134')}:8000",
    "http://host.docker.internal:8000",
    "http://localhost:8000",
    "http://127.0.0.1:8000",
]
DEX_API_CANDIDATES = []
for _c in _raw_candidates:
    if _c and _c not in DEX_API_CANDIDATES:
        DEX_API_CANDIDATES.append(_c)


def is_host_port_reachable(host: str, port: int, timeout: float = 0.5) -> bool:
    """Fast non-blocking probe with adequate timeout for local and internet hostnames."""
    import socket
    try:
        t = timeout if host in ("127.0.0.1", "localhost", "host.docker.internal") else max(timeout, 1.5)
        with socket.create_connection((host, int(port)), timeout=t):
            return True
    except Exception:
        return False


import hashlib as _hashlib
import threading as _threading

_cached_dex_api_url = None
_cached_dex_service_token = None
_cached_dex_service_token_exp = 0.0
_service_token_lock = _threading.Lock()

DEX_SERVICE_ADMIN_EMAIL = os.getenv("DEX_SERVICE_ADMIN_EMAIL", "").strip()
DEX_SERVICE_ADMIN_PASSWORD = os.getenv("DEX_SERVICE_ADMIN_PASSWORD", "").strip()
JWT_ISSUER = os.getenv("JWT_ISSUER", "dex-security-studio").strip()

SECRET_KEY = os.getenv("SECRET_KEY", "").strip()
if len(SECRET_KEY) < 32:
    import secrets as _secrets
    print("[Security Studio Auth] WARNING: SECRET_KEY missing or too short; using a random key for this process only.")
    SECRET_KEY = _secrets.token_hex(32)
ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE_MINUTES = int(os.getenv("ACCESS_TOKEN_EXPIRE_MINUTES", "720"))
REMEMBER_ME_DAYS = int(os.getenv("REMEMBER_ME_DAYS", "7"))

BOOTSTRAP_ADMIN_EMAIL = (os.getenv("SECURITY_BOOTSTRAP_ADMIN_EMAIL") or os.getenv("QA_BOOTSTRAP_ADMIN_EMAIL", "")).strip().lower()
BOOTSTRAP_ADMIN_HASH = (os.getenv("SECURITY_BOOTSTRAP_ADMIN_BCRYPT") or os.getenv("QA_BOOTSTRAP_ADMIN_BCRYPT", "")).strip()

_REVOKED: Dict[str, float] = {}
_FAILED_LOGINS: Dict[str, List[float]] = {}
_AUTH_LOCK = _threading.Lock()
LOGIN_MAX_FAILURES = int(os.getenv("LOGIN_MAX_FAILURES", "5"))
LOGIN_WINDOW_SECONDS = int(os.getenv("LOGIN_WINDOW_SECONDS", "300"))
_REDIS_CLIENT = None
_REDIS_CHECKED = False


def _get_redis():
    global _REDIS_CLIENT, _REDIS_CHECKED
    if _REDIS_CHECKED:
        return _REDIS_CLIENT
    _REDIS_CHECKED = True
    redis_url = os.getenv("REDIS_URL", "").strip()
    if not redis_url:
        return None
    try:
        import redis as _redis_mod
        client = _redis_mod.from_url(redis_url, socket_connect_timeout=0.5, socket_timeout=0.5, decode_responses=True)
        client.ping()
        _REDIS_CLIENT = client
    except Exception:
        _REDIS_CLIENT = None
    return _REDIS_CLIENT


def _tok_key(token: str) -> str:
    return _hashlib.sha256(token.encode("utf-8")).hexdigest()


def revoke_token(token: str) -> None:
    claims = decode_token(token)
    exp_ts = float((claims or {}).get("exp") or time.time() + 86400)
    ttl = max(60, int(exp_ts - time.time()))
    tok_digest = _tok_key(token)
    r = _get_redis()
    if r is not None:
        try:
            r.setex(f"dex:sec:revoked:{tok_digest}", ttl, "1")
        except Exception:
            pass
    with _AUTH_LOCK:
        _REVOKED[tok_digest] = exp_ts
        now = time.time()
        for k in [k for k, exp in _REVOKED.items() if exp < now]:
            _REVOKED.pop(k, None)


def is_revoked(token: str) -> bool:
    tok_digest = _tok_key(token)
    r = _get_redis()
    if r is not None:
        try:
            if r.exists(f"dex:sec:revoked:{tok_digest}"):
                return True
        except Exception:
            pass
    with _AUTH_LOCK:
        exp = _REVOKED.get(tok_digest)
        if exp is not None:
            if exp < time.time():
                _REVOKED.pop(tok_digest, None)
                return False
            return True
        return False


def login_blocked(key: str) -> bool:
    r = _get_redis()
    if r is not None:
        try:
            cnt = r.get(f"dex:sec:login_fail:{_tok_key(key)}")
            if cnt is not None and int(cnt) >= LOGIN_MAX_FAILURES:
                return True
        except Exception:
            pass
    now = time.time()
    with _AUTH_LOCK:
        hits = [t for t in _FAILED_LOGINS.get(key, []) if now - t < LOGIN_WINDOW_SECONDS]
        _FAILED_LOGINS[key] = hits
        return len(hits) >= LOGIN_MAX_FAILURES


def record_login_failure(key: str) -> None:
    r = _get_redis()
    if r is not None:
        try:
            rk = f"dex:sec:login_fail:{_tok_key(key)}"
            pipe = r.pipeline()
            pipe.incr(rk)
            pipe.expire(rk, LOGIN_WINDOW_SECONDS)
            pipe.execute()
        except Exception:
            pass
    with _AUTH_LOCK:
        _FAILED_LOGINS.setdefault(key, []).append(time.time())


def clear_login_failures(key: str) -> None:
    r = _get_redis()
    if r is not None:
        try:
            r.delete(f"dex:sec:login_fail:{_tok_key(key)}")
        except Exception:
            pass
    with _AUTH_LOCK:
        _FAILED_LOGINS.pop(key, None)

security_bearer = HTTPBearer(auto_error=False)


# ── Pydantic Models ────────────────────────────────────────────────────────────
class LoginRequest(BaseModel):
    email: str
    password: str
    remember_me: Optional[bool] = False


class RegisterRequest(BaseModel):
    first_name: str
    last_name: str
    email: str
    password: str
    company: Optional[str] = None
    job_role: Optional[str] = None
    workspace_type: Optional[str] = "enterprise"
    terms_accepted: Optional[bool] = True


class GoogleAuthRequest(BaseModel):
    code: str
    redirect_uri: Optional[str] = None


class RefreshTokenRequest(BaseModel):
    refresh_token: str


class UserProfile(BaseModel):
    id: Optional[int] = None
    email: str
    first_name: Optional[str] = None
    last_name: Optional[str] = None
    full_name: Optional[str] = None
    name: Optional[str] = None
    role: Optional[str] = "User"
    organization: Optional[str] = None
    organization_id: Optional[int] = None
    workspace_tier: Optional[str] = "enterprise"
    company: Optional[str] = None
    job_role: Optional[str] = None


class LoginResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    expires_in: int
    user: Dict[str, Any]
    refresh_token: Optional[str] = None


# ── DeX Core Service Account Token ─────────────────────────────────────────────
_service_token_lock = _threading.Lock()


_dex_pub_key_cache: Dict[str, Tuple[str, float]] = {}


def _post_dex_core_json(url: str, payload: Dict[str, Any], timeout: float = 4.0) -> Optional[requests.Response]:
    """
    Posts JSON to DeX Core API, automatically encrypting with ALE (RSA-OAEP + AES-256-GCM)
    when DeX Core exposes /v1/meta/public-key or requires ALE.
    """
    import json as _json
    import urllib.parse as _up
    parsed = _up.urlparse(url)
    base = f"{parsed.scheme}://{parsed.netloc}"

    def _try_ale_post() -> Optional[requests.Response]:
        pub_pem = None
        now = time.time()
        cached = _dex_pub_key_cache.get(base)
        if cached and now - cached[1] < 3600:
            pub_pem = cached[0]
        else:
            for meta_path in ("/v1/meta/public-key", "/api/v1/meta/public-key"):
                try:
                    mr = requests.get(f"{base}{meta_path}", timeout=min(timeout, 2.0))
                    if mr.status_code == 200:
                        pub_pem = (mr.json() or {}).get("public_key")
                        if pub_pem:
                            _dex_pub_key_cache[base] = (pub_pem, now)
                            break
                except Exception:
                    continue
        if not pub_pem:
            return None
        try:
            from cryptography.hazmat.primitives.asymmetric import padding as _pad
            from cryptography.hazmat.primitives import hashes as _hashes, serialization as _ser
            from cryptography.hazmat.primitives.ciphers.aead import AESGCM as _AESGCM
            import base64 as _b64

            srv_key = _ser.load_pem_public_key(pub_pem.encode("utf-8"))
            aes_key = _AESGCM.generate_key(bit_length=256)
            iv = os.urandom(12)
            enc_full = _AESGCM(aes_key).encrypt(iv, _json.dumps(payload).encode("utf-8"), None)
            enc_key = srv_key.encrypt(
                aes_key,
                _pad.OAEP(mgf=_pad.MGF1(algorithm=_hashes.SHA256()), algorithm=_hashes.SHA256(), label=None),
            )
            envelope = {
                "encrypted_key": _b64.b64encode(enc_key).decode("utf-8"),
                "iv": _b64.b64encode(iv).decode("utf-8"),
                "tag": _b64.b64encode(enc_full[-16:]).decode("utf-8"),
                "ciphertext": _b64.b64encode(enc_full[:-16]).decode("utf-8"),
            }
            return requests.post(
                url,
                json=envelope,
                headers={"Content-Type": "application/json", "X-Encrypted-Payload": "true"},
                timeout=timeout,
            )
        except Exception:
            return None

    if base in _dex_pub_key_cache:
        ale_resp = _try_ale_post()
        if ale_resp is not None:
            return ale_resp

    resp = requests.post(url, json=payload, timeout=timeout)
    if resp.status_code == 400 and "ALE_ENCRYPTION_REQUIRED" in (resp.text or ""):
        ale_resp = _try_ale_post()
        if ale_resp is not None:
            return ale_resp
    return resp


def get_dex_core_service_token() -> Optional[str]:
    """Obtains and caches a machine-to-machine service Bearer token from DeX Core API."""
    global _cached_dex_service_token, _cached_dex_service_token_exp, _cached_dex_api_url
    now = time.time()
    with _service_token_lock:
        if _cached_dex_service_token and now < (_cached_dex_service_token_exp - 60.0):
            return _cached_dex_service_token

        if not DEX_SERVICE_ADMIN_EMAIL or not DEX_SERVICE_ADMIN_PASSWORD:
            return None

        login_payload = {
            "email": DEX_SERVICE_ADMIN_EMAIL,
            "password": DEX_SERVICE_ADMIN_PASSWORD,
            "remember_me": True,
        }

        candidates_to_try = []
        if _cached_dex_api_url:
            candidates_to_try.append(_cached_dex_api_url)
        for cand in DEX_API_CANDIDATES:
            if cand and cand not in candidates_to_try:
                candidates_to_try.append(cand)

        for base_url in candidates_to_try:
            try:
                from urllib.parse import urlparse
                parsed = urlparse(base_url)
                h = parsed.hostname or "127.0.0.1"
                p = parsed.port or (443 if parsed.scheme == "https" else 80)
                if not is_host_port_reachable(h, p, timeout=0.5):
                    continue

                for login_path in ("/api/v1/auth/login", "/auth/login"):
                    login_url = f"{base_url.rstrip('/')}{login_path}"
                    try:
                        resp = _post_dex_core_json(login_url, login_payload, timeout=7.0)
                        if resp is not None and resp.status_code == 200:
                            data = resp.json()
                            token = data.get("access_token")
                            if token:
                                _cached_dex_service_token = token
                                _cached_dex_service_token_exp = now + float(data.get("expires_in") or 3600.0)
                                _cached_dex_api_url = base_url
                                return token
                    except Exception:
                        continue
            except Exception:
                continue
    return None


# ── Database Connection Helpers ────────────────────────────────────────────────
_cached_dex_postgres_dsn = None
_last_failed_dex_postgres_time = 0.0


def get_dex_postgres_conn():
    """Attempts to connect to DeX primary PostgreSQL database with fast connection caching."""
    global _cached_dex_postgres_dsn, _last_failed_dex_postgres_time
    if not DEX_DATABASE_URL:
        return None
    now = time.time()
    if not _cached_dex_postgres_dsn and (now - _last_failed_dex_postgres_time < 30.0):
        return None
    try:
        import psycopg2
        if _cached_dex_postgres_dsn:
            try:
                return psycopg2.connect(_cached_dex_postgres_dsn, connect_timeout=0.5)
            except Exception:
                _cached_dex_postgres_dsn = None

        for cand in [DEX_DATABASE_URL]:
            try:
                from urllib.parse import urlparse
                parsed = urlparse(cand)
                h = parsed.hostname or "127.0.0.1"
                p = parsed.port or 5432
                if not is_host_port_reachable(h, p, timeout=0.3):
                    continue
                conn = psycopg2.connect(cand, connect_timeout=1.0)
                _cached_dex_postgres_dsn = cand
                return conn
            except Exception:
                continue
        _last_failed_dex_postgres_time = time.time()
        return None
    except Exception:
        _last_failed_dex_postgres_time = time.time()
        return None


def get_dex_db_conn() -> Optional[sqlite3.Connection]:
    """Connects to DeX SQLite fallback database across candidate disk locations."""
    candidates = [
        DEX_SQLITE_PATH,
        DEX_ROOT / "backend" / "dex_v2_fallback.db",
        STANDALONE_ROOT.parent / "backend" / "dex_v2_fallback.db",
        Path("/mnt/data/dex/dex-qa/services/backend/dex_v2_fallback.db"),
        Path("/mnt/data/dex/backend/dex_v2_fallback.db"),
        Path("/mnt/data/dex/dex_v2_fallback.db"),
        STANDALONE_ROOT / "backend" / "dex_v2_fallback.db",
        DEX_ROOT / "dex_v2_fallback.db",
        Path.home() / ".dex_qa" / "dex_v2_fallback.db",
    ]
    for p in candidates:
        if p and p.exists():
            try:
                conn = sqlite3.connect(str(p), timeout=5.0)
                conn.row_factory = sqlite3.Row
                return conn
            except Exception:
                continue
    return None


def query_dex_db(query: str, params: tuple = ()) -> List[Dict[str, Any]]:
    """Queries DeX database: 1. PostgreSQL (dex_db), 2. SQLite (dex_v2_fallback.db)."""
    pg_conn = get_dex_postgres_conn()
    if pg_conn:
        try:
            with pg_conn.cursor() as cur:
                pg_query = query.replace("?", "%s")
                cur.execute(pg_query, params)
                if cur.description:
                    cols = [d[0] for d in cur.description]
                    rows = cur.fetchall()
                    if rows:
                        return [dict(zip(cols, r)) for r in rows]
        except Exception:
            pass
        finally:
            try:
                pg_conn.close()
            except Exception:
                pass

    sql_conn = get_dex_db_conn()
    if sql_conn:
        try:
            cur = sql_conn.cursor()
            cur.execute(query, params)
            rows = cur.fetchall()
            if rows:
                return [dict(r) for r in rows]
        except Exception:
            pass
        finally:
            try:
                sql_conn.close()
            except Exception:
                pass

    return []


def fetch_dex_core_api(endpoint: str, token: Optional[str] = None, timeout: float = 3.0) -> Optional[Any]:
    """Queries DeX Core Backend API with token forwarding and automatic machine-to-machine service token fallback."""
    global _cached_dex_api_url
    clean_ep = "/" + endpoint.lstrip("/")

    def _do_get(base_url: str, bearer: Optional[str]) -> Tuple[Optional[int], Optional[Any]]:
        headers = {"Accept": "application/json"}
        if bearer:
            clean_b = bearer.replace("Bearer ", "").replace("bearer ", "").strip()
            headers["Authorization"] = f"Bearer {clean_b}"
        url = f"{base_url.rstrip('/')}{clean_ep}"
        try:
            r = requests.get(url, headers=headers, timeout=timeout)
            if r.status_code == 200:
                try:
                    return 200, r.json()
                except Exception:
                    return 200, r.text
            return r.status_code, None
        except Exception:
            return None, None

    candidates_to_try = []
    if _cached_dex_api_url:
        candidates_to_try.append(_cached_dex_api_url)
    for cand in DEX_API_CANDIDATES:
        if cand and cand not in candidates_to_try:
            candidates_to_try.append(cand)

    # 1. Forwarded user token if provided
    tried_user_token = False
    if token:
        tried_user_token = True
        for base_url in candidates_to_try:
            try:
                from urllib.parse import urlparse
                parsed = urlparse(base_url)
                h = parsed.hostname or "127.0.0.1"
                p = parsed.port or (443 if parsed.scheme == "https" else 80)
                if not is_host_port_reachable(h, p, timeout=0.5):
                    continue
                status_code, data = _do_get(base_url, token)
                if status_code == 200:
                    _cached_dex_api_url = base_url
                    return data
                if status_code in (401, 403):
                    break
            except Exception:
                continue

    # 2. Automated Service Account Fallback
    service_token = get_dex_core_service_token()
    if service_token:
        if not (tried_user_token and token and token.strip() == service_token.strip()):
            for base_url in candidates_to_try:
                try:
                    from urllib.parse import urlparse
                    parsed = urlparse(base_url)
                    h = parsed.hostname or "127.0.0.1"
                    p = parsed.port or (443 if parsed.scheme == "https" else 80)
                    if not is_host_port_reachable(h, p, timeout=0.5):
                        continue
                    status_code, data = _do_get(base_url, service_token)
                    if status_code == 200:
                        _cached_dex_api_url = base_url
                        return data
                except Exception:
                    continue

    return None


# ── Token Generation & Decoding ───────────────────────────────────────────────
def create_access_token(data: Dict[str, Any], remember_me: bool = False, sid: Optional[str] = None) -> str:
    to_encode = data.copy()
    now = datetime.utcnow()
    expire_delta = timedelta(days=REMEMBER_ME_DAYS) if remember_me else timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES)
    expire = now + expire_delta
    to_encode.update({
        "iss": JWT_ISSUER,
        "exp": expire,
        "iat": now,
        "sub": str(data.get("email") or data.get("sub") or data.get("id") or "user"),
        "email": str(data.get("email") or data.get("sub") or ""),
        "role": str(data.get("role") or "User"),
        "workspace_tier": str(data.get("workspace_tier") or "enterprise"),
        "remember_me": remember_me,
    })
    eff_sid = sid or data.get("sid") or data.get("session_state")
    if eff_sid:
        to_encode["sid"] = str(eff_sid)
        to_encode["session_state"] = str(eff_sid)
    return jwt.encode(to_encode, SECRET_KEY, algorithm=ALGORITHM)


def decode_token(token: str) -> Optional[Dict[str, Any]]:
    """
    Check 2 Cryptographic JWT Decoder:
      1. Verifies local/DeX HS256 JWTs signed with SECRET_KEY.
      2. Verifies Keycloak RS256 JWTs against Keycloak JWKS / realm public key.
    Rejects mfa_pending and revoked tokens.
    """
    if not token or is_revoked(token):
        return None
    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
        if payload.get("scope") == "mfa_pending":
            return None
        return payload
    except Exception:
        pass
    try:
        from core.keycloak_validator import keycloak_jwt_validator
        kc_claims = keycloak_jwt_validator.verify_token(token)
        if kc_claims and kc_claims.get("scope") != "mfa_pending":
            return kc_claims
    except Exception:
        pass
    return None


def decode_token_with_sid(token: str) -> Tuple[Optional[str], Optional[str]]:
    claims = decode_token(token)
    if not claims:
        return None, None
    email = claims.get("email") or claims.get("preferred_username") or claims.get("sub")
    sid = claims.get("sid") or claims.get("session_state")
    return (str(email), str(sid) if sid else None) if email else (None, None)


# ── Core Authentication Functions ─────────────────────────────────────────────
def verify_password_hash(plain_password: str, hashed_password: str) -> bool:
    try:
        if not hashed_password or not plain_password:
            return False
        return bcrypt.checkpw(plain_password.encode("utf-8"), hashed_password.encode("utf-8"))
    except Exception:
        return False


def hash_password(plain_password: str) -> str:
    return bcrypt.hashpw(plain_password.encode("utf-8"), bcrypt.gensalt()).decode("utf-8")


def authenticate_user(email: str, password: str, remember_me: bool = False) -> Tuple[Optional[Dict[str, Any]], Optional[str]]:
    """
    Tiered authentication:
    1. Check DeX API / Keycloak (with ALE support)
    2. Check DeX database directly (Postgres / SQLite)
    3. Check Bootstrap Admin bcrypt hash from environment
    """
    global _cached_dex_api_url
    clean_email = email.strip().lower()

    # 1. DeX Core API
    candidates_to_try = []
    if _cached_dex_api_url:
        candidates_to_try.append(_cached_dex_api_url)
    for cand in DEX_API_CANDIDATES:
        if cand and cand not in candidates_to_try:
            candidates_to_try.append(cand)

    for base_url in candidates_to_try:
        try:
            from urllib.parse import urlparse
            parsed = urlparse(base_url)
            h = parsed.hostname or "127.0.0.1"
            p = parsed.port or (443 if parsed.scheme == "https" else 80)
            if not is_host_port_reachable(h, p, timeout=0.5):
                continue

            for login_path in ("/api/v1/auth/login", "/auth/login"):
                try:
                    resp = _post_dex_core_json(
                        f"{base_url.rstrip('/')}{login_path}",
                        {"email": clean_email, "password": password, "remember_me": remember_me},
                        timeout=4.0,
                    )
                    if resp is not None and resp.status_code == 200:
                        data = resp.json()
                        tok = data.get("access_token")
                        sid = data.get("session_state")
                        u_info = data.get("user") or {}
                        role = u_info.get("role") or u_info.get("job_role") or "User"
                        f_name = u_info.get("first_name") or ""
                        l_name = u_info.get("last_name") or ""
                        full_name = u_info.get("full_name") or f"{f_name} {l_name}".strip() or clean_email.split("@")[0].title()
                        user_dict = {
                            "id": u_info.get("id", 1),
                            "email": clean_email,
                            "first_name": f_name or full_name.split()[0],
                            "last_name": l_name or (full_name.split()[-1] if len(full_name.split()) > 1 else ""),
                            "full_name": full_name,
                            "name": full_name,
                            "role": role,
                            "organization": u_info.get("organization", "DeX Security Org"),
                            "organization_id": u_info.get("organization_id", 1),
                            "workspace_tier": u_info.get("workspace_tier", "enterprise"),
                            "company": u_info.get("company", "Colakin DeX"),
                            "job_role": u_info.get("job_role", "Security Engineer"),
                        }
                        _cached_dex_api_url = base_url
                        if tok and decode_token(tok):
                            if data.get("refresh_token"):
                                user_dict["_upstream_refresh_token"] = data.get("refresh_token")
                            return user_dict, tok
                        return user_dict, create_access_token(user_dict, remember_me=remember_me, sid=sid)
                except Exception:
                    continue
        except Exception:
            continue

    # 2. Direct DeX Database Query
    try:
        rows = query_dex_db(
            "SELECT id, email, hashed_password, first_name, last_name, full_name, "
            "job_role, company, workspace_type, organization_id FROM users WHERE LOWER(email) = LOWER(?)",
            (clean_email,)
        )
        if rows:
            u_row = rows[0]
            db_hash = u_row.get("hashed_password") or ""
            if verify_password_hash(password, db_hash):
                role = u_row.get("job_role") or "Developer"
                f_name = u_row.get("first_name") or ""
                l_name = u_row.get("last_name") or ""
                full_name = u_row.get("full_name") or f"{f_name} {l_name}".strip() or clean_email.split("@")[0].title()
                user_dict = {
                    "id": u_row.get("id"),
                    "email": u_row.get("email"),
                    "first_name": f_name or full_name.split()[0],
                    "last_name": l_name or (full_name.split()[-1] if len(full_name.split()) > 1 else ""),
                    "full_name": full_name,
                    "name": full_name,
                    "role": role,
                    "organization": "DeX Security",
                    "organization_id": u_row.get("organization_id") or 1,
                    "workspace_tier": u_row.get("workspace_type") or "enterprise",
                    "company": u_row.get("company") or "Colakin DeX",
                    "job_role": u_row.get("job_role") or "Security Engineer",
                }
                tok = create_access_token(user_dict, remember_me=remember_me)
                return user_dict, tok
    except Exception as e:
        print(f"[Security Auth] Notice querying DB for user: {e}")

    # 3. Bootstrap Admin (verified against explicit environment bcrypt hash only)
    eff_boot_email = (os.getenv("SECURITY_BOOTSTRAP_ADMIN_EMAIL") or os.getenv("QA_BOOTSTRAP_ADMIN_EMAIL") or BOOTSTRAP_ADMIN_EMAIL).strip().lower()
    eff_boot_hash = (os.getenv("SECURITY_BOOTSTRAP_ADMIN_BCRYPT") or os.getenv("QA_BOOTSTRAP_ADMIN_BCRYPT") or BOOTSTRAP_ADMIN_HASH).strip()
    if eff_boot_email and eff_boot_hash and clean_email == eff_boot_email and verify_password_hash(password, eff_boot_hash):
        user_dict = {
            "id": 1,
            "email": clean_email,
            "first_name": "DeX",
            "last_name": "Admin",
            "full_name": "DeX Administrator",
            "name": "DeX Administrator",
            "role": "Super Admin",
            "organization": "DeX Primary Organization",
            "organization_id": 1,
            "workspace_tier": "enterprise",
            "company": "Colakin DeX",
            "job_role": "Security Engineer",
        }
        tok = create_access_token(user_dict, remember_me=remember_me)
        return user_dict, tok

    return None, None


def register_user(req: RegisterRequest) -> Tuple[Dict[str, Any], str]:
    """Registers a new user in DeX database and issues token."""
    clean_email = req.email.strip().lower()
    hashed = hash_password(req.password)
    full_name = f"{req.first_name} {req.last_name}".strip()

    conn = get_dex_db_conn()
    if conn:
        try:
            cursor = conn.cursor()
            # Check existing
            cursor.execute("SELECT id FROM users WHERE LOWER(email) = LOWER(?)", (clean_email,))
            if cursor.fetchone():
                raise HTTPException(status_code=400, detail="An account with this email address already exists.")

            # Insert organization if needed
            org_id = 1
            cursor.execute("SELECT id FROM organizations LIMIT 1")
            first_org = cursor.fetchone()
            if first_org:
                org_id = first_org["id"] if isinstance(first_org, dict) else first_org[0]

            cursor.execute(
                """
                INSERT INTO users (
                    email, hashed_password, first_name, last_name, full_name,
                    workspace_type, company, job_role, is_active, is_verified, terms_accepted,
                    organization_id, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 1, 1, ?, ?, datetime('now'))
                """,
                (
                    clean_email, hashed, req.first_name, req.last_name, full_name,
                    req.workspace_type or "enterprise", req.company or "", req.job_role or "Security Engineer",
                    1 if req.terms_accepted else 0, org_id
                )
            )
            conn.commit()
            new_id = cursor.lastrowid
        except HTTPException:
            raise
        except Exception as e:
            print(f"[Security Auth] Database insert notice: {e}")
            new_id = int(time.time())
        finally:
            try:
                conn.close()
            except Exception:
                pass
    else:
        new_id = int(time.time())

    user_dict = {
        "id": new_id,
        "email": clean_email,
        "first_name": req.first_name,
        "last_name": req.last_name,
        "full_name": full_name,
        "name": full_name,
        "role": req.job_role or "Developer",
        "organization": req.company or "DeX Security",
        "organization_id": 1,
        "workspace_tier": req.workspace_type or "enterprise",
        "company": req.company,
        "job_role": req.job_role,
    }
    tok = create_access_token(user_dict, remember_me=True)
    return user_dict, tok


def get_current_user(
    request: Request,
    credentials: Optional[HTTPAuthorizationCredentials] = Depends(security_bearer)
) -> UserProfile:
    token = None
    if credentials:
        token = credentials.credentials
    if not token and hasattr(request, "headers"):
        auth_hdr = request.headers.get("Authorization") or request.headers.get("authorization")
        if auth_hdr and "bearer " in auth_hdr.lower():
            token = auth_hdr.split(" ", 1)[1].strip()
    if not token and hasattr(request, "cookies"):
        token = request.cookies.get("dex_token") or request.cookies.get("dex_access_token")
    if not token and hasattr(request, "query_params"):
        token = request.query_params.get("token")

    if not token or is_revoked(token):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication required. Please sign in to access DeX Security Studio.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    claims = decode_token(token)
    if not claims:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Session token invalid or expired. Please sign in again.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    email = claims.get("email") or claims.get("sub")
    if not email:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Session token missing identity claim.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    sid = claims.get("sid") or claims.get("session_state")
    if sid:
        try:
            from core.keycloak_validator import is_keycloak_session_active
            if not is_keycloak_session_active(str(sid), str(email)):
                raise HTTPException(
                    status_code=status.HTTP_401_UNAUTHORIZED,
                    detail="Session not active in Keycloak. Please log in again.",
                    headers={"WWW-Authenticate": "Bearer"},
                )
        except HTTPException:
            raise
        except Exception:
            pass

    # 1. Try hydrating user details from DeX Core API
    try:
        dex_user_data = fetch_dex_core_api("/api/v1/auth/me", token=token) or fetch_dex_core_api("/auth/me", token=token)
        if dex_user_data and isinstance(dex_user_data, dict) and str(dex_user_data.get("email", "")).lower() == email.lower():
            u_email = dex_user_data.get("email") or email
            f_name = dex_user_data.get("first_name") or ""
            l_name = dex_user_data.get("last_name") or ""
            combined = f"{f_name} {l_name}".strip()
            email_name = u_email.split("@")[0].replace(".", " ").replace("_", " ").title()
            user_name = (combined if combined and combined.lower() != "user" else None) or dex_user_data.get("full_name") or dex_user_data.get("name") or email_name
            return UserProfile(
                id=dex_user_data.get("id", 1),
                email=u_email,
                role=dex_user_data.get("role") or dex_user_data.get("job_role") or "User",
                name=user_name,
                full_name=user_name,
                first_name=f_name or user_name.split()[0],
                last_name=l_name or (user_name.split()[-1] if len(user_name.split()) > 1 else ""),
                organization=dex_user_data.get("organization") or dex_user_data.get("company") or "Colakin DeX",
                organization_id=dex_user_data.get("organization_id", 1),
                workspace_tier=dex_user_data.get("workspace_tier") or dex_user_data.get("workspace_type") or "enterprise",
                company=dex_user_data.get("company") or "Colakin DeX",
                job_role=dex_user_data.get("job_role") or "Security Engineer",
            )
    except Exception:
        pass

    # 2. Try looking up in DeX database
    try:
        rows = query_dex_db(
            "SELECT id, email, first_name, last_name, full_name, job_role, company, workspace_type, organization_id FROM users WHERE LOWER(email) = LOWER(?)",
            (email,)
        )
        if rows:
            row = rows[0]
            f_name = row.get("first_name") or ""
            l_name = row.get("last_name") or ""
            combined = f"{f_name} {l_name}".strip()
            email_name = email.split("@")[0].replace(".", " ").replace("_", " ").title()
            user_name = (combined if combined and combined.lower() != "user" else None) or row.get("full_name") or email_name
            return UserProfile(
                id=row["id"],
                email=row["email"],
                role=row.get("job_role") or "Developer",
                name=user_name,
                full_name=user_name,
                first_name=f_name or user_name.split()[0],
                last_name=l_name or (user_name.split()[-1] if len(user_name.split()) > 1 else ""),
                organization=row.get("company") or "Colakin DeX",
                organization_id=row.get("organization_id", 1),
                workspace_tier=row.get("workspace_type") or "enterprise",
                company=row.get("company") or "Colakin DeX",
                job_role=row.get("job_role") or "Security Engineer",
            )
    except Exception:
        pass

    # 3. Fallback to token claims
    email_name = email.split("@")[0].replace(".", " ").replace("_", " ").title()
    full_name = claims.get("full_name") or claims.get("name") or email_name
    return UserProfile(
        id=claims.get("id") or claims.get("user_id") or 1,
        email=email,
        first_name=claims.get("first_name") or full_name.split()[0] or email.split("@")[0].title(),
        last_name=claims.get("last_name") or (full_name.split()[-1] if len(full_name.split()) > 1 else ""),
        full_name=full_name,
        name=full_name,
        role=claims.get("role") or "User",
        organization=claims.get("organization") or "DeX Security Org",
        organization_id=claims.get("organization_id") or 1,
        workspace_tier=claims.get("workspace_tier") or "enterprise",
        company=claims.get("company") or "Colakin DeX",
        job_role=claims.get("job_role") or "Security Engineer",
    )


def get_optional_user(
    request: Request,
    credentials: Optional[HTTPAuthorizationCredentials] = Depends(security_bearer)
) -> Optional[UserProfile]:
    try:
        return get_current_user(request, credentials)
    except Exception:
        return None
