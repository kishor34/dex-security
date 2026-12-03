"""
Colakin DeX Standalone Security Studio - Keycloak RS256 JWKS & Session Liveness Validator
Implements Check 2 downstream verification using PyJWT + Keycloak Admin session checks.
"""

from __future__ import annotations

import logging
import os
import socket
import threading
import time
import urllib.parse
from typing import Any, Dict, Optional, Tuple

import jwt
import requests

logger = logging.getLogger("dex.sec.security.keycloak")


class KeycloakJWTValidator:
    """
    Validates RS256 JWT tokens issued by Keycloak against its public JWKS endpoint.
    Uses PyJWT (cryptography backend) and caches JWKS keys with thread-safe TTL refresh.
    """

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._jwks_by_kid: Dict[str, Any] = {}
        self._last_refresh: float = 0.0

    @property
    def keycloak_url(self) -> str:
        return os.getenv("KEYCLOAK_URL", "https://dex-keycloak.colakin.com").strip().rstrip("/")

    @property
    def realm(self) -> str:
        return os.getenv("KEYCLOAK_REALM", "dex-enterprise-realm").strip()

    @property
    def jwks_uri(self) -> str:
        override = os.getenv("KEYCLOAK_JWKS_URI", "").strip()
        if override:
            return override
        return f"{self.keycloak_url}/realms/{self.realm}/protocol/openid-connect/certs"

    @property
    def allowed_issuers(self) -> Tuple[str, ...]:
        issuers = [f"{self.keycloak_url}/realms/{self.realm}"]
        custom_iss = os.getenv("KEYCLOAK_ISSUER", "").strip().rstrip("/")
        if custom_iss and custom_iss not in issuers:
            issuers.append(custom_iss)
        pub_url = os.getenv("KEYCLOAK_PUBLIC_URL", "").strip().rstrip("/")
        if pub_url:
            pub_iss = f"{pub_url}/realms/{self.realm}"
            if pub_iss not in issuers:
                issuers.append(pub_iss)
        return tuple(issuers)

    @property
    def refresh_ttl(self) -> int:
        return int(os.getenv("JWKS_REFRESH_SECONDS", "300"))

    def is_reachable(self, timeout_s: float = 1.5) -> bool:
        try:
            parsed = urllib.parse.urlparse(self.keycloak_url)
            host = parsed.hostname or "localhost"
            port = parsed.port or (443 if parsed.scheme == "https" else 80)
            with socket.create_connection((host, port), timeout=timeout_s):
                return True
        except Exception:
            return False

    def refresh_jwks(self, force: bool = False) -> None:
        now = time.time()
        with self._lock:
            if not force and self._jwks_by_kid and (now - self._last_refresh) < self.refresh_ttl:
                return
            resp = requests.get(self.jwks_uri, timeout=5)
            resp.raise_for_status()
            keys = resp.json().get("keys", [])
            parsed: Dict[str, Any] = {}
            for jwk in keys:
                if isinstance(jwk, dict) and jwk.get("kid"):
                    try:
                        parsed[jwk["kid"]] = jwt.algorithms.RSAAlgorithm.from_jwk(jwk)
                    except Exception:
                        continue
            if parsed:
                self._jwks_by_kid = parsed
                self._last_refresh = now

    def set_static_jwk(self, kid: str, public_key: Any) -> None:
        with self._lock:
            self._jwks_by_kid[kid] = public_key
            self._last_refresh = time.time()

    def verify_token(self, token: str) -> Optional[Dict[str, Any]]:
        try:
            header = jwt.get_unverified_header(token)
        except Exception:
            return None

        if header.get("alg") != "RS256":
            return None
        kid = header.get("kid")
        if not kid:
            return None

        key = self._jwks_by_kid.get(kid)
        if key is None:
            try:
                self.refresh_jwks(force=True)
                key = self._jwks_by_kid.get(kid)
            except Exception as exc:
                logger.debug(f"[KeycloakJWT] JWKS refresh skipped/failed: {exc}")
                key = self._jwks_by_kid.get(kid)

        if key is None:
            static_pem = os.getenv("KEYCLOAK_REALM_PUBLIC_KEY", "").strip()
            if static_pem:
                if "BEGIN PUBLIC KEY" not in static_pem:
                    static_pem = f"-----BEGIN PUBLIC KEY-----\n{static_pem}\n-----END PUBLIC KEY-----"
                key = static_pem

        if key is None:
            return None

        for iss in self.allowed_issuers:
            try:
                claims = jwt.decode(
                    token,
                    key,
                    algorithms=["RS256"],
                    issuer=iss,
                    options={"verify_aud": False, "require": ["exp"]},
                    leeway=15,
                )
                return claims
            except jwt.InvalidIssuerError:
                continue
            except Exception:
                return None
        return None


keycloak_jwt_validator = KeycloakJWTValidator()

_admin_token_cache: Tuple[Optional[str], float] = (None, 0.0)
_session_cache: Dict[str, Tuple[bool, float]] = {}
_kc_lock = threading.Lock()


def get_keycloak_admin_token() -> Optional[str]:
    if not keycloak_jwt_validator.is_reachable():
        return None

    global _admin_token_cache
    now = time.time()
    with _kc_lock:
        tok, exp = _admin_token_cache
        if tok and now < exp:
            return tok

    kc_url = keycloak_jwt_validator.keycloak_url
    admin_user = os.getenv("KEYCLOAK_ADMIN_USER", "admin").strip()
    admin_pass = os.getenv("KEYCLOAK_ADMIN_PASSWORD", "").strip()
    if not admin_pass:
        return None
    url = f"{kc_url}/realms/master/protocol/openid-connect/token"

    try:
        res = requests.post(
            url,
            data={
                "client_id": "admin-cli",
                "username": admin_user,
                "password": admin_pass,
                "grant_type": "password",
            },
            timeout=5,
        )
        if res.status_code == 200:
            data = res.json()
            access_token = data.get("access_token")
            expires_in = int(data.get("expires_in", 60))
            with _kc_lock:
                _admin_token_cache = (access_token, now + max(10, expires_in - 10))
            return access_token
    except Exception as exc:
        logger.debug(f"[Keycloak] Admin token request failed: {exc}")
    return None


def is_keycloak_session_active(session_id: Optional[str] = None, email: Optional[str] = None) -> bool:
    if os.getenv("KEYCLOAK_SESSION_CHECK", "true").strip().lower() in ("false", "0", "no"):
        return True

    clean_email = (email or "").strip().lower()
    clean_sid = (session_id or "").strip()
    if not clean_sid and not clean_email:
        return True

    cache_key = f"{clean_email}:{clean_sid}"
    now = time.time()
    with _kc_lock:
        if cache_key in _session_cache:
            val, ts = _session_cache[cache_key]
            if now - ts < 120:
                return val

    fail_open = os.getenv("KEYCLOAK_FAIL_OPEN", "true").strip().lower() in ("true", "1", "yes")
    token = get_keycloak_admin_token()
    if not token:
        return True if fail_open else False

    headers = {"Authorization": f"Bearer {token}"}
    kc_url = keycloak_jwt_validator.keycloak_url
    realm = keycloak_jwt_validator.realm
    client_name = os.getenv("KEYCLOAK_CLIENT_ID", "dex-frontend")

    try:
        if clean_email:
            res = requests.get(
                f"{kc_url}/admin/realms/{realm}/users?email={clean_email}&exact=true",
                headers=headers,
                timeout=5,
            )
            if res.status_code == 200 and res.json():
                user_obj = res.json()[0]
                if user_obj.get("enabled") is False:
                    with _kc_lock:
                        _session_cache[cache_key] = (False, now)
                    return False
                if clean_sid:
                    user_id = user_obj.get("id")
                    if user_id:
                        sess_res = requests.get(
                            f"{kc_url}/admin/realms/{realm}/users/{user_id}/sessions",
                            headers=headers,
                            timeout=5,
                        )
                        if sess_res.status_code == 200:
                            active_sids = {s.get("id") for s in sess_res.json() if s.get("id")}
                            is_active = clean_sid in active_sids
                            with _kc_lock:
                                _session_cache[cache_key] = (is_active, now)
                            return is_active

        if clean_sid:
            c_res = requests.get(f"{kc_url}/admin/realms/{realm}/clients", headers=headers, timeout=5)
            if c_res.status_code == 200:
                client_uuid = next((c["id"] for c in c_res.json() if c.get("clientId") == client_name), None)
                if client_uuid:
                    sess_res = requests.get(
                        f"{kc_url}/admin/realms/{realm}/clients/{client_uuid}/user-sessions",
                        headers=headers,
                        timeout=5,
                    )
                    if sess_res.status_code == 200:
                        active_ids = {s.get("id") for s in sess_res.json() if s.get("id")}
                        is_active = clean_sid in active_ids
                        with _kc_lock:
                            _session_cache[cache_key] = (is_active, now)
                        return is_active
    except Exception as exc:
        logger.warning(f"[Keycloak] Session liveness check error: {exc}")
        return True if fail_open else False

    with _kc_lock:
        _session_cache[cache_key] = (True, now)
    return True


def refresh_keycloak_token(refresh_token: str) -> Optional[Dict[str, Any]]:
    if not refresh_token or not keycloak_jwt_validator.is_reachable():
        return None
    kc_url = keycloak_jwt_validator.keycloak_url
    realm = keycloak_jwt_validator.realm
    client_id = os.getenv("KEYCLOAK_CLIENT_ID", "dex-frontend")
    url = f"{kc_url}/realms/{realm}/protocol/openid-connect/token"
    try:
        res = requests.post(
            url,
            data={"client_id": client_id, "grant_type": "refresh_token", "refresh_token": refresh_token},
            timeout=5,
        )
        if res.status_code == 200:
            return res.json()
    except Exception:
        pass
    return None


def logout_keycloak_user(email: str) -> bool:
    token = get_keycloak_admin_token()
    if not token or not email:
        return False
    kc_url = keycloak_jwt_validator.keycloak_url
    realm = keycloak_jwt_validator.realm
    clean_email = email.strip().lower()
    headers = {"Authorization": f"Bearer {token}"}
    try:
        res = requests.get(
            f"{kc_url}/admin/realms/{realm}/users?email={clean_email}&exact=true",
            headers=headers,
            timeout=5,
        )
        if res.status_code == 200 and res.json():
            user_id = res.json()[0]["id"]
            out = requests.post(
                f"{kc_url}/admin/realms/{realm}/users/{user_id}/logout",
                headers=headers,
                timeout=5,
            )
            if out.status_code in (200, 204):
                with _kc_lock:
                    for k in [k for k in _session_cache if k.startswith(f"{clean_email}:")]:
                        _session_cache.pop(k, None)
                return True
    except Exception:
        pass
    return False
