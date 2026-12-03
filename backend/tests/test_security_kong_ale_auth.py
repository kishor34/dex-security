"""
Automated Kong Gateway, Application Layer Encryption (ALE), IDOR Ownership,
and Two-Way JWT Verification Test Suite for DeX Standalone Security Studio Backend.
"""
from __future__ import annotations

import base64
import json
import os
import sys
import time
from pathlib import Path
from unittest.mock import patch

import jwt
import pytest
import yaml
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from fastapi.testclient import TestClient

TESTS_DIR = Path(__file__).resolve().parent
BACKEND_DIR = TESTS_DIR.parent
ROOT_DIR = BACKEND_DIR.parent
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

import auth as auth_mod
import security_studio_api
from core.keycloak_validator import keycloak_jwt_validator
from security_studio_api import app
from security_studio_engine import security_studio_engine


client = TestClient(app)


def _generate_client_keypair():
    priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pub_pem = priv.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode("utf-8")
    return priv, pub_pem.replace("\r", "").replace("\n", "")


def _encrypt_with_server_pub(server_pub_pem: str, payload: dict) -> dict:
    pub_key = serialization.load_pem_public_key(server_pub_pem.encode("utf-8"))
    aes_key = AESGCM.generate_key(bit_length=256)
    iv = os.urandom(12)
    encrypted_full = AESGCM(aes_key).encrypt(iv, json.dumps(payload).encode("utf-8"), None)
    ciphertext, tag = encrypted_full[:-16], encrypted_full[-16:]
    enc_key = pub_key.encrypt(
        aes_key,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None,
        ),
    )
    return {
        "encrypted_key": base64.b64encode(enc_key).decode("utf-8"),
        "iv": base64.b64encode(iv).decode("utf-8"),
        "tag": base64.b64encode(tag).decode("utf-8"),
        "ciphertext": base64.b64encode(ciphertext).decode("utf-8"),
    }


def _decrypt_with_client_priv(client_priv, envelope: dict) -> dict:
    aes_key = client_priv.decrypt(
        base64.b64decode(envelope["encrypted_key"]),
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None,
        ),
    )
    iv = base64.b64decode(envelope["iv"])
    tag = base64.b64decode(envelope["tag"])
    ciphertext = base64.b64decode(envelope["ciphertext"])
    plaintext = AESGCM(aes_key).decrypt(iv, ciphertext + tag, None)
    return json.loads(plaintext.decode("utf-8"))


def test_public_meta_health_and_metrics():
    for path in ("/health", "/api/v1/health", "/v1/meta/public-key", "/api/v1/meta/public-key", "/v1/meta", "/metrics"):
        resp = client.get(path)
        assert resp.status_code == 200, f"{path} failed: {resp.text}"
        assert resp.headers.get("X-Content-Type-Options") == "nosniff"
        assert resp.headers.get("X-Frame-Options") == "DENY"

    pk_data = client.get("/v1/meta/public-key").json()
    assert "-----BEGIN PUBLIC KEY-----" in pk_data["public_key"]
    assert pk_data["algorithm"] == "RSA-OAEP-SHA256"


def test_no_plaintext_admin123_backdoor(monkeypatch):
    monkeypatch.setenv("ENFORCE_ALE", "false")
    monkeypatch.setenv("SECURITY_BOOTSTRAP_ADMIN_EMAIL", "")
    monkeypatch.setenv("SECURITY_BOOTSTRAP_ADMIN_BCRYPT", "")
    monkeypatch.setenv("QA_BOOTSTRAP_ADMIN_EMAIL", "")
    monkeypatch.setenv("QA_BOOTSTRAP_ADMIN_BCRYPT", "")
    monkeypatch.setattr(auth_mod, "_post_dex_core_json", lambda *args, **kwargs: None)
    monkeypatch.setattr(auth_mod, "query_dex_db", lambda *args, **kwargs: [])
    monkeypatch.setattr(auth_mod, "BOOTSTRAP_ADMIN_HASH", "")
    monkeypatch.setattr(auth_mod, "BOOTSTRAP_ADMIN_EMAIL", "")

    # Random email with admin123
    resp = client.post(
        "/api/v1/auth/login",
        json={"email": f"random_{os.urandom(3).hex()}@colakin.com", "password": "admin123"},
    )
    assert resp.status_code == 401

    # admin@dex.com with admin123 is also rejected without db record or env bootstrap
    resp_admin = client.post(
        "/api/v1/auth/login",
        json={"email": "admin@dex.com", "password": "admin123"},
    )
    assert resp_admin.status_code == 401


def test_register_no_privilege_escalation(monkeypatch):
    monkeypatch.setattr(auth_mod, "get_dex_db_conn", lambda: None)
    req = auth_mod.RegisterRequest(
        first_name="Evil",
        last_name="Admin",
        email="attacker_admin@example.com",
        password="ValidPassword#123",
        job_role="Security Analyst",
    )
    user_dict, tok = auth_mod.register_user(req)
    assert user_dict["role"] != "Super Admin"
    assert user_dict["role"] == "Security Analyst"
    claims = auth_mod.decode_token(tok)
    assert claims["role"] != "Super Admin"


def test_ale_hybrid_roundtrip_login_me_and_logout(monkeypatch):
    import bcrypt as _bcrypt

    monkeypatch.setenv("ENFORCE_ALE", "true")
    monkeypatch.setattr(auth_mod, "_post_dex_core_json", lambda *args, **kwargs: None)
    monkeypatch.setattr(auth_mod, "fetch_dex_core_api", lambda *args, **kwargs: None)

    email = f"sec_ale_{os.urandom(4).hex()}@colakin.com"
    password = "SecurityPassword#2026"
    pw_hash = _bcrypt.hashpw(password.encode("utf-8"), _bcrypt.gensalt()).decode("utf-8")
    fake_user_row = {
        "id": 902,
        "email": email,
        "hashed_password": pw_hash,
        "first_name": "Sec",
        "last_name": "Tester",
        "full_name": "Sec Tester",
        "job_role": "Security Engineer",
        "company": "Colakin DeX",
        "workspace_type": "Enterprise",
        "organization_id": 1,
    }
    monkeypatch.setattr(auth_mod, "query_dex_db", lambda q, p=(): [fake_user_row])

    pub_pem = client.get("/v1/meta/public-key").json()["public_key"]
    client_priv, client_pub_header = _generate_client_keypair()

    plaintext_resp = client.post("/api/v1/auth/login", json={"email": email, "password": password})
    assert plaintext_resp.status_code == 400
    assert plaintext_resp.json()["error"] == "ALE_ENCRYPTION_REQUIRED"

    login_env = _encrypt_with_server_pub(pub_pem, {"email": email, "password": password, "remember_me": True})
    login_resp = client.post(
        "/api/v1/auth/login",
        headers={
            "X-Encrypted-Payload": "true",
            "X-Client-Public-Key": client_pub_header,
        },
        json=login_env,
    )
    assert login_resp.status_code == 200, login_resp.text
    assert login_resp.headers.get("x-encrypted-response") == "true"

    login_data = _decrypt_with_client_priv(client_priv, login_resp.json())
    token = login_data["access_token"]

    claims = jwt.decode(token, auth_mod.SECRET_KEY, algorithms=[auth_mod.ALGORITHM])
    assert claims["iss"] == auth_mod.JWT_ISSUER
    assert claims["sub"] == email
    assert claims.get("iat")

    me_resp = client.get(
        "/api/v1/auth/me",
        headers={"Authorization": f"Bearer {token}", "X-Client-Public-Key": client_pub_header},
    )
    assert me_resp.status_code == 200
    assert me_resp.headers.get("x-encrypted-response") == "true"
    assert _decrypt_with_client_priv(client_priv, me_resp.json())["email"] == email

    logout_resp = client.post("/api/v1/auth/logout", headers={"Authorization": f"Bearer {token}"})
    assert logout_resp.status_code == 200
    assert client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {token}"}).status_code == 401


def test_check2_keycloak_rs256_jwks_and_sid_liveness(monkeypatch):
    monkeypatch.setattr(auth_mod, "fetch_dex_core_api", lambda *args, **kwargs: None)
    kc_priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    kid = f"sec-kid-{os.urandom(3).hex()}"
    keycloak_jwt_validator.set_static_jwk(kid, kc_priv.public_key())

    email = f"sec_kc_{os.urandom(4).hex()}@colakin.com"
    now = int(time.time())
    rs256_token = jwt.encode(
        {
            "sub": "kc-sec-user-1",
            "email": email,
            "given_name": "Keycloak",
            "family_name": "SecUser",
            "iss": keycloak_jwt_validator.allowed_issuers[0],
            "sid": "kc-sec-sid-001",
            "iat": now,
            "exp": now + 600,
            "realm_access": {"roles": ["user"]},
        },
        kc_priv,
        algorithm="RS256",
        headers={"kid": kid},
    )

    with patch("core.keycloak_validator.is_keycloak_session_active", return_value=True):
        ok_resp = client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {rs256_token}"})
        assert ok_resp.status_code == 200, ok_resp.text
        assert ok_resp.json()["email"] == email

    with patch("core.keycloak_validator.is_keycloak_session_active", return_value=False):
        revoked_resp = client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {rs256_token}"})
        assert revoked_resp.status_code == 401


def test_session_ownership_idor_guard(monkeypatch):
    monkeypatch.setattr(auth_mod, "fetch_dex_core_api", lambda *args, **kwargs: None)
    alice = f"alice_{os.urandom(3).hex()}@colakin.com"
    bob = f"bob_{os.urandom(3).hex()}@colakin.com"
    alice_sid = f"sec_alice_{os.urandom(3).hex()}"
    bob_sid = f"sec_bob_{os.urandom(3).hex()}"
    all_rows = [
        {"session_id": alice_sid, "created_by": alice, "project_name": "Alice App", "results": {}},
        {"session_id": bob_sid, "created_by": bob, "project_name": "Bob App", "results": {}},
    ]

    with patch.object(
        security_studio_engine,
        "get_session",
        side_effect=lambda sid: next((r for r in all_rows if r["session_id"] == sid), None),
    ), patch.object(
        security_studio_api.db,
        "list_sessions",
        side_effect=lambda created_by=None, **kw: [
            r for r in all_rows if created_by is None or r["created_by"] == created_by
        ],
    ):
        bob_token = auth_mod.create_access_token({"email": bob, "role": "user"})
        headers = {"Authorization": f"Bearer {bob_token}"}

        # Bob cannot view Alice's session (returns 404 to prevent ID enumeration)
        assert client.get(f"/api/v1/security/sessions/{alice_sid}", headers=headers).status_code == 404
        assert client.get(f"/api/v1/security/sessions/{alice_sid}/vulnerabilities", headers=headers).status_code == 404
        assert client.get(f"/api/v1/security/sessions/{bob_sid}", headers=headers).status_code == 200

        # List filters to Bob's sessions only
        listed = client.get("/api/v1/security/sessions", headers=headers).json()
        assert [s["session_id"] for s in listed] == [bob_sid]


def test_kong_declarative_templates_valid_yaml_and_pem():
    test_pub = rsa.generate_private_key(public_exponent=65537, key_size=2048).public_key()
    clean_b64 = "".join(
        line.strip()
        for line in test_pub.public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
        .decode("utf-8")
        .splitlines()
        if "PUBLIC KEY" not in line
    )
    wrapped = "\n".join(f"          {clean_b64[i:i+64]}" for i in range(0, len(clean_b64), 64))
    pem_block = f"          -----BEGIN PUBLIC KEY-----\n{wrapped}\n          -----END PUBLIC KEY-----"

    for fname in ("kong.dev.yml", "kong.prod.yml"):
        raw = (ROOT_DIR / "kong" / fname).read_text(encoding="utf-8")
        rendered = (
            raw.replace("__KEYCLOAK_RSA_PUBLIC_KEY__", pem_block)
            .replace("__KEYCLOAK_ISSUER__", "https://dex-keycloak.colakin.com/realms/dex-enterprise-realm")
            .replace("__JWT_ISSUER__", "dex-security-studio")
            .replace("__DEX_CORE_JWT_ISSUER__", "https://dex-api.colakin.com")
            .replace("__SECRET_KEY__", "S" * 48)
            .replace("__DEX_RUNNER_API_KEY__", "runner-key-123456")
            .replace("__GITHUB_WEBHOOK_SECRET__", "gh-secret-123456")
        )
        assert "__" not in rendered, f"Unresolved template token in {fname}"

        parsed = yaml.safe_load(rendered)
        assert parsed["_format_version"] == "3.0"
        consumers = {c["username"]: c for c in parsed["consumers"]}
        assert "keycloak-issuer" in consumers
        assert "dex-security-issuer" in consumers
        assert "dex-core-issuer" in consumers

        for svc in parsed["services"]:
            for route in svc.get("routes", []):
                for plugin in route.get("plugins", []):
                    if plugin["name"] == "jwt":
                        cfg = plugin["config"]
                        assert "maximum_expiration" not in cfg
                        assert "dex_token" in cfg["cookie_names"]
                        assert "dex_access_token" in cfg["cookie_names"]
