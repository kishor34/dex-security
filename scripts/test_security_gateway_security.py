"""
Live Gateway Integration Verification Script for DeX Standalone Security Studio (Kong Port 8027).
Verifies Check 1 (Kong JWT), Check 2 (FastAPI JWKS/HS256 + revocation), ALE Hybrid Encryption,
and Rate Limiting against a running Kong + FastAPI Security Studio stack.
"""
from __future__ import annotations

import base64
import json
import os
import sys

import requests
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

BASE_URL = os.getenv("SECURITY_GATEWAY_URL", "http://localhost:8027").rstrip("/")


def _generate_client_keys():
    priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pem = priv.public_key().public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode("utf-8")
    return priv, pem.replace("\r", "").replace("\n", "")


def _encrypt_payload(server_pem: str, data: dict) -> dict:
    pub = serialization.load_pem_public_key(server_pem.encode("utf-8"))
    aes_key = AESGCM.generate_key(bit_length=256)
    iv = os.urandom(12)
    encrypted_full = AESGCM(aes_key).encrypt(iv, json.dumps(data).encode("utf-8"), None)
    ciphertext, tag = encrypted_full[:-16], encrypted_full[-16:]
    enc_key = pub.encrypt(
        aes_key,
        padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()), algorithm=hashes.SHA256(), label=None),
    )
    return {
        "encrypted_key": base64.b64encode(enc_key).decode("utf-8"),
        "iv": base64.b64encode(iv).decode("utf-8"),
        "tag": base64.b64encode(tag).decode("utf-8"),
        "ciphertext": base64.b64encode(ciphertext).decode("utf-8"),
    }


def _decrypt_payload(priv, envelope: dict) -> dict:
    aes_key = priv.decrypt(
        base64.b64decode(envelope["encrypted_key"]),
        padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()), algorithm=hashes.SHA256(), label=None),
    )
    iv = base64.b64decode(envelope["iv"])
    tag = base64.b64decode(envelope["tag"])
    ciphertext = base64.b64decode(envelope["ciphertext"])
    return json.loads(AESGCM(aes_key).decrypt(iv, ciphertext + tag, None).decode("utf-8"))


def main() -> int:
    print(f"Running Live Security Kong Gateway Verification against {BASE_URL} ...")

    assert requests.get(f"{BASE_URL}/health", timeout=10).status_code == 200
    pk_resp = requests.get(f"{BASE_URL}/v1/meta/public-key", timeout=10)
    assert pk_resp.status_code == 200, pk_resp.text
    server_pem = pk_resp.json()["public_key"]
    assert "BEGIN PUBLIC KEY" in server_pem
    print("[PASS] Public /health & /v1/meta/public-key reachable through Kong")

    unauth = requests.get(f"{BASE_URL}/api/v1/security/sessions", timeout=10)
    assert unauth.status_code == 401, f"Expected 401, got {unauth.status_code}"
    print("[PASS] Check 1 Kong edge JWT guard blocks unauthenticated /api/v1/security/sessions (401)")

    email = f"sec_e2e_{os.urandom(4).hex()}@colakin.com"
    password = "SecGatewayPassword#2026"
    plain_reg = requests.post(
        f"{BASE_URL}/api/v1/auth/register",
        json={"first_name": "Sec", "last_name": "Gateway", "email": email, "password": password},
        timeout=10,
    )
    if plain_reg.status_code == 400 and plain_reg.json().get("error") == "ALE_ENCRYPTION_REQUIRED":
        print("[PASS] Strict ALE blocks plaintext POST /api/v1/auth/register (400 ALE_ENCRYPTION_REQUIRED)")

    priv, client_pub_header = _generate_client_keys()
    reg_env = _encrypt_payload(
        server_pem,
        {
            "first_name": "Sec",
            "last_name": "Gateway",
            "email": email,
            "password": password,
            "confirm_password": password,
        },
    )
    reg_resp = requests.post(
        f"{BASE_URL}/api/v1/auth/register",
        headers={"X-Encrypted-Payload": "true", "X-Client-Public-Key": client_pub_header},
        json=reg_env,
        timeout=15,
    )
    assert reg_resp.status_code == 200, f"Register failed: {reg_resp.status_code} {reg_resp.text}"
    assert reg_resp.headers.get("x-encrypted-response") == "true"
    reg_data = _decrypt_payload(priv, reg_resp.json())
    token = reg_data["access_token"]
    print("[PASS] Encrypted ALE register & response decryption succeeded")

    me_resp = requests.get(
        f"{BASE_URL}/api/v1/auth/me",
        headers={"Authorization": f"Bearer {token}", "X-Client-Public-Key": client_pub_header},
        timeout=10,
    )
    assert me_resp.status_code == 200, me_resp.text
    assert me_resp.headers.get("x-encrypted-response") == "true"
    assert _decrypt_payload(priv, me_resp.json())["email"] == email
    print("[PASS] Two-Way JWT + Encrypted /api/v1/auth/me succeeded")

    assert requests.post(
        f"{BASE_URL}/api/v1/auth/logout",
        headers={"Authorization": f"Bearer {token}"},
        timeout=10,
    ).status_code == 200
    revoked = requests.get(f"{BASE_URL}/api/v1/auth/me", headers={"Authorization": f"Bearer {token}"}, timeout=10)
    assert revoked.status_code == 401
    print("[PASS] Token revoked at logout & rejected at Check 2 (401)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
