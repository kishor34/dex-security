"""
Colakin DeX Standalone Security Studio - Cryptographic Core Engine (RSA-OAEP + AES-256-GCM)
Provides Application Layer Encryption (ALE) key management, request decryption,
and client-specific response encryption aligned with DeX Core.
"""

from __future__ import annotations

import base64
import logging
import os
import urllib.parse
from pathlib import Path
from typing import Dict, Optional

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

logger = logging.getLogger("dex.sec.security.encryption")


class EncryptionService:
    def __init__(self) -> None:
        self.private_key: Optional[rsa.RSAPrivateKey] = None
        self.public_key_pem: str = ""
        self.key_version: str = "1.0"
        self._load_or_generate_keys()

    def _load_from_vault(self) -> Optional[bytes]:
        vault_addr = os.getenv("VAULT_ADDR", "").strip()
        if not vault_addr:
            return None
        vault_token = os.getenv("VAULT_TOKEN", "").strip()
        role_id = os.getenv("VAULT_ROLE_ID", "").strip()
        secret_id = os.getenv("VAULT_SECRET_ID", "").strip()
        if not role_id and os.path.exists("/vault/init-secrets/role_id"):
            try:
                role_id = Path("/vault/init-secrets/role_id").read_text(encoding="utf-8").strip()
            except Exception:
                pass
        if not secret_id and os.path.exists("/vault/init-secrets/secret_id"):
            try:
                secret_id = Path("/vault/init-secrets/secret_id").read_text(encoding="utf-8").strip()
            except Exception:
                pass
        if not vault_token and not (role_id and secret_id):
            return None

        try:
            import hvac  # type: ignore

            client = hvac.Client(url=vault_addr)
            if role_id and secret_id:
                resp = client.auth.approle.login(role_id=role_id, secret_id=secret_id)
                client.token = resp["auth"]["client_token"]
            elif vault_token:
                client.token = vault_token
            if not client.is_authenticated():
                return None

            for path in (os.getenv("VAULT_PATH", "").strip(), "dex/security", "dex/backend"):
                if not path:
                    continue
                try:
                    read_resp = client.secrets.kv.v2.read_secret_version(path=path, mount_point="secret")
                    data = read_resp.get("data", {}).get("data", {})
                    vault_pem = data.get("SERVER_RSA_PRIVATE_KEY")
                    if vault_pem:
                        logger.info(f"[EncryptionService] Loaded Server RSA Private Key from Vault path '{path}'")
                        return vault_pem.encode("utf-8") if isinstance(vault_pem, str) else vault_pem
                except Exception:
                    continue
        except Exception as exc:
            logger.debug(f"[EncryptionService] Vault lookup skipped: {exc}")
        return None

    def _load_or_generate_keys(self) -> None:
        key_bytes = self._load_from_vault()

        if not key_bytes:
            env_pem = os.getenv("SERVER_RSA_PRIVATE_KEY", "").strip()
            if env_pem:
                key_bytes = env_pem.replace("\\n", "\n").encode("utf-8")
                logger.info("[EncryptionService] Loaded Server RSA Private Key from environment")

        backend_dir = Path(__file__).resolve().parent.parent
        default_key_path = backend_dir / "keys" / "server_private.pem"

        if not key_bytes:
            priv_path_str = os.getenv("SERVER_RSA_PRIVATE_KEY_PATH", "").strip()
            candidates = [Path(priv_path_str)] if priv_path_str else []
            candidates.append(default_key_path)
            for cand in candidates:
                if cand.exists():
                    try:
                        key_bytes = cand.read_bytes()
                        logger.info(f"[EncryptionService] Loaded Server RSA Private Key from {cand}")
                        break
                    except Exception as exc:
                        logger.error(f"[EncryptionService] Failed reading key from {cand}: {exc}")

        if key_bytes:
            try:
                loaded = serialization.load_pem_private_key(key_bytes, password=None)
                if isinstance(loaded, rsa.RSAPrivateKey):
                    self.private_key = loaded
            except Exception as exc:
                logger.error(f"[EncryptionService] Invalid PEM private key: {exc}")
                self.private_key = None

        if not self.private_key:
            logger.info("[EncryptionService] Generating RSA-2048 Server Keypair for Security Studio ALE...")
            self.private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
            save_path = Path(os.getenv("SERVER_RSA_PRIVATE_KEY_PATH", str(default_key_path)))
            try:
                save_path.parent.mkdir(parents=True, exist_ok=True)
                pem_bytes = self.private_key.private_bytes(
                    encoding=serialization.Encoding.PEM,
                    format=serialization.PrivateFormat.PKCS8,
                    encryption_algorithm=serialization.NoEncryption(),
                )
                save_path.write_bytes(pem_bytes)
                try:
                    os.chmod(save_path, 0o600)
                except Exception:
                    pass
                logger.info(f"[EncryptionService] Server Private Key saved to {save_path}")
            except Exception as exc:
                logger.warning(f"[EncryptionService] Could not persist private key: {exc}")

        pub_bytes = self.private_key.public_key().public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        self.public_key_pem = pub_bytes.decode("utf-8").strip()

    def get_public_key_pem(self) -> str:
        return self.public_key_pem

    def decrypt_payload(self, envelope: Dict[str, str]) -> bytes:
        if not self.private_key:
            raise RuntimeError("Server private key not loaded.")
        if not isinstance(envelope, dict):
            raise ValueError("ALE envelope must be a JSON object.")

        for field in ("encrypted_key", "iv", "tag", "ciphertext"):
            if not envelope.get(field):
                raise ValueError(f"Missing required ALE envelope field: '{field}'")

        enc_aes_key = base64.b64decode(envelope["encrypted_key"])
        aes_key = self.private_key.decrypt(
            enc_aes_key,
            padding.OAEP(
                mgf=padding.MGF1(algorithm=hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None,
            ),
        )

        iv = base64.b64decode(envelope["iv"])
        tag = base64.b64decode(envelope["tag"])
        ciphertext = base64.b64decode(envelope["ciphertext"])
        if len(iv) != 12:
            raise ValueError("Invalid AES-GCM IV length; expected 12 bytes.")
        if len(tag) != 16:
            raise ValueError("Invalid AES-GCM tag length; expected 16 bytes.")

        aesgcm = AESGCM(aes_key)
        return aesgcm.decrypt(iv, ciphertext + tag, None)

    def encrypt_for_client(self, plaintext_bytes: bytes, client_public_key_pem: str) -> Dict[str, str]:
        clean_pem = client_public_key_pem.strip()
        if "%" in clean_pem:
            clean_pem = urllib.parse.unquote(clean_pem)
        if "\\n" in clean_pem:
            clean_pem = clean_pem.replace("\\n", "\n")

        raw_b64 = (
            clean_pem
            .replace("-----BEGIN PUBLIC KEY-----", "")
            .replace("-----END PUBLIC KEY-----", "")
            .replace("-----BEGIN RSA PUBLIC KEY-----", "")
            .replace("-----END RSA PUBLIC KEY-----", "")
            .replace("\n", "")
            .replace("\r", "")
            .replace(" ", "")
            .strip()
        )
        normalized_pem = f"-----BEGIN PUBLIC KEY-----\n{raw_b64}\n-----END PUBLIC KEY-----"
        client_pub_key = serialization.load_pem_public_key(normalized_pem.encode("utf-8"))

        aes_key = AESGCM.generate_key(bit_length=256)
        iv = os.urandom(12)
        aesgcm = AESGCM(aes_key)
        encrypted_full = aesgcm.encrypt(iv, plaintext_bytes, None)
        ciphertext = encrypted_full[:-16]
        tag = encrypted_full[-16:]

        encrypted_aes_key = client_pub_key.encrypt(
            aes_key,
            padding.OAEP(
                mgf=padding.MGF1(algorithm=hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None,
            ),
        )

        return {
            "encrypted_key": base64.b64encode(encrypted_aes_key).decode("utf-8"),
            "iv": base64.b64encode(iv).decode("utf-8"),
            "tag": base64.b64encode(tag).decode("utf-8"),
            "ciphertext": base64.b64encode(ciphertext).decode("utf-8"),
        }


encryption_service = EncryptionService()
