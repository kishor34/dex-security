"""
Colakin DeX Standalone Security Studio - Application Layer Encryption (ALE) Middleware
Enforces end-to-end payload encryption using hybrid RSA-OAEP + AES-256-GCM.
"""

from __future__ import annotations

import json
import logging
import os
from typing import Any, Dict, Optional

from starlette.responses import JSONResponse
from starlette.types import ASGIApp, Receive, Scope, Send

from core.encryption import encryption_service

logger = logging.getLogger("dex.sec.security.ale")


def _enforce_ale_enabled() -> bool:
    return os.getenv("ENFORCE_ALE", "false").strip().lower() in ("true", "1", "yes")


class ALEMiddleware:
    """
    ASGI Middleware that decrypts incoming encrypted requests and encrypts outgoing JSON responses
    using hybrid RSA-OAEP + AES-256-GCM, while safely bypassing health, meta, SSE, and binary routes.
    """

    def __init__(self, app: ASGIApp) -> None:
        self.app = app
        self.bypass_paths = {
            "/health",
            "/api/health",
            "/api/v1/health",
            "/metrics",
            "/v1/meta",
            "/v1/meta/public-key",
            "/api/v1/meta",
            "/api/v1/meta/public-key",
            "/docs",
            "/openapi.json",
            "/redoc",
        }

    def _is_bypass_path(self, path: str) -> bool:
        clean = path.rstrip("/") or "/"
        if clean in self.bypass_paths or any(clean.startswith(bp + "/") for bp in self.bypass_paths):
            return True
        if clean.endswith("/stream") or clean.endswith("/report") or "/download/" in clean:
            return True
        return False

    @staticmethod
    def _is_json_response(content_type: str) -> bool:
        ct = (content_type or "").lower()
        return not ct or "application/json" in ct

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        path = scope.get("path", "")
        method = scope.get("method", "GET").upper()
        headers = {k.decode("latin1").lower(): v.decode("latin1") for k, v in scope.get("headers", [])}

        is_encrypted = headers.get("x-encrypted-payload", "").lower() == "true"
        client_pub_key = headers.get("x-client-public-key")
        content_type = headers.get("content-type", "")

        is_bypass = (
            method == "OPTIONS"
            or self._is_bypass_path(path)
            or "multipart/form-data" in content_type.lower()
        )

        if not is_encrypted and is_bypass:
            await self.app(scope, receive, send)
            return

        if method in ("POST", "PUT", "PATCH"):
            enforce_ale = _enforce_ale_enabled()
            transfer_encoding = headers.get("transfer-encoding", "").lower()
            try:
                content_length = int(headers.get("content-length", "0") or "0")
            except ValueError:
                content_length = 0

            if is_encrypted or (enforce_ale and not is_bypass and (content_length > 0 or "chunked" in transfer_encoding)):
                body_bytes = b""
                more_body = True
                while more_body:
                    message = await receive()
                    body_bytes += message.get("body", b"")
                    more_body = message.get("more_body", False)

                if enforce_ale and not is_bypass and not is_encrypted and len(body_bytes.strip()) > 0:
                    response = JSONResponse(
                        status_code=400,
                        content={
                            "error": "ALE_ENCRYPTION_REQUIRED",
                            "message": "This endpoint requires Application Layer Encryption. Provide encrypted payload with X-Encrypted-Payload: true header.",
                        },
                    )
                    await response(scope, receive, send)
                    return

                if is_encrypted:
                    try:
                        encrypted_envelope = json.loads(body_bytes.decode("utf-8"))
                        decrypted_bytes = encryption_service.decrypt_payload(encrypted_envelope)
                    except Exception as exc:
                        logger.error(f"[ALE Decryption Failed] {method} {path}: {exc}")
                        response = JSONResponse(
                            status_code=400,
                            content={
                                "error": "ALE_DECRYPTION_FAILED",
                                "message": f"Failed to decrypt payload using server RSA private key: {exc}",
                            },
                        )
                        await response(scope, receive, send)
                        return

                    async def custom_receive() -> Dict[str, Any]:
                        return {"type": "http.request", "body": decrypted_bytes, "more_body": False}

                    receive = custom_receive
                else:
                    async def replay_receive() -> Dict[str, Any]:
                        return {"type": "http.request", "body": body_bytes, "more_body": False}

                    receive = replay_receive

        if not client_pub_key or is_bypass:
            await self.app(scope, receive, send)
            return

        start_message: Optional[Dict[str, Any]] = None
        body_chunks = []
        passthrough_non_json = False

        async def custom_send(message: Dict[str, Any]) -> None:
            nonlocal start_message, body_chunks, passthrough_non_json

            if passthrough_non_json:
                await send(message)
                return

            if message["type"] == "http.response.start":
                start_message = message
                headers_dict = {
                    k.decode("latin1").lower(): v.decode("latin1")
                    for k, v in message.get("headers", [])
                }
                resp_ct = headers_dict.get("content-type", "")
                if not self._is_json_response(resp_ct):
                    passthrough_non_json = True
                    await send(message)
                return

            if message["type"] == "http.response.body":
                body = message.get("body", b"")
                more_body = message.get("more_body", False)
                body_chunks.append(body)
                if more_body:
                    return

                full_body = b"".join(body_chunks)
                status_code = start_message.get("status", 200) if start_message else 200

                if full_body and status_code < 400:
                    try:
                        encrypted_response = encryption_service.encrypt_for_client(full_body, client_pub_key)
                        encrypted_body = json.dumps(encrypted_response).encode("utf-8")

                        raw_headers = start_message.get("headers", []) if start_message else []
                        filtered_headers = [
                            (k, v)
                            for k, v in raw_headers
                            if k.decode("latin1").lower() not in ("content-length", "content-type")
                        ]
                        filtered_headers.append((b"content-type", b"application/json"))
                        filtered_headers.append((b"content-length", str(len(encrypted_body)).encode("latin1")))
                        filtered_headers.append((b"x-encrypted-response", b"true"))

                        await send(
                            {
                                "type": "http.response.start",
                                "status": status_code,
                                "headers": filtered_headers,
                            }
                        )
                        await send({"type": "http.response.body", "body": encrypted_body, "more_body": False})
                        return
                    except Exception as exc:
                        logger.error(f"[ALE Response Encryption Failed] {method} {path}: {exc}")

                if start_message:
                    await send(start_message)
                    start_message = None
                await send({"type": "http.response.body", "body": full_body, "more_body": False})
                return

            await send(message)

        await self.app(scope, receive, custom_send)
