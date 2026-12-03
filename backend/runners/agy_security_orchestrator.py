"""
agy_security_orchestrator.py
────────────────────────────────────────────────────────────────────────
Real-time Antigravity (`agy`) CLI orchestrator & codebase security auditor for
DeX Standalone Security Studio.

Responsibilities:
  1. Deep polyglot codebase security inspection & semantic pentest using AGY CLI.
  2. Pre/post codebase SHA-256 snapshotting & authentic difflib unified patch extraction.
  3. Surgical AGY Auto-Fix execution on real failing/vulnerable codebases with AST validation.
  4. Real-time streaming log forwarding (`[AGY-TOOL]`, `[AGY-THINKING]`, etc.) to Live Terminal.
  5. Workspace containment rules preventing rogue exploratory commands or roaming filesystem traversal.
"""
from __future__ import annotations

import ast
import difflib
import hashlib
import json
import logging
import os
import posixpath
import re
import shutil
import time
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

from .agy_runner import (
    find_agy_executable,
    AgyConfig,
    AgyRun,
    AgyFailure,
    run_agy,
    format_agy_stream_line,
)

logger = logging.getLogger("security_studio.agy_orchestrator")

SKIP_DIRS = {
    ".git",
    "node_modules",
    "__pycache__",
    ".pytest_cache",
    ".venv",
    "venv",
    "env",
    ".env",
    "dist",
    "build",
    ".next",
    "artifacts",
    "sessions",
    ".gemini",
    ".idea",
    ".vscode",
}


def get_agy_bin() -> str:
    bin_path, _ = find_agy_executable()
    return bin_path


def is_agy_installed() -> bool:
    bin_path, exists = find_agy_executable()
    if exists:
        return True
    vm_host = os.getenv("COLAKIN_VM_HOST", "")
    if shutil.which("ssh") and vm_host:
        return True
    return False


def parse_agy_stream_json(stdout: str) -> Tuple[str, Any, Dict[str, Any]]:
    """Parse reassembled response text, structured_output, and usage from NDJSON stream."""
    lines = (stdout or "").strip().splitlines()
    text_parts: List[str] = []
    usage: Dict[str, Any] = {}
    structured_output: Any = None

    for raw in lines:
        raw = raw.strip()
        if not raw:
            continue
        try:
            obj = json.loads(raw)
        except json.JSONDecodeError:
            continue

        event = str(obj.get("event") or obj.get("type") or "")
        if event == "step_update":
            delta = str((obj.get("step_update") or {}).get("text_delta") or "")
            if delta:
                text_parts.append(delta)
        elif event == "result":
            result_body = obj.get("result") or {}
            usage = dict(result_body.get("usage") or {})
            structured_output = result_body.get("structured_output")
            if not "".join(text_parts).strip() and result_body.get("response"):
                text_parts = [str(result_body["response"])]

    return "".join(text_parts), structured_output, usage


def _resolve_int_env(name: str, default: int, minimum: int = 0) -> int:
    raw = os.getenv(name, "").strip()
    if not raw:
        return default
    try:
        return max(minimum, int(raw))
    except Exception:
        return default


def run_agy_subprocess(
    prompt: str,
    anchor_prompt: str,
    add_dirs: Optional[List[Path]] = None,
    model: Optional[str] = None,
    timeout_seconds: Optional[int] = None,
    idle_timeout_seconds: Optional[int] = None,
    json_schema: Optional[Dict[str, Any]] = None,
    mode: Optional[str] = None,
    task_label: str = "Antigravity Security Agent",
    log_fn: Optional[Callable[[str], None]] = None,
) -> Tuple[bool, str, Any, List[str]]:
    """
    Execute `agy` CLI non-interactively with streaming NDJSON event parsing,
    real-time log forwarding, and local or remote SSH fallback.
    """
    def _emit(msg: str):
        if log_fn:
            try:
                log_fn(msg)
            except Exception:
                pass

    bin_path, is_local = find_agy_executable()
    vm_host = os.getenv("COLAKIN_VM_HOST", "")
    vm_user = os.getenv("COLAKIN_VM_USER", "ubuntu")
    ssh_target = None

    if not is_local:
        if shutil.which("ssh") and vm_host:
            ssh_target = f"{vm_user}@{vm_host}"
            bin_path = "/home/ubuntu/.local/bin/agy"
            _emit(f"[Colakin CLI] Local `agy` binary not found. Routing to remote VM agent at {ssh_target}...")
        else:
            _emit("[AGY NOTICE] Antigravity CLI (`agy`) binary not found locally and remote VM unreachable.")
            return False, "", None, []

    model_to_use = model or os.getenv("SEC_CLI_MODEL", "gemini-3.8-flash-high")
    if "2.5" in model_to_use:
        model_to_use = "gemini-3.8-flash-high"

    eff_timeout = (
        max(60, int(timeout_seconds))
        if timeout_seconds is not None
        else _resolve_int_env("SEC_CLI_TIMEOUT", 360, minimum=60)
    )
    eff_idle = (
        max(30, int(idle_timeout_seconds))
        if idle_timeout_seconds is not None
        else _resolve_int_env("SEC_CLI_IDLE_TIMEOUT", 90, minimum=30)
    )
    eff_print_timeout = _resolve_int_env("SEC_CLI_PRINT_TIMEOUT", 0, minimum=0)
    eff_mode = mode or os.getenv("SEC_CLI_MODE", "accept-edits") or "accept-edits"

    target_dirs = [Path(d).resolve() for d in (add_dirs or []) if d and Path(d).exists()]
    working_dir = str(target_dirs[0]) if target_dirs else "."

    def _map_ssh_path(local_path: str) -> str:
        if not ssh_target:
            return local_path
        norm = str(local_path).replace("\\", "/")
        host_sess_dir = (os.getenv("SEC_HOST_SESSIONS_DIR") or "").strip().rstrip("/")
        if norm.startswith("/app/sessions") and host_sess_dir:
            return host_sess_dir + norm[len("/app/sessions"):]
        return norm

    effective_prompt = f"{anchor_prompt}\n\n{prompt}".strip() if anchor_prompt else prompt
    max_inline_chars = 20000 if (os.name == "nt" and not ssh_target) else 48000
    overflow_prompt_file: Optional[Path] = None

    if len(effective_prompt) <= max_inline_chars:
        prompt_for_cli = effective_prompt
    else:
        overflow_prompt_file = Path(working_dir) / f".agy_sec_task_{os.getpid()}.md"
        try:
            overflow_prompt_file.write_text(effective_prompt, encoding="utf-8")
            role_header = anchor_prompt.strip() or f"You are {task_label}."
            prompt_for_cli = (
                f"{role_header}\n\n"
                f"Your complete task instructions and preloaded security context are in `{overflow_prompt_file.name}` "
                f"in the current workspace directory. Read `{overflow_prompt_file.name}` ONCE in full, then immediately "
                f"execute all required surgical edits without redundant exploration."
            )
        except Exception:
            overflow_prompt_file = None
            prompt_for_cli = effective_prompt[:max_inline_chars]

    formatted_logs: List[str] = []

    def _stream_line(raw_line: str):
        formatted = format_agy_stream_line(raw_line)
        if formatted:
            formatted_logs.append(formatted)
            _emit(formatted)

    cfg = AgyConfig(
        binary=bin_path,
        ssh_target=ssh_target,
        model=model_to_use,
        effort="high",
        mode=eff_mode,
        skip_permissions=True,
    )

    _emit(
        f"[Colakin CLI] Spawning {task_label} ({Path(bin_path).name}, model='{model_to_use}', "
        f"timeout={eff_timeout}s, idle={eff_idle}s)..."
    )

    remote_cwd = _map_ssh_path(working_dir)
    remote_add_dirs = [Path(_map_ssh_path(str(d))) for d in target_dirs]

    try:
        run_res = run_agy(
            cfg,
            prompt=prompt_for_cli,
            cwd=remote_cwd,
            schema=json_schema,
            add_dirs=remote_add_dirs,
            stream=True,
            timeout_s=eff_timeout,
            idle_timeout_s=eff_idle,
            print_timeout_s=eff_print_timeout,
            on_line=_stream_line,
        )
        success = bool(run_res.response or run_res.structured is not None) and (run_res.exit_code in (0, None))
        return success, run_res.response, run_res.structured, formatted_logs
    except AgyFailure as af:
        _emit(f"[Colakin CLI WARNING] Antigravity CLI ended with [{af.kind}]: {af}")
        return False, "", None, formatted_logs
    except Exception as ex:
        _emit(f"[Colakin CLI ERROR] Failed executing Antigravity CLI: {ex}")
        return False, "", None, formatted_logs
    finally:
        if overflow_prompt_file is not None:
            try:
                overflow_prompt_file.unlink(missing_ok=True)
            except Exception:
                pass


def snapshot_workspace(root: Path) -> Dict[str, str]:
    """Capture relative file paths -> content string for authentic difflib diff generation."""
    snap: Dict[str, str] = {}
    if not root.exists() or not root.is_dir():
        return snap

    for p in root.rglob("*"):
        if not p.is_file():
            continue
        rel = p.relative_to(root)
        if any(part in SKIP_DIRS or part.startswith(".agy_") for part in rel.parts):
            continue
        try:
            # Store UTF-8 text for diffs (fallback to empty string for binaries)
            snap[str(rel).replace("\\", "/")] = p.read_text(encoding="utf-8", errors="ignore")
        except Exception:
            pass
    return snap


def compute_workspace_diffs(code_dir: Path, before_snap: Dict[str, str]) -> Tuple[List[str], List[str]]:
    """
    Computes authentic difflib unified diffs between pre-action snapshot and current workspace on disk.
    """
    after_snap = snapshot_workspace(code_dir)
    modified_files: List[str] = []
    diffs: List[str] = []

    all_keys = sorted(set(list(before_snap.keys()) + list(after_snap.keys())))

    for rel in all_keys:
        before_text = before_snap.get(rel, "")
        after_text = after_snap.get(rel, "")
        if before_text != after_text:
            modified_files.append(rel)
            from_file = f"a/{rel}"
            to_file = f"b/{rel}"
            before_lines = before_text.splitlines(keepends=True)
            after_lines = after_text.splitlines(keepends=True)
            patch_lines = list(difflib.unified_diff(
                before_lines,
                after_lines,
                fromfile=from_file,
                tofile=to_file,
                n=3,
            ))
            if patch_lines:
                diffs.append("".join(patch_lines))
            else:
                diffs.append(f"--- {from_file}\n+++ {to_file}\n@@ -1 +1 @@\n[Binary or metadata change]")

    return modified_files, diffs


def build_codebase_inventory(code_dir: Path) -> Dict[str, Any]:
    """Inspects target workspace to catalog routes, models, auth guards, endpoints, and packages."""
    inventory: Dict[str, Any] = {
        "backend_files": [],
        "frontend_files": [],
        "routes": [],
        "auth_files": [],
        "dependencies": [],
    }
    if not code_dir.exists():
        return inventory

    for p in code_dir.rglob("*.py"):
        rel = str(p.relative_to(code_dir)).replace("\\", "/")
        if any(part in SKIP_DIRS for part in Path(rel).parts):
            continue
        inventory["backend_files"].append(rel)
        if any(k in rel.lower() for k in ("auth", "jwt", "login", "security", "token")):
            inventory["auth_files"].append(rel)

    for p in code_dir.rglob("*"):
        if p.suffix in (".js", ".jsx", ".ts", ".tsx", ".html"):
            rel = str(p.relative_to(code_dir)).replace("\\", "/")
            if any(part in SKIP_DIRS for part in Path(rel).parts):
                continue
            inventory["frontend_files"].append(rel)

    req_file = code_dir / "requirements.txt"
    if req_file.exists():
        try:
            inventory["dependencies"] = [
                line.strip() for line in req_file.read_text(encoding="utf-8", errors="ignore").splitlines()
                if line.strip() and not line.startswith("#")
            ]
        except Exception:
            pass

    return inventory


def _format_line_numbered_excerpt(fp: Path, target_line: Optional[int], max_chars: int = 4000) -> str:
    """Read a source file and format line-numbered excerpt focused around target_line."""
    try:
        lines = fp.read_text(encoding="utf-8", errors="ignore").splitlines()
    except Exception:
        return ""

    if not lines:
        return ""

    total = len(lines)
    if total <= 180:
        return "\n".join(f"{i+1:4d}: {l}" for i, l in enumerate(lines))

    # Center window around target_line
    focus = target_line if (target_line and 1 <= target_line <= total) else 1
    half = 80
    start = max(1, focus - half)
    end = min(total, focus + half)

    snippet_lines = []
    if start > 1:
        snippet_lines.append(f"   1: ... [truncated {start-1} lines] ...")
    for idx in range(start - 1, end):
        snippet_lines.append(f"{idx+1:4d}: {lines[idx]}")
    if end < total:
        snippet_lines.append(f"{end+1:4d}: ... [truncated {total-end} lines] ...")

    result = "\n".join(snippet_lines)
    return result[:max_chars]


def _collect_vulnerability_context_snippets(
    code_dir: Path,
    vulnerabilities: List[Dict[str, Any]],
    max_chars: int = 36000,
) -> str:
    """Preloads exact line-numbered source excerpts for each vulnerability sink."""
    target_files: Dict[str, Optional[int]] = {}

    for v in vulnerabilities:
        aff = v.get("affected_files") or []
        ln = v.get("line_number")
        for f in aff:
            clean_rel = str(f).replace("\\", "/").strip().lstrip("./")
            if clean_rel and clean_rel not in target_files:
                target_files[clean_rel] = ln

    blocks: List[str] = []
    used = 0

    for rel, ln in target_files.items():
        fp = code_dir / rel
        if not fp.exists() or not fp.is_file():
            continue
        content = _format_line_numbered_excerpt(fp, ln, max_chars=4500)
        if not content.strip():
            continue
        block = f"### File: {rel} (Target Line: {ln or 'all'})\n```\n{content}\n```"
        if used + len(block) > max_chars:
            if not blocks:
                blocks.append(block[:max_chars])
            break
        blocks.append(block)
        used += len(block)

    return "\n\n".join(blocks)


def audit_codebase_with_agy(
    code_dir: Path,
    p_name: str,
    log_fn: Optional[Callable[[str], None]] = None,
    timeout_seconds: Optional[int] = None,
) -> List[Dict[str, Any]]:
    """
    Executes Antigravity CLI to perform deep semantic pentest and code audit with real-time SSE streaming.
    """
    if not is_agy_installed():
        if log_fn:
            log_fn("[AGY] CLI binary not found on system; relying on high-precision AST SAST scanner.")
        return []

    eff_timeout = int(timeout_seconds) if timeout_seconds else 180
    inventory = build_codebase_inventory(code_dir)

    context_snippets = _collect_vulnerability_context_snippets(code_dir, [
        {"affected_files": [f], "line_number": 1} for f in inventory["backend_files"][:6] + inventory["frontend_files"][:4]
    ], max_chars=24000)

    anchor_prompt = (
        "You are the Antigravity Autonomous Senior Application Security Pentester & Auditor.\n"
        "Inspect the codebase for high-severity security vulnerabilities across OWASP Top 10 and CWE classifications.\n"
        "STRICT CONTAINMENT RULES:\n"
        "1. Current working directory is the project workspace. Never inspect or read external framework directories outside workspace.\n"
        "2. Do NOT run exploratory commands or tests like pytest/curl/docker. Inspect the provided source code directly.\n"
        "3. Output strictly structured findings in JSON."
    )

    prompt = f"""Target Project: '{p_name}'
Workspace Root: {code_dir.as_posix()}
Backend Files: {', '.join(inventory['backend_files'][:12])}
Frontend Files: {', '.join(inventory['frontend_files'][:8])}

--- PRELOADED LINE-NUMBERED CODEBASE CONTEXT ---
{context_snippets or 'Inspect workspace files directly using view_file.'}
--- END CONTEXT ---

Perform a deep semantic audit detecting:
1. SQL Injection (CWE-89) in queries, raw string concatenations, or ORM handlers.
2. OS Command Injection (CWE-78) via shell=True or unescaped arguments.
3. Hardcoded Secrets (CWE-798, CWE-259) like live tokens, API keys, private passwords.
4. Broken Authentication / Authorization (CWE-287, CWE-862, missing JWT / tenant isolation).
5. Path Traversal / Arbitrary File Read (CWE-22) in download / file-reading routes.
6. Weak Cryptographic Hashes (CWE-328) like MD5 or SHA-1 for tokens / passwords.
7. Cross-Site Scripting (XSS / CWE-79) like dangerouslySetInnerHTML without sanitization.
8. CORS Misconfigurations (CWE-942) with wildcard origins and credentials allowed.
9. Insecure Deserialization (CWE-502) like raw pickle.loads / yaml.load.
10. Sensitive Data Exposure / Insecure Storage (CWE-922) in localStorage.

Return your findings strictly in the following JSON format inside a ```json ... ``` block:
```json
[
  {{
    "rule_id": "SEC-AGY-SQLI-001",
    "title": "SQL Injection in User Query Handler",
    "severity": "HIGH",
    "cwe": "CWE-89",
    "cvss": 8.5,
    "affected_files": ["app/routes/users.py"],
    "line_number": 42,
    "description": "Raw string concatenation in SQL execute() call",
    "snippet": "db.execute(f'SELECT * FROM users WHERE id = {{user_id}}')",
    "impact": "Allows unauthorized database extraction",
    "recommended_fix": "Use parameterized query with SQLAlchemy text()",
    "poc_reproduction": "curl -X GET 'http://localhost:8000/users?id=1%20OR%201=1'"
  }}
]
```
If no vulnerabilities are detected, output an empty array `[]`.
"""

    if log_fn:
        log_fn(f"[Colakin CLI] Launching Antigravity Security Agent on '{p_name}' ({code_dir.name})...")

    ok, resp_text, _structured, _logs = run_agy_subprocess(
        prompt=prompt,
        anchor_prompt=anchor_prompt,
        add_dirs=[code_dir.resolve()],
        timeout_seconds=eff_timeout,
        idle_timeout_seconds=eff_timeout // 2,
        task_label="Antigravity Security Pentest Agent",
        log_fn=log_fn,
    )

    findings: List[Dict[str, Any]] = []
    resp = resp_text or ""

    match = re.search(r"```(?:json)?\s*(\[\s*\{.*?\}\s*\])\s*```", resp, re.DOTALL)
    raw_json = match.group(1) if match else None
    if not raw_json:
        m2 = re.search(r"(\[\s*\{.*?\}\s*\])", resp, re.DOTALL)
        if m2:
            raw_json = m2.group(1)

    if raw_json:
        try:
            parsed = json.loads(raw_json)
            if isinstance(parsed, list):
                for idx, item in enumerate(parsed):
                    if isinstance(item, dict) and item.get("title"):
                        vid = f"SEC-AGY-{len(findings) + 1:03d}"
                        aff = item.get("affected_files") or []
                        if isinstance(aff, str):
                            aff = [aff]
                        findings.append({
                            "vulnerability_id": vid,
                            "rule_id": item.get("rule_id") or f"SEC-AGY-{idx+1:03d}",
                            "title": str(item.get("title")),
                            "severity": str(item.get("severity") or "MEDIUM").upper(),
                            "cwe": str(item.get("cwe") or "CWE-699"),
                            "cvss": float(item.get("cvss") or 6.5),
                            "affected_files": aff,
                            "line_number": int(item.get("line_number") or 1),
                            "endpoint": f"File: {aff[0]}" if aff else "Application Core",
                            "method": "AGY_SEMANTIC_ANALYSIS",
                            "description": str(item.get("description") or ""),
                            "snippet": str(item.get("snippet") or ""),
                            "impact": str(item.get("impact") or ""),
                            "recommended_fix": str(item.get("recommended_fix") or ""),
                            "poc_reproduction": str(item.get("poc_reproduction") or "curl -I http://localhost:8000/"),
                            "status": "OPEN",
                            "source": "AGY_AGENT",
                        })
        except Exception as parse_err:
            if log_fn:
                log_fn(f"[AGY] Notice parsing agent JSON findings: {parse_err}")

    if log_fn:
        log_fn(f"[AGY] Antigravity semantic analysis complete: {len(findings)} vulnerability finding(s).")

    return findings


def remediate_vulnerabilities_with_agy(
    code_dir: Path,
    vulnerabilities: List[Dict[str, Any]],
    p_name: str,
    log_fn: Optional[Callable[[str], None]] = None,
    timeout_seconds: Optional[int] = None,
    previous_attempt_feedback: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Invokes Antigravity (`agy`) CLI to repair vulnerable files in-place with pre/post snapshotting,
    strict containment rules, AST syntax verification, and unified diff extraction.
    """
    before_snap = snapshot_workspace(code_dir)

    if (os.getenv("SEC_FAST_AUTOFIX") == "1") or not is_agy_installed() or not vulnerabilities:
        return {
            "agy_executed": False,
            "modified_files": [],
            "diffs": [],
            "patches": [],
            "response": "",
            "before_snap": before_snap,
            "remediated_count": 0,
        }

    eff_timeout = (
        _resolve_int_env("SEC_CLI_TIMEOUT", 300, minimum=60)
        if timeout_seconds is None
        else max(45, int(timeout_seconds))
    )
    eff_idle = _resolve_int_env("SEC_CLI_IDLE_TIMEOUT", 90, minimum=30)

    vuln_payload = []
    for v in vulnerabilities[:10]:
        vuln_payload.append({
            "vulnerability_id": v.get("vulnerability_id"),
            "rule_id": v.get("rule_id"),
            "cwe": v.get("cwe"),
            "title": v.get("title"),
            "severity": v.get("severity"),
            "affected_files": v.get("affected_files"),
            "line_number": v.get("line_number"),
            "description": str(v.get("description") or "")[:500],
            "snippet": str(v.get("snippet") or "")[:500],
            "recommended_fix": v.get("recommended_fix"),
        })

    context_snippets = _collect_vulnerability_context_snippets(code_dir, vulnerabilities, max_chars=36000)
    feedback_section = ""
    if previous_attempt_feedback:
        feedback_section = (
            "\n--- PREVIOUS ATTEMPT RE-VERIFICATION FEEDBACK (FIX REMAINING VULNERABILITIES) ---\n"
            + previous_attempt_feedback[:2000]
            + "\n--- END FEEDBACK ---\n\n"
        )

    anchor_prompt = (
        "You are the Antigravity Autonomous Security Remediation Agent.\n"
        "IMMEDIATE ACTION REQUIRED: Read the vulnerability details below and IMMEDIATELY apply surgical in-place file edits "
        "using `replace_file_content` or `write_to_file`. "
        "Do NOT read files repeatedly, do NOT explore the filesystem, and do NOT run any shell commands. "
        "The complete line-numbered source code around each vulnerability sink is ALREADY provided below.\n\n"
        "STRICT WORKSPACE JAIL & CONTAINMENT RULES:\n"
        "1. Working directory is the project root containing source code. All file edits MUST be relative to this root "
        "(e.g. 'app/routes/users.py', 'backend/auth.py', 'src/App.tsx'). NEVER prefix target paths with parent directories.\n"
        "2. ABSOLUTE COMMAND BAN: NEVER run exploratory shell commands! "
        "NEVER call `run_command`, `bash`, `execute_command`, `manage_task`, or `schedule`. "
        "NEVER run `pytest`, `curl`, `docker`, `find`, `ls`, `grep`, `pip`, `ps`, or `which`. "
        "Prohibited exploratory commands trigger immediate containment halt.\n"
        "3. NEVER inspect or edit external host framework files located outside the project workspace.\n"
        "4. WORKFLOW: (1) Read the vulnerability info → (2) Immediately call `replace_file_content` or `write_to_file` to fix the source file → (3) STOP. "
        "After editing the file(s), do NOT run tests or commands; stop calling tools and reply immediately with the edited path(s) and summary."
    )

    full_prompt = (
        f"Project: '{p_name}'\n"
        f"Target Workspace Root: {code_dir.as_posix()}\n"
        f"Total Vulnerabilities to Remediate: {len(vuln_payload)}\n\n"
        f"--- VULNERABILITY PACKAGE ---\n"
        f"{json.dumps(vuln_payload, indent=2)}\n"
        f"--- END VULNERABILITY PACKAGE ---\n\n"
        f"{feedback_section}"
        f"--- PRELOADED LINE-NUMBERED WORKSPACE SOURCE CONTEXT ---\n"
        f"{context_snippets or 'Apply your surgical edits directly to the offending file indicated in the vulnerability package.'}\n"
        f"--- END CONTEXT ---\n\n"
        f"SURGICAL SECURITY REMEDIATION REQUIREMENTS:\n"
        f"1. SQL Injection (CWE-89): Use parameterized queries with SQLAlchemy text(:param) and pass parameter dicts. Never use f-strings or raw string formatting in SQL.\n"
        f"2. OS Command Injection (CWE-78): Set shell=False in subprocess calls and pass argument lists (or shlex.split). Never pass unvalidated shell commands.\n"
        f"3. Hardcoded Secrets (CWE-798, CWE-259): Replace hardcoded secrets/passwords with `os.getenv('VAR_NAME', 'configured-token')`.\n"
        f"4. Insecure Deserialization (CWE-502): Replace raw pickle.loads / pickle.load with safe json.loads / json.load.\n"
        f"5. Weak Cryptographic Hashes (CWE-328): Replace hashlib.md5 or hashlib.sha1 with hashlib.sha256.\n"
        f"6. Path Traversal (CWE-22): Sanitize file paths using os.path.basename(param) or pathlib.Path(param).name.\n"
        f"7. Cross-Site Scripting (XSS / CWE-79): Wrap dangerouslySetInnerHTML in DOMPurify.sanitize(input).\n"
        f"8. CORS Misconfiguration (CWE-942): Restrict allow_origins to explicit trusted localhost origins; never allow wildcard origins with allow_credentials=True.\n"
        f"9. Broken Authentication (CWE-287, CWE-862): Enforce JWT token verification / auth dependency guards.\n"
        f"10. Maintain valid Python AST syntax (`ast.parse`) and JSON syntax. Do not delete valid functional logic.\n"
    )

    if log_fn:
        log_fn(f"[Colakin CLI] Dispatching {len(vuln_payload)} vulnerability sink(s) to Antigravity Remediation Agent (timeout={eff_timeout}s)...")

    ok, resp_text, _structured, agy_logs = run_agy_subprocess(
        prompt=full_prompt,
        anchor_prompt=anchor_prompt,
        add_dirs=[code_dir.resolve()],
        timeout_seconds=eff_timeout,
        idle_timeout_seconds=eff_idle,
        task_label="Antigravity Security Remediation Agent",
        log_fn=log_fn,
    )

    modified_files, diffs = compute_workspace_diffs(code_dir, before_snap)

    # Verify syntax on modified Python & JSON files; cleanly roll back invalid edits
    syntax_errors = []
    for rel in list(modified_files):
        fpath = code_dir / rel
        if not fpath.exists():
            continue
        if rel.endswith(".py"):
            try:
                ast.parse(fpath.read_text(encoding="utf-8", errors="ignore"))
            except SyntaxError as se:
                syntax_errors.append(f"{rel}:{se.lineno}: {se.msg}")
                if log_fn:
                    log_fn(f"[AST-WARNING] AGY edit introduced SyntaxError in {rel}: {se}; restoring pre-edit file.")
                if rel in before_snap:
                    fpath.write_text(before_snap[rel], encoding="utf-8")
                modified_files.remove(rel)
        elif rel.endswith(".json"):
            try:
                json.loads(fpath.read_text(encoding="utf-8", errors="ignore"))
            except Exception as je:
                syntax_errors.append(f"{rel}: {je}")
                if log_fn:
                    log_fn(f"[SYNTAX-WARNING] AGY edit introduced invalid JSON in {rel}: {je}; restoring pre-edit file.")
                if rel in before_snap:
                    fpath.write_text(before_snap[rel], encoding="utf-8")
                modified_files.remove(rel)

    if syntax_errors:
        modified_files, diffs = compute_workspace_diffs(code_dir, before_snap)

    patches: List[Dict[str, Any]] = []
    for idx, rel in enumerate(modified_files):
        diff_str = diffs[idx] if idx < len(diffs) else ""
        patches.append({
            "file": rel,
            "diff": diff_str,
            "syntax_valid": True,
            "source": "AGY_AGENT",
            "applied_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        })

    return {
        "agy_executed": ok or bool(modified_files),
        "modified_files": modified_files,
        "diffs": diffs,
        "patches": patches,
        "response": resp_text,
        "agy_logs": agy_logs,
        "before_snap": before_snap,
        "remediated_count": len(modified_files),
    }
