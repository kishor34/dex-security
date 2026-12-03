"""
agy_runner.py
────────────────────────────────────────────────────────────────────────
Centralized production runner for the Antigravity CLI (`agy`) in
DeX Standalone Security Studio.

Adapted from DeX Core and QA Studio to provide:
  1. Full binary path resolution across Windows and Linux environments.
  2. Seamless execution: Local subprocess or Remote VM SSH execution.
  3. Real-time streaming JSON event parsing with heartbeat / timeout monitors.
  4. Typed failures (AgyFailure.kind) preventing silent degradation.
  5. Clean workspace grounding (prompt.md written to target workspace root).
  6. Circuit-breaker containment preventing rogue searches and command loops.
"""
from __future__ import annotations

import dataclasses
import json
import logging
import os
import posixpath
import queue
import re
import shlex
import shutil
import signal
import subprocess
import threading
import time
from collections import deque
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Deque, Dict, List, Optional, Sequence, Tuple

log = logging.getLogger("security_studio.agy_runner")

# ── failure kinds ────────────────────────────────────────────────────────────
AUTH = "auth"
QUOTA = "quota"
MODEL = "model"
TIMEOUT = "timeout"
IDLE = "idle_timeout"
EXIT = "nonzero_exit"
NO_RESULT = "no_result"
ERROR_STATUS = "error_status"
CANCELLED = "cancelled"
PROHIBITED = "prohibited_command"
BUDGET = "tool_budget_exceeded"

_RETRYABLE = {QUOTA, TIMEOUT, IDLE, NO_RESULT, EXIT, PROHIBITED, BUDGET}

_AUTH_MARKERS = (
    "authentication required", "waiting for authentication",
    "please visit the url", "not signed in", "not logged in"
)
_QUOTA_MARKERS = (
    "individual quota", "quota", "resource exhausted", "rate limit",
    "too many requests", "429"
)
_MODEL_MARKERS = (
    "invalid model selection", "is not supported for model",
    "unknown model", "model not found", "modelnotfound"
)

# Prohibited exploratory / test commands that burn timeout without editing code
PROHIBITED_CMD_PATTERNS = (
    r"\bpytest\b",
    r"\bcurl\b",
    r"\bwget\b",
    r"\bpg_isready\b",
    r"\bpsql\b",
    r"\bdocker\b",
    r"\bps\s+(?:aux|-ef)\b",
    r"\bwhich\s+(?:postgres|postgresql|python|pytest|node|npm)\b",
    r"\bsleep\s+\d+",
)
PROHIBITED_CMDS_REGEX = re.compile(r"|".join(PROHIBITED_CMD_PATTERNS), re.IGNORECASE)


class AgyFailure(RuntimeError):
    AUTH = AUTH
    QUOTA = QUOTA
    MODEL = MODEL
    TIMEOUT = TIMEOUT
    IDLE = IDLE
    EXIT = EXIT
    NO_RESULT = NO_RESULT
    ERROR_STATUS = ERROR_STATUS
    CANCELLED = CANCELLED
    PROHIBITED = PROHIBITED
    BUDGET = BUDGET

    def __init__(self, kind: str, message: str, *, returncode: Optional[int] = None, tail: str = ""):
        super().__init__(f"[{kind}] {message}")
        self.kind = kind
        self.returncode = returncode
        self.tail = tail

    @property
    def retryable(self) -> bool:
        return self.kind in _RETRYABLE


def classify_error(text: str) -> Optional[str]:
    low = (text or "").lower()
    if any(m in low for m in _AUTH_MARKERS):
        return AUTH
    if any(m in low for m in _MODEL_MARKERS):
        return MODEL
    if any(m in low for m in _QUOTA_MARKERS):
        return QUOTA
    return None


def find_agy_executable(custom_path: Optional[str] = None) -> Tuple[str, bool]:
    """Locates the AGY / Antigravity CLI executable on the current system."""
    if custom_path and custom_path.strip():
        cp = custom_path.strip()
        p = Path(cp)
        if p.exists() and os.access(cp, os.X_OK):
            return cp, True
        found = shutil.which(cp)
        if found:
            return found, True
        return cp, False

    env_cli = (
        os.getenv("ANTIGRAVITY_CLI")
        or os.getenv("AGY_CLI")
        or os.getenv("AGY_BIN")
        or os.getenv("COLAKIN_CLI")
        or os.getenv("COLAKIN_CLI_BIN")
        or ""
    ).strip()
    if env_cli:
        if Path(env_cli).exists() and (os.name == "nt" or os.access(env_cli, os.X_OK)):
            return str(env_cli), True
        found = shutil.which(env_cli)
        if found:
            return str(found), True

    candidates = [
        str(Path.home() / "AppData" / "Local" / "agy" / "bin" / "agy.exe"),
        "C:\\Users\\Administrator\\AppData\\Local\\agy\\bin\\agy.exe",
        "agy.exe",
        "agy",
        "colakin.exe",
        "colakin",
        str(Path.home() / ".local" / "bin" / "agy"),
        "/home/ubuntu/.local/bin/agy",
        "/root/.local/bin/agy",
        "/usr/local/bin/agy",
        "/usr/bin/agy",
        "/home/venkatesh-colakin/.local/bin/agy",
        str(Path.home() / ".gemini" / "bin" / "agy"),
    ]

    for cand in candidates:
        try:
            found = shutil.which(cand)
            if found:
                return str(found), True
            p = Path(cand)
            if p.exists() and (os.name == "nt" or os.access(cand, os.X_OK)):
                return str(p), True
        except Exception:
            pass

    return "agy", False


@dataclass(frozen=True)
class AgyConfig:
    binary: str = "agy"
    ssh_target: Optional[str] = None  # "user@host" -> run on the VM
    ssh_options: Tuple[str, ...] = (
        "-o", "BatchMode=yes",
        "-o", "ConnectTimeout=15",
        "-o", "ServerAliveInterval=30",
        "-o", "ServerAliveCountMax=6",
        "-o", "StrictHostKeyChecking=accept-new",
    )
    model: Optional[str] = "gemini-3.8-flash-high"
    effort: Optional[str] = "high"
    mode: Optional[str] = "accept-edits"
    skip_permissions: bool = True
    extra_env: Dict[str, str] = field(default_factory=dict)


@dataclass
class AgyRun:
    response: str
    structured: Any
    usage: Dict[str, Any]
    conversation_id: Optional[str]
    elapsed_s: float
    exit_code: Optional[int]
    cli_lines: List[str]


def _find_key(obj: Any, key: str, depth: int = 0) -> Optional[str]:
    if depth > 4:
        return None
    if isinstance(obj, dict):
        v = obj.get(key)
        if isinstance(v, str) and v:
            return v
        for child in obj.values():
            r = _find_key(child, key, depth + 1)
            if r:
                return r
    elif isinstance(obj, list):
        for child in obj[:20]:
            r = _find_key(child, key, depth + 1)
            if r:
                return r
    return None


def _short_target_display(raw_target: Any, params: Optional[Dict[str, Any]] = None) -> str:
    """Format a concise readable target label (last 3 path segments + line range) for logs."""
    raw_str = str(raw_target or "").strip()
    if not raw_str:
        return ""
    norm = raw_str.replace("\\", "/")
    if norm.startswith("http://") or norm.startswith("https://"):
        disp = norm[:80]
    else:
        parts = [p for p in norm.split("/") if p]
        disp = "/".join(parts[-3:]) if len(parts) > 1 else (parts[-1] if parts else norm)
    if isinstance(params, dict):
        s_line = params.get("StartLine") or params.get("start_line")
        e_line = params.get("EndLine") or params.get("end_line")
        if s_line is not None and e_line is not None:
            return f"{disp} (L{s_line}-{e_line})"
        if s_line is not None:
            return f"{disp} (L{s_line})"
    return disp


_TARGET_PARAM_KEYS = (
    "Path", "TargetFile", "AbsolutePath", "FilePath", "file_path",
    "file", "filename", "target_file", "target_path", "path",
    "DirectoryPath", "SearchDirectory", "SearchPath", "dir", "directory",
    "Url", "url", "Query", "query", "Pattern", "pattern", "uri",
)


def format_agy_stream_line(line: str) -> Optional[str]:
    """Format an NDJSON stream line from `agy --output-format stream-json` cleanly without duplicates."""
    raw = (line or "").strip()
    if not raw or not (raw.startswith("{") and raw.endswith("}")):
        return None
    try:
        obj = json.loads(raw)
        event = obj.get("event") or obj.get("type")
        if event == "init":
            init_data = obj.get("init") or {}
            model = init_data.get("model") or "gemini-3.8-flash-high"
            tools_count = len(init_data.get("tools") or [])
            return f"[AGY-INIT] Antigravity Security Agent online (model='{model}', {tools_count} tools)"
        elif event == "step_update":
            step = obj.get("step_update") or {}
            stype = str(step.get("step_type") or "").strip()
            state = str(step.get("state") or "").strip().upper()
            delta = (step.get("text_delta") or "").strip()
            err_obj = step.get("error")
            tool_info = step.get("tool_info") or step.get("tool_call") or {}
            t_name = step.get("tool_name") or tool_info.get("name") or tool_info.get("tool_name")
            if t_name:
                tool_err = err_obj or (tool_info.get("error") if isinstance(tool_info, dict) else None)
                params = tool_info.get("parameters") or tool_info.get("arguments") or tool_info.get("args") or {}
                if isinstance(params, str):
                    try:
                        params = json.loads(params)
                    except Exception:
                        params = {}
                tgt = ""
                if isinstance(params, dict):
                    for k in _TARGET_PARAM_KEYS:
                        tgt = params.get(k) or ""
                        if tgt:
                            break
                    if not tgt:
                        for k in _TARGET_PARAM_KEYS:
                            found = _find_key(params, k)
                            if found:
                                tgt = found
                                break
                if not tgt:
                    for k in _TARGET_PARAM_KEYS:
                        found = _find_key(tool_info, k) or _find_key(step, k)
                        if found:
                            tgt = found
                            break
                tgt_label = _short_target_display(tgt, params if isinstance(params, dict) else None)
                tgt_disp = f" -> {tgt_label}" if tgt_label else ""
                cmd_line = ""
                if isinstance(params, dict):
                    cmd_line = params.get("CommandLine") or params.get("command") or params.get("cmd") or ""
                if not cmd_line:
                    cmd_line = _find_key(tool_info, "CommandLine") or _find_key(tool_info, "command") or ""
                # `agy` emits both state="ACTIVE" and state="DONE" for the same tool call.
                if state == "DONE":
                    if tool_err:
                        err_msg = tool_err.get("message") if isinstance(tool_err, dict) else str(tool_err)
                        return f"[AGY-TOOL ERROR] {t_name}{tgt_disp}: {str(err_msg)[:180]}"
                    return None
                if cmd_line:
                    return f"[AGY-TOOL] {t_name}: {str(cmd_line)[:120]}"
                return f"[AGY-TOOL] Invoked {t_name}{tgt_disp}"
            if err_obj:
                err_msg = err_obj.get("message") if isinstance(err_obj, dict) else str(err_obj)
                return f"[AGY-ERROR] {err_msg[:180]}"
            if delta:
                clean_delta = re.sub(r"\s+", " ", delta)
                if len(clean_delta) > 160:
                    clean_delta = clean_delta[:160] + "..."
                return f"[AGY-THINKING] {clean_delta}"
            if stype and stype not in ("user_input", "tool", "agent_response"):
                return f"[AGY-STEP] {stype}"
        elif event == "result":
            res = obj.get("result") or {}
            status = res.get("status") or "SUCCESS"
            dur = res.get("duration_seconds")
            dur_str = f" in {dur:.1f}s" if isinstance(dur, (int, float)) else ""
            tokens = (res.get("usage") or {}).get("total_tokens")
            tok_str = f" ({tokens} tokens)" if tokens else ""
            err_detail = f" — {res['error']}" if res.get("error") else ""
            return f"[AGY-RESULT] Turn finished{dur_str}{tok_str} status={status}{err_detail}"
    except Exception:
        pass
    return None


def _agy_argv(
    cfg: AgyConfig,
    *,
    prompt: str,
    stream: bool,
    conversation_id: Optional[str],
    schema: Any,
    add_dirs: Sequence[Any],
    timeout_s: int = 1800,
    print_timeout_s: Optional[int] = None,
    log_file: Optional[str] = None,
) -> List[str]:
    eff_print_timeout = 0 if print_timeout_s is None else max(0, int(print_timeout_s))
    a = [
        cfg.binary,
        "-p", prompt,
        "--output-format", "stream-json" if stream else "json",
        "--print-timeout", f"{eff_print_timeout}s",
    ]
    model_name = cfg.model or "gemini-3.8-flash-high"
    if "2.5" in model_name:
        model_name = "gemini-3.8-flash-high"
    a += ["--model", model_name]

    if cfg.effort and not any(k in model_name.lower() for k in ("-high", "-medium", "-low", "-thinking")):
        a += ["--effort", cfg.effort]
    if cfg.mode:
        a += ["--mode", cfg.mode]
    if conversation_id:
        a += ["--conversation", conversation_id]
    if schema is not None:
        a += ["--json-schema", schema if isinstance(schema, str) else json.dumps(schema)]
    for d in add_dirs:
        a += ["--add-dir", str(d)]
    if cfg.skip_permissions:
        a += ["--skip-permissions-checks"]
    if log_file:
        a += ["--log-file", str(log_file)]
    return a


def build_command(cfg: AgyConfig, agy_argv: List[str], cwd: str, hard_timeout_s: int) -> List[str]:
    if not cfg.ssh_target:
        return agy_argv

    quoted_argv = " ".join(shlex.quote(x) for x in agy_argv)
    inner = f"cd {shlex.quote(cwd)} && timeout -k 15s {hard_timeout_s}s {quoted_argv}"
    cmd = ["ssh"] + list(cfg.ssh_options) + [cfg.ssh_target, f"bash -l -c {shlex.quote(inner)}"]
    return cmd


def _terminate(proc: subprocess.Popen) -> None:
    try:
        if os.name == "nt":
            proc.terminate()
        else:
            os.killpg(os.getpgid(proc.pid), signal.SIGTERM)
    except Exception:
        try:
            proc.kill()
        except Exception:
            pass


def _parse_result_body(obj: Dict[str, Any]) -> Dict[str, Any]:
    r = obj.get("result") if isinstance(obj.get("result"), dict) else obj
    structured = r.get("structured_output")
    if structured is None:
        structured = obj.get("structured_output")
    return {
        "status": r.get("status") or "SUCCESS",
        "response": str(r.get("response") or ""),
        "structured": structured,
        "usage": r.get("usage") or {},
        "duration_seconds": r.get("duration_seconds") or 0.0,
        "error": r.get("error"),
    }


def run_agy(
    cfg: AgyConfig,
    prompt: str,
    *,
    cwd: Path | str,
    stream: bool = True,
    conversation_id: Optional[str] = None,
    schema: Any = None,
    add_dirs: Sequence[Path | str] = (),
    timeout_s: int = 1800,
    idle_timeout_s: Optional[int] = 120,
    print_timeout_s: Optional[int] = None,
    on_line: Optional[Callable[[str], None]] = None,
    cancel: Optional[threading.Event] = None,
    log_file: Optional[Path | str] = None,
) -> AgyRun:
    """
    Spawns `agy` CLI locally or via SSH, enforces deadlines, idle-timeouts, and circuit breakers.
    Parses streamed NDJSON events.
    """
    bin_path, _ = find_agy_executable(cfg.binary)
    cfg = dataclasses.replace(cfg, binary=bin_path)

    cwd_s = str(Path(cwd).resolve()) if not cfg.ssh_target else str(cwd)
    hard = max(30, int(timeout_s))

    argv = _agy_argv(
        cfg,
        prompt=prompt,
        stream=stream,
        conversation_id=conversation_id,
        schema=schema,
        add_dirs=add_dirs,
        timeout_s=hard,
        print_timeout_s=print_timeout_s,
        log_file=str(log_file) if log_file else None,
    )
    cmd = build_command(cfg, argv, cwd_s, hard)

    env = os.environ.copy()
    env.setdefault("PYTHONUNBUFFERED", "1")
    env["AGY_CLI_NONINTERACTIVE"] = "1"
    env.update(cfg.extra_env)

    popen_kwargs: Dict[str, Any] = {
        "cwd": None if cfg.ssh_target else cwd_s,
        "env": env,
        "stdout": subprocess.PIPE,
        "stderr": subprocess.PIPE,
        "text": True,
        "bufsize": 1,
    }
    if os.name != "nt":
        popen_kwargs["preexec_fn"] = os.setsid

    t0 = time.monotonic()
    try:
        proc = subprocess.Popen(cmd, **popen_kwargs)
    except FileNotFoundError as e:
        raise AgyFailure(EXIT, f"AGY binary '{cfg.binary}' not found on system: {e}", returncode=127)

    q: queue.Queue[Tuple[str, Optional[str]]] = queue.Queue()

    def pump(stream_obj, tag: str) -> None:
        try:
            for line in iter(stream_obj.readline, ""):
                q.put((tag, line))
        finally:
            q.put((tag, None))

    threading.Thread(target=pump, args=(proc.stdout, "out"), daemon=True).start()
    threading.Thread(target=pump, args=(proc.stderr, "err"), daemon=True).start()

    stderr_tail: Deque[str] = deque(maxlen=60)
    cli_lines: Deque[str] = deque(maxlen=60)
    raw_out: List[str] = []
    deltas: List[str] = []
    conv_id: Optional[str] = conversation_id
    result_body: Optional[Dict[str, Any]] = None
    loop_failure: Optional[Tuple[str, str]] = None

    open_streams = 2
    last_activity = time.monotonic()
    framework_reads = 0
    non_edit_tool_count = 0
    max_non_edit_tools = int(os.getenv("SEC_AGY_MAX_NON_EDIT_TOOLS", "30"))
    consecutive_reads = 0
    max_consecutive_reads = int(os.getenv("SEC_AGY_MAX_CONSECUTIVE_READS", "30"))
    seen_tool_invocations: set = set()
    norm_cwd = str(cwd_s).replace("\\", "/").rstrip("/")

    while open_streams:
        now = time.monotonic()
        if cancel is not None and cancel.is_set():
            loop_failure = (CANCELLED, "cancelled by operator")
            break
        if now - t0 > hard:
            loop_failure = (TIMEOUT, f"exceeded hard deadline of {hard}s")
            break
        if idle_timeout_s and now - last_activity > idle_timeout_s:
            loop_failure = (IDLE, f"no output for {idle_timeout_s}s")
            break
        try:
            tag, line = q.get(timeout=0.25)
        except queue.Empty:
            continue
        if line is None:
            open_streams -= 1
            continue
        last_activity = time.monotonic()
        if tag == "err":
            stderr_tail.append(line.rstrip())
            if on_line:
                on_line(line.rstrip("\n"))
            continue
        if on_line:
            try:
                on_line(line.rstrip("\n"))
            except Exception:
                pass
        if not stream:
            raw_out.append(line)
            continue
        s = line.strip()
        if not s:
            continue
        try:
            obj = json.loads(s)
        except json.JSONDecodeError:
            cli_lines.append(s)
            continue
        if not isinstance(obj, dict):
            continue
        event = str(obj.get("event") or obj.get("type") or "")
        conv_id = _find_key(obj, "conversation_id") or conv_id
        if event == "step_update":
            step = obj.get("step_update") or {}
            d = str(step.get("text_delta") or "")
            if d:
                deltas.append(d)

            # Circuit breaker: detect out-of-bounds exploration / framework reading
            tool_info = step.get("tool_info") or step.get("tool_call") or {}
            t_name = str(step.get("tool_name") or tool_info.get("name") or tool_info.get("tool_name") or "")
            call_id = str(step.get("call_id") or tool_info.get("id") or tool_info.get("call_id") or "")
            params = tool_info.get("parameters") or tool_info.get("arguments") or tool_info.get("args") or {}
            if isinstance(params, str):
                try:
                    params = json.loads(params)
                except Exception:
                    params = {}

            if t_name in ("run_command", "bash", "execute_command"):
                cmd_line = str(params.get("CommandLine") or params.get("command") or params.get("cmd") or "")
                cmd_key = call_id or f"cmd:{cmd_line}"
                is_new_tool = cmd_key not in seen_tool_invocations
                if is_new_tool:
                    seen_tool_invocations.add(cmd_key)
                if cmd_line:
                    cmd_lower = cmd_line.strip().lower()

                    # Prohibited exploratory / test commands that burn timeout without editing code
                    is_prohibited = bool(PROHIBITED_CMDS_REGEX.search(cmd_lower))
                    if is_prohibited:
                        if on_line:
                            on_line(f"[CONTAINMENT HALT] Prohibited exploratory command detected ({cmd_line[:70]}); aborting turn to proceed to surgical patch synthesis.")
                        loop_failure = ("prohibited_command", f"Agent attempted prohibited exploratory command: {cmd_line[:120]}")
                        break

                    # Traversal outside workspace root or scanning system directories
                    has_sys_search = False
                    for sys_root in ("/root", "/home", "/usr", "/etc", "/var", "/opt"):
                        if re.search(rf"\b(?:grep|find)\b.*\s{re.escape(sys_root)}(?:/|\s|$)", cmd_line):
                            has_sys_search = True
                            break
                    if not has_sys_search:
                        if re.search(r"\bfind\b\s+/(?:\s|$)", cmd_line) or re.search(r"\bgrep\b.*\s/(?:\s|$)", cmd_line):
                            has_sys_search = True
                    # Disallow parent traversal escaping workspace root
                    if not has_sys_search and re.search(r"\b(?:grep|find)\b.*\s\.\.", cmd_line):
                        has_sys_search = True

                    if has_sys_search:
                        if on_line:
                            on_line(f"[CONTAINMENT HALT] Roaming search detected outside workspace root ({cmd_line[:80]}); aborting turn.")
                        loop_failure = ("roaming_violation", f"Agent attempted unconfined filesystem search: {cmd_line[:120]}")
                        break

                # Count unique non-edit command calls towards budget
                if is_new_tool:
                    non_edit_tool_count += 1
                if non_edit_tool_count >= max_non_edit_tools:
                    if on_line:
                        on_line(f"[CONTAINMENT HALT] Agent exceeded {max_non_edit_tools} non-edit tool actions without code modifications; aborting to fallback.")
                    loop_failure = ("tool_budget_exceeded", f"Agent exceeded {max_non_edit_tools} non-edit tool calls without code modifications")
                    break

            elif t_name in ("manage_task", "schedule"):
                poll_key = call_id or f"poll:{t_name}"
                if poll_key not in seen_tool_invocations:
                    seen_tool_invocations.add(poll_key)
                    non_edit_tool_count += 2
                if non_edit_tool_count >= max_non_edit_tools:
                    if on_line:
                        on_line(f"[CONTAINMENT HALT] Agent entered background task polling loop ({t_name}); aborting to fallback.")
                    loop_failure = ("tool_budget_exceeded", f"Agent entered background task polling loop ({t_name})")
                    break

            elif t_name in ("replace_file_content", "write_to_file", "edit_file", "create_file"):
                # Reset counter when agent actually modifies code
                non_edit_tool_count = 0
                consecutive_reads = 0
                seen_tool_invocations.clear()

            elif t_name in ("view_file", "read_file"):
                tgt_p = str(
                    params.get("Path") or params.get("TargetFile") or params.get("AbsolutePath") or
                    params.get("file_path") or params.get("path") or ""
                ).replace("\\", "/")

                read_key = call_id or f"read:{tgt_p}"
                if read_key not in seen_tool_invocations:
                    seen_tool_invocations.add(read_key)
                    consecutive_reads += 1

                if consecutive_reads >= max_consecutive_reads:
                    if on_line:
                        on_line(f"[CONTAINMENT HALT] Agent reached {max_consecutive_reads} consecutive file reads without code edits; aborting turn to proceed directly to surgical patch synthesis.")
                    loop_failure = ("read_budget_exceeded", f"Agent exceeded {max_consecutive_reads} consecutive file reads without code modification")
                    break

                # Resolve target path relative to workspace root if relative
                if tgt_p.startswith("/") or (len(tgt_p) > 1 and tgt_p[1] == ":"):
                    resolved_tgt = posixpath.normpath(tgt_p)
                else:
                    resolved_tgt = posixpath.normpath(f"{norm_cwd}/{tgt_p}")

                is_inside_workspace = (resolved_tgt == norm_cwd or resolved_tgt.startswith(norm_cwd + "/"))

                if not is_inside_workspace:
                    is_framework = any(
                        x in resolved_tgt for x in (
                            "/app/runners", "/app/services", "/app/routers", "/backend/runners", "/backend/security"
                        )
                    ) or any(
                        resolved_tgt.startswith(p) for p in ("/etc", "/root", "/var", "/opt")
                    )
                    if is_framework:
                        framework_reads += 1
                        if on_line:
                            on_line(f"[CONTAINMENT WARNING] External framework/system file access detected ({tgt_p[:80]}).")
                        if framework_reads >= 2:
                            if on_line:
                                on_line(f"[CONTAINMENT HALT] Exceeded external framework file reads ({tgt_p[:80]}); aborting turn.")
                            loop_failure = ("roaming_violation", f"Agent attempted inspecting framework runner files: {tgt_p[:120]}")
                            break
        elif event == "result":
            result_body = _parse_result_body(obj)

    if loop_failure:
        _terminate(proc)
        kind, msg = loop_failure
        raise AgyFailure(kind, msg, tail="\n".join(list(stderr_tail)[-20:]))

    try:
        rc = proc.wait(timeout=10)
    except subprocess.TimeoutExpired:
        _terminate(proc)
        rc = proc.returncode

    tail = "\n".join(list(stderr_tail)[-20:] + list(cli_lines)[-20:])

    if not stream:
        text = "".join(raw_out).strip()
        obj = None
        try:
            obj = json.loads(text)
        except json.JSONDecodeError:
            for ln in reversed(text.splitlines()):
                ln = ln.strip()
                if ln.startswith("{") and ln.endswith("}"):
                    try:
                        obj = json.loads(ln)
                        break
                    except json.JSONDecodeError:
                        continue
        if isinstance(obj, dict):
            result_body = _parse_result_body(obj)
            conv_id = _find_key(obj, "conversation_id") or conv_id
        else:
            cli_lines.append(text[-500:])

    if result_body is None:
        kind = classify_error(tail) or NO_RESULT
        raise AgyFailure(kind, f"agy produced no result event (exit={rc})", returncode=rc, tail=tail)

    status = result_body["status"]
    if status and status not in ("SUCCESS", "RUNNING"):
        err_text = str(result_body.get("error") or result_body.get("response") or status)
        kind = classify_error(err_text + "\n" + tail) or ERROR_STATUS
        raise AgyFailure(kind, f"status={status}: {err_text[:300]}", returncode=rc, tail=tail)

    response = result_body["response"] or "".join(deltas)
    return AgyRun(
        response=response,
        structured=result_body["structured"],
        usage=result_body["usage"],
        conversation_id=conv_id,
        elapsed_s=time.monotonic() - t0,
        exit_code=rc,
        cli_lines=list(cli_lines),
    )
