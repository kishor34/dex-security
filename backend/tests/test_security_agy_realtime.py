"""
test_security_agy_realtime.py
────────────────────────────────────────────────────────────────────────
Verifies AGY CLI real-time streaming, command detection, circuit breakers,
containment guardrails, and AST parsing in Security Studio.
"""
from __future__ import annotations

import os
import sys
import tempfile
from pathlib import Path

import pytest

TESTS_DIR = Path(__file__).resolve().parent
BACKEND_DIR = TESTS_DIR.parent
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from runners.agy_runner import (
    AgyConfig,
    AgyFailure,
    find_agy_executable,
    format_agy_stream_line,
    PROHIBITED_CMDS_REGEX,
    PROHIBITED_CMD_PATTERNS,
)
from runners.agy_security_orchestrator import (
    build_codebase_inventory,
    snapshot_workspace,
    compute_workspace_diffs,
    _format_line_numbered_excerpt,
)
from security_studio_engine import security_studio_engine


def test_find_agy_executable():
    """Verify AGY CLI binary detection or fallback resolution."""
    exe_path, is_real = find_agy_executable()
    assert exe_path is not None
    assert isinstance(exe_path, str)
    assert len(exe_path) > 0
    assert isinstance(is_real, bool)


def test_agy_config_defaults():
    """Verify AgyConfig defaults and parameter validation."""
    cfg = AgyConfig()
    assert cfg.model == "gemini-3.8-flash-high"
    assert cfg.binary == "agy"
    assert cfg.effort == "high"
    assert cfg.mode == "accept-edits"
    assert cfg.skip_permissions is True

    custom = AgyConfig(model="custom-model", effort="medium", mode="default")
    assert custom.model == "custom-model"
    assert custom.effort == "medium"
    assert custom.mode == "default"


def test_format_agy_stream_line_json_ndjson():
    """Verify NDJSON event line formatting into typed markers."""
    # Init event
    init_line = '{"type": "init", "init": {"model": "gemini-3.8-flash-high", "tools": ["replace_file_content"]}}'
    formatted_init = format_agy_stream_line(init_line)
    assert formatted_init is not None
    assert formatted_init.startswith("[AGY-INIT]")
    assert "gemini-3.8-flash-high" in formatted_init

    # Tool call event
    tool_line = '{"type": "step_update", "step_update": {"tool_name": "replace_file_content", "state": "ACTIVE", "tool_info": {"parameters": {"target_file": "main.py"}}}}'
    formatted_tool = format_agy_stream_line(tool_line)
    assert formatted_tool is not None
    assert formatted_tool.startswith("[AGY-TOOL]")
    assert "replace_file_content" in formatted_tool

    # Thinking event
    think_line = '{"type": "step_update", "step_update": {"text_delta": "Analyzing SQL injection locus in users_dao.py..."}}'
    formatted_think = format_agy_stream_line(think_line)
    assert formatted_think is not None
    assert formatted_think.startswith("[AGY-THINKING]")
    assert "Analyzing SQL injection" in formatted_think

    # Result event
    result_line = '{"type": "result", "result": {"status": "SUCCESS", "duration_seconds": 1.5, "usage": {"total_tokens": 420}}}'
    formatted_res = format_agy_stream_line(result_line)
    assert formatted_res is not None
    assert formatted_res.startswith("[AGY-RESULT]")
    assert "status=SUCCESS" in formatted_res

    # Non-json line returns None
    assert format_agy_stream_line("Just plain text") is None


def test_prohibited_command_circuit_breaker():
    """Verify circuit breaker catches prohibited commands that burn timeouts without editing code."""
    prohibited = [
        "pytest tests/",
        "pytest -v",
        "curl http://localhost:8000/api",
        "wget https://example.com",
        "pg_isready -h localhost",
        "psql -U postgres -d security_db",
        "sleep 60",
    ]
    for cmd in prohibited:
        assert PROHIBITED_CMDS_REGEX.search(cmd.lower()) is not None, f"Expected {cmd} to be blocked"

    allowed = [
        "python -m py_compile app.py",
        "git status --porcelain",
        "git add .",
        "git commit -m 'fix: patch SQLi'",
    ]
    for cmd in allowed:
        assert PROHIBITED_CMDS_REGEX.search(cmd.lower()) is None, f"Expected {cmd} to be allowed"


def test_codebase_inventory_ast_extraction():
    """Verify AST symbol traversal and line excerpt generation."""
    with tempfile.TemporaryDirectory() as td:
        ws = Path(td)
        py_file = ws / "vulnerable_api.py"
        py_file.write_text(
            '"""Vulnerable API Module."""\n'
            'import os\n\n'
            'def query_user(user_id: str):\n'
            '    sql = f"SELECT * FROM users WHERE id = {user_id}"\n'
            '    return sql\n\n'
            'def execute_cmd(cmd: str):\n'
            '    os.system(cmd)\n',
            encoding="utf-8",
        )

        inventory = build_codebase_inventory(ws)
        assert isinstance(inventory, dict)
        assert "backend_files" in inventory
        assert any("vulnerable_api.py" in str(f) for f in inventory["backend_files"])

        # Test excerpt with line numbering
        excerpt = _format_line_numbered_excerpt(py_file, target_line=4)
        assert "def query_user" in excerpt
        assert 'sql = f"SELECT' in excerpt


def test_workspace_snapshot_and_diff():
    """Verify workspace snapshotting and diff computation."""
    with tempfile.TemporaryDirectory() as td:
        ws = Path(td)
        f1 = ws / "main.py"
        f1.write_text("print('hello')", encoding="utf-8")

        before_snap = snapshot_workspace(ws)
        assert "main.py" in before_snap

        # Modify file
        f1.write_text("print('secure-hello')", encoding="utf-8")
        modified_files, diffs = compute_workspace_diffs(ws, before_snap)
        assert len(modified_files) == 1
        assert "main.py" in modified_files
        assert len(diffs) == 1
        assert "+print('secure-hello')" in diffs[0]


def test_ast_syntax_validator_rollback():
    """Verify AST validator detects invalid syntax and rolls back to pristine snapshot."""
    with tempfile.TemporaryDirectory() as td:
        ws = Path(td)
        f1 = ws / "sample.py"
        f1.write_text("x = 10\nprint(x)\n", encoding="utf-8")
        pristine = snapshot_workspace(ws)

        # 1. Valid modification
        f1.write_text("x = 20\nprint(x)\n", encoding="utf-8")
        logs = []
        mod_files = ["sample.py"]
        security_studio_engine._validate_modified_syntax(
            session_id="test_sess",
            code_dir=ws,
            modified_files=mod_files,
            before_snap=pristine,
            logs_emitted=logs,
        )
        assert "sample.py" in mod_files
        assert f1.read_text(encoding="utf-8") == "x = 20\nprint(x)\n"

        # 2. Syntax error modification -> should rollback and remove from modified_files
        f1.write_text("def broken_func(\n  # unclosed parenthesis\n", encoding="utf-8")
        logs2 = []
        mod_files2 = ["sample.py"]
        security_studio_engine._validate_modified_syntax(
            session_id="test_sess",
            code_dir=ws,
            modified_files=mod_files2,
            before_snap=pristine,
            logs_emitted=logs2,
        )
        # Should be removed from modified_files
        assert "sample.py" not in mod_files2
        # File should be rolled back to pristine
        assert f1.read_text(encoding="utf-8") == "x = 10\nprint(x)\n"
        assert any("Syntax error" in l or "Reverting file" in l for l in logs2)
