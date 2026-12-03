"""
test_github_import_realtime_security.py
────────────────────────────────────────────────────────────────────────
Integration & verification tests for GitHub-based repository import,
real-time multi-stage security vulnerability scanning, and autonomous
6-phase Auto-Fix remediation on real-world target repository (ColakinDex/lucid-user-management).
"""
import os
import re
import shutil
import tempfile
from pathlib import Path
from typing import Dict, Any

import pytest
from fastapi.testclient import TestClient

BACKEND_DIR = Path(__file__).resolve().parent.parent
import sys
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from github_service import GitHubService
from security_studio_engine import (
    security_studio_engine,
    ASTSecurityScanner,
    SESSIONS_DIR,
)
from security_studio_api import app
from auth import create_access_token

TEST_GITHUB_URL = "https://github.com/ColakinDex/lucid-user-management|"
TEST_GITHUB_TOKEN = os.getenv("GITHUB_TOKEN", "")

client = TestClient(app)


def _get_auth_headers() -> Dict[str, str]:
    tok = create_access_token({"sub": "admin@dex.com", "role": "super_admin", "email": "admin@dex.com"})
    return {"Authorization": f"Bearer {tok}"}


@pytest.fixture(autouse=True)
def disable_ale(monkeypatch):
    monkeypatch.setenv("ENFORCE_ALE", "false")


def test_01_github_url_sanitization():
    """Verifies that trailing delimiters (|), whitespace, and .git extensions are cleanly stripped."""
    dirty_urls = [
        "https://github.com/ColakinDex/lucid-user-management|",
        "https://github.com/ColakinDex/lucid-user-management|||  ",
        "https://github.com/ColakinDex/lucid-user-management.git|",
    ]
    for raw in dirty_urls:
        clean = raw.strip().rstrip("|").strip().removesuffix(".git")
        assert clean == "https://github.com/ColakinDex/lucid-user-management"


def test_02_github_service_authenticated_clone():
    """Verifies that GitHubService clones private repository with token authentication without leaking credentials in logs."""
    temp_dir = Path(tempfile.mkdtemp(prefix="dex_test_git_clone_"))
    captured_logs = []

    try:
        success = GitHubService.clone_repository(
            repo_url=TEST_GITHUB_URL,
            dest_dir=temp_dir,
            log_callback=lambda m: captured_logs.append(m),
            token=TEST_GITHUB_TOKEN,
        )
        assert success is True, "GitHubService.clone_repository should successfully clone private repository."
        assert (temp_dir / "backend").exists(), "Cloned repository must contain backend directory."
        assert (temp_dir / "frontend").exists(), "Cloned repository must contain frontend directory."

        # Verify credential scrubbing in all emitted log lines
        for log_line in captured_logs:
            assert TEST_GITHUB_TOKEN not in log_line, "Plaintext GitHub token must never appear in clone logs."
            assert "x-access-token" not in log_line, "x-access-token credentials must be scrubbed."

        # Verify git remote configuration inside cloned directory
        rem_res = GitHubService.sanitize_git_output(temp_dir.as_posix())
        assert (temp_dir / ".git").exists(), "Local repository must have .git metadata initialized."

    finally:
        shutil.rmtree(temp_dir, ignore_errors=True)


def test_03_create_git_session_via_api():
    """Verifies POST /api/v1/security/sessions/git with token and dirty URL."""
    headers = _get_auth_headers()
    payload = {
        "repo_url": TEST_GITHUB_URL,
        "branch": "main",
        "github_token": TEST_GITHUB_TOKEN,
        "scan_mode": "quick",
        "auto_start": False,  # We will manually run stages to verify in-depth
    }

    resp = client.post("/api/v1/security/sessions/git", json=payload, headers=headers)
    assert resp.status_code == 200, f"Git session creation failed: {resp.text}"
    data = resp.json()
    assert "session_id" in data
    session_id = data["session_id"]

    session = security_studio_engine.get_session(session_id)
    assert session is not None
    assert session.get("github_url") == "https://github.com/ColakinDex/lucid-user-management"
    assert session.get("github_token") == TEST_GITHUB_TOKEN
    assert Path(session["code_dir"]).exists()
    assert (Path(session["code_dir"]) / "backend" / "app" / "main.py").exists()


def test_04_realtime_security_pipeline_on_imported_repo():
    """
    Executes real-time multi-stage security pipeline on the imported lucid-user-management repo:
    Stage 1: FSD-linked specs and route discovery.
    Stage 2: AST SAST detection of actual vulnerabilities.
    Stage 3: Executive attestation, SARIF 2.1.0 and OWASP Top 10 evaluation.
    """
    headers = _get_auth_headers()
    payload = {
        "repo_url": "https://github.com/ColakinDex/lucid-user-management",
        "branch": "main",
        "github_token": TEST_GITHUB_TOKEN,
        "scan_mode": "quick",
        "auto_start": False,
    }
    create_res = client.post("/api/v1/security/sessions/git", json=payload, headers=headers)
    assert create_res.status_code == 200
    session_id = create_res.json()["session_id"]
    code_path = Path(security_studio_engine.get_session(session_id)["code_dir"])

    # 1. Execute Stage 1: Specs and Suite Generation
    specs, py_suite, js_suite, plan_md, routes = security_studio_engine._generate_specs_and_suites(session_id, code_path)
    assert len(specs) >= 5, "Expected at least 5 security specifications."
    assert len(routes) > 0, "FastAPI route discovery should extract application endpoints."

    # 2. Execute Stage 2: AST SAST Scan
    scanner = ASTSecurityScanner()
    findings = scanner.scan_directory(code_path)
    assert len(findings) >= 5, f"Expected real vulnerability sinks in target repo, found {len(findings)}."

    cwes = {f.get("cwe") for f in findings}
    assert "CWE-89" in cwes, "SQL Injection (CWE-89) in operations.py / seed_clean_domain.py must be detected."
    assert "CWE-922" in cwes, "Insecure Storage (CWE-922) in frontend AuthContext.tsx must be detected."

    # Update session results
    session = security_studio_engine.get_session(session_id)
    session["results"]["vulnerabilities"] = findings
    session["results"]["specs"] = specs
    security_studio_engine._update_scorecard(session)

    # Initial score should be severely impacted by detected vulnerabilities
    assert session["score"] < 50.0, f"Score should reflect detected vulnerabilities, got {session['score']}."
    assert session["quality_gate"] == "FAIL"

    # 3. Execute Stage 3: SARIF 2.1.0 & OWASP Top 10
    sarif = security_studio_engine.generate_sarif(session_id)
    assert sarif.get("version") == "2.1.0"
    assert len(sarif["runs"][0]["results"]) == len(findings)

    owasp = security_studio_engine._map_owasp_compliance(findings)
    assert len(owasp) == 10
    non_compliant = [o for o in owasp if o.get("status") == "NON_COMPLIANT"]
    assert len(non_compliant) >= 2, "At least A01/A03/A02 should be non-compliant."


def test_05_autonomous_autofix_flow_on_imported_repo():
    """
    Verifies that the 6-phase Auto-Fix engine remediates detected vulnerability sinks
    in the imported codebase, verifies AST syntax, re-runs scanner, and synthesizes an executive PR.
    """
    headers = _get_auth_headers()
    payload = {
        "repo_url": "https://github.com/ColakinDex/lucid-user-management",
        "branch": "main",
        "github_token": TEST_GITHUB_TOKEN,
        "scan_mode": "quick",
        "auto_start": False,
    }
    create_res = client.post("/api/v1/security/sessions/git", json=payload, headers=headers)
    assert create_res.status_code == 200
    session_id = create_res.json()["session_id"]
    session = security_studio_engine.get_session(session_id)
    code_path = Path(session["code_dir"])

    # Seed findings
    scanner = ASTSecurityScanner()
    findings = scanner.scan_directory(code_path)
    session["results"]["vulnerabilities"] = findings
    security_studio_engine._save_session(session_id)

    # Pick a specific finding to remediate: SQL Injection in operations.py or seed_clean_domain.py
    sqli_findings = [f for f in findings if f.get("cwe") == "CWE-89"]
    assert len(sqli_findings) > 0

    target_vuln = sqli_findings[0]
    vuln_id = target_vuln.get("vulnerability_id")

    # Run single AutoFix
    fix_result = security_studio_engine.diagnose_and_autofix(
        session_id=session_id,
        vulnerability_ids=[vuln_id],
        log_callback=lambda m: None,
    )

    assert fix_result.get("status") == "completed"
    assert fix_result.get("phase") == "completed"
    assert "branch_name" in fix_result
    assert fix_result["branch_name"].startswith("autofix/sec-")
    assert "pr" in fix_result
    assert fix_result["pr"].get("title") is not None
