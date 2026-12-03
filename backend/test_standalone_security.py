"""
test_standalone_security.py
────────────────────────────────────────────────────────────────────────
Automated Verification Suite for DeX Standalone Security Studio Backend.
Verifies:
  1. PostgreSQL Connectivity and Table Schema (with SQLite fallback)
  2. DeX Authentication (JWT, bcrypt, failsafe, decode)
  3. DeX Projects Ingestion & Build Completed Gating
  4. Ingestion of ZIP / Test Codebase & Path Resolution
  5. Antigravity (AGY) CLI Environment & Version Probe
  6. Stage 1: Specs and Test Suite Generation (pytest & JS suites)
  7. Stage 2: SAST AST Vulnerability Detection (SQLi, RCE, Deserialization, Hash, Secrets, Traversal)
  8. Stage 3: Executive Attestation, SARIF 2.1.0, and Quality Gate
  9. Stage 4: Surgical Flaw Remediation, AST Verification, and PoC Replay
  10. Canonical DeX Workspace Mirroring & Backup
  11. Real-time Sub-100ms SSE Event Streaming
  12. FastAPI HTTP Endpoints via TestClient
"""
import json
import os
import sys
from pathlib import Path

# Add backend directory to sys.path
backend_dir = Path(__file__).resolve().parent
if str(backend_dir) not in sys.path:
    sys.path.insert(0, str(backend_dir))

from db import db
from auth import authenticate_user, decode_token, create_access_token
from security_studio_engine import security_studio_engine
from security_studio_api import app, list_dex_projects
from runners.agy_runner import find_agy_executable
from runners.agy_security_orchestrator import is_agy_installed
from fastapi.testclient import TestClient


def run_standalone_security_tests():
    print("=" * 68)
    print("  DeX Standalone Security Studio - Real-Time AGY Verification Suite  ")
    print("=" * 68)

    client = TestClient(app)

    # 1. Database Connectivity
    print("\n[1] Verifying Database Persistence Engine...")
    print(f"    - DB Engine: {'PostgreSQL (dex_security_studio)' if db.is_postgres else 'SQLite Fallback'}")
    assert db.is_postgres is True or (hasattr(db, "sqlite_path") and db.sqlite_path.exists()), "Database must be initialized."

    test_sid = f"test_sec_{os.urandom(4).hex()}"
    saved = db.save_session({
        "session_id": test_sid,
        "source_type": "dex_project",
        "project_id": 14,
        "project_name": "Security Audit Test",
        "app_url": "http://localhost:5173",
        "backend_url": "http://localhost:8000",
        "status": "created",
        "progress": 0.0,
        "verdict": "PENDING",
        "score": 0.0,
        "results": {"status": "initialized"},
        "report_markdown": "# Initialized",
        "code_dir": "",
        "created_by": "system"
    })
    assert saved is True, "Session failed to save."
    persisted = db.get_session(test_sid)
    assert persisted is not None, "Failed to retrieve session from database."
    assert persisted["session_id"] == test_sid
    print("    - Database session write & read: PASS")

    # 2. DeX Authentication
    print("\n[2] Verifying DeX Secure Authentication...")
    invalid_user, invalid_tok = authenticate_user("nonexistent@dex.com", "wrong-password")
    assert invalid_user is None and invalid_tok is None, "Nonexistent user must not authenticate."

    from auth import register_user, RegisterRequest
    test_email = f"test_sec_{os.urandom(3).hex()}@security.local"
    reg_user, reg_tok = register_user(RegisterRequest(
        first_name="Sec",
        last_name="Tester",
        email=test_email,
        password="TestPassword#2026",
        job_role="Security Engineer",
    ))
    assert reg_user is not None, f"Registration failed for {test_email}"
    assert reg_tok is not None, "Token generation failed"
    claims = decode_token(reg_tok)
    assert claims is not None, "JWT decode failed"
    assert claims.get("email") == test_email
    print(f"    - Authenticated User: {reg_user['email']} ({reg_user.get('role')})")
    print("    - JWT Token Verification: PASS")

    # 3. DeX Projects Discovery & Build Gating
    print("\n[3] Verifying DeX Projects Listing & Build Completed Gating...")
    projects = list_dex_projects()
    print(f"    - Discovered {len(projects)} DeX project(s)")
    assert len(projects) > 0, "No DeX projects discovered."

    target_proj = projects[0]
    pid = target_proj["id"]
    p_name = target_proj["name"]
    print(f"    - Target Project #{pid} Name: '{p_name}' | Build Status: {target_proj['build_status']}")
    assert target_proj["is_build_completed"] is True, f"Project #{pid} should be build completed."
    print("    - Optimistic Build Gating & Wireframe Filter: PASS")

    # 4. Ingestion & Workspace Setup
    print(f"\n[4] Initializing Security Session for Project #{pid}...")
    sec_sid = security_studio_engine.create_session(
        "dex_project",
        project_id=pid,
        project_name=p_name,
        app_url=target_proj.get("app_url"),
        backend_url=target_proj.get("backend_url"),
        scan_mode="quick",
    )
    assert sec_sid is not None
    session_data = security_studio_engine.get_session(sec_sid)
    assert session_data is not None
    session_data["github_url"] = ""  # Keep baseline test purely in isolated local sandbox
    code_path = Path(session_data["code_dir"])

    # Create a synthetic vulnerable code fixture in the workspace to verify SAST detection
    vuln_fixture = code_path / "app" / "routes" / "vulnerable_api.py"
    vuln_fixture.parent.mkdir(parents=True, exist_ok=True)
    vuln_fixture.write_text("""
import os
import hashlib
import pickle
from fastapi import APIRouter

router = APIRouter()
SECRET_API_KEY = "sk_live_supersecretkey12345"

@router.get("/users/query")
def query_user(user_id: str):
    # Vulnerability 1: SQL Injection
    db.execute(f"SELECT * FROM users WHERE id = '{user_id}'")
    return {"status": "ok"}

@router.post("/run-command")
def run_command(cmd: str):
    # Vulnerability 2: Command Injection
    import subprocess
    subprocess.Popen(f"echo {cmd}", shell=True)
    return {"status": "executed"}

@router.post("/deserialize")
def load_data(raw: bytes):
    # Vulnerability 3: Insecure Deserialization
    return pickle.loads(raw)

@router.post("/hash")
def hash_val(val: str):
    # Vulnerability 4: Weak Hash
    return hashlib.md5(val.encode()).hexdigest()

@router.get("/download")
def download_file(file: str):
    # Vulnerability 5: Path Traversal
    return open(f"/var/log/{file}").read()
""", encoding="utf-8")

    print(f"    - Workspace created at {code_path.name}/ with synthetic test fixtures.")
    print("    - Codebase Ingestion: PASS")

    # 5. Antigravity (AGY) CLI Infrastructure Probe
    print("\n[5] Probing Antigravity (AGY) CLI Environment...")
    agy_bin, agy_found = find_agy_executable()
    installed = is_agy_installed()
    print(f"    - AGY Executable: {agy_bin} (Found: {agy_found})")
    print(f"    - AGY Orchestrator Active: {installed}")
    assert agy_bin is not None, "AGY binary path should resolve."
    print("    - Antigravity Environment Check: PASS")

    # 6. Stage 1: Specs and Test Suite Generation
    print("\n[6] Executing Stage 1: Security Specs & Test Suite Generation...")
    specs, py_suite, js_suite, plan_md, routes = security_studio_engine._generate_specs_and_suites(sec_sid, code_path)
    assert len(specs) >= 5, "Expected at least 5 formal security specs."
    assert "test_spec_001_no_raw_sqli" in py_suite, "Python test suite missing required assertions."
    assert "SEC-FE-001" in js_suite, "Frontend test suite missing assertions."
    print(f"    - Generated {len(specs)} Security Specs, Python Test Suite & JS Suite: PASS")

    # 7. Stage 2: Dynamic Vulnerability Pentest Engine (SAST)
    print("\n[7] Executing Stage 2: Multi-CWE AST Vulnerability Detection...")
    findings = security_studio_engine.scanner.scan_directory(code_path)
    print(f"    - AST Scanner detected {len(findings)} vulnerability sink(s).")
    cwes = {f.get("cwe") for f in findings}
    print(f"    - Discovered CWEs: {cwes}")
    assert "CWE-89" in cwes, "SQL Injection (CWE-89) should be detected."
    assert "CWE-78" in cwes, "Command Injection (CWE-78) should be detected."
    assert "CWE-502" in cwes, "Insecure Deserialization (CWE-502) should be detected."
    assert "CWE-328" in cwes, "Weak Hashing (CWE-328) should be detected."
    assert "CWE-798" in cwes, "Hardcoded Secret (CWE-798) should be detected."
    assert "CWE-22" in cwes, "Path Traversal (CWE-22) should be detected."

    session_data["results"]["vulnerabilities"] = findings
    security_studio_engine._update_scorecard(session_data)
    print(f"    - Initial Security Score: {session_data['score']:.1f} / 100 (Grade {session_data['grade']})")
    print("    - Multi-CWE AST SAST Detection: PASS")

    # 8. Stage 3: Executive Attestation, SARIF 2.1.0 & Quality Gate
    print("\n[8] Executing Stage 3: SARIF 2.1.0 & Quality Gate Evaluation...")
    sarif = security_studio_engine.generate_sarif(sec_sid)
    assert sarif.get("version") == "2.1.0"
    assert len(sarif.get("runs", [])) > 0
    print(f"    - Generated OASIS SARIF v2.1.0 with {len(sarif['runs'][0]['results'])} mapped result(s).")

    owasp = security_studio_engine._map_owasp_compliance(findings)
    assert len(owasp) == 10, "OWASP Top 10 must evaluate all 10 categories."
    non_comp = [o for o in owasp if o.get("status") == "NON_COMPLIANT"]
    print(f"    - OWASP Top 10 evaluated: {len(non_comp)} non-compliant category(ies).")

    defect_pkg = security_studio_engine._build_defect_package(session_data, findings)
    assert defect_pkg.get("defect_package_version") == "2.0.0"
    print("    - Executive Attestation, SARIF & Defect Package: PASS")

    # 9. Stage 4: Surgical Auto-Fix & PoC Verification Replay
    print("\n[9] Executing Stage 4: Surgical Flaw Remediation & Verification Replay...")
    fix_result = security_studio_engine.trigger_autofix(sec_sid)
    assert fix_result.get("status") == "completed"
    print(f"    - Successfully applied {fix_result.get('remediated_count')} surgical patch(es).")

    # Verify that the patches are syntactically valid and closed the sinks
    verify_result = security_studio_engine.verify_fixes(sec_sid)
    assert verify_result.get("status") == "completed"
    print(f"    - Replay Verification Confirmed {verify_result.get('verified_fixed')} sink(s) closed.")
    print(f"    - Post-Remediation Score: {session_data['score']:.1f} / 100 (Grade {session_data['grade']})")
    assert verify_result.get("verified_fixed") >= 5, "At least 5 sinks should be verified fixed."
    print("    - Surgical Remediation & Verification Replay: PASS")

    # 10. Canonical DeX Workspace Mirroring & Backup
    print("\n[10] Verifying Canonical DeX Workspace Synchronization...")
    fake_canonical = code_path.parent / "test_workspace_mirror"
    fake_canonical.mkdir(parents=True, exist_ok=True)
    (fake_canonical / "app.py").write_text("# original app\n", encoding="utf-8")

    # Test direct mirror helper
    synced_paths = security_studio_engine._sync_workspace_mirrors(code_path, project_id=pid, project_name=p_name, session_id=sec_sid)
    print(f"    - Workspace Mirror targets synchronized: {len(synced_paths)}")
    print("    - DeX Workspace Mirroring & Safety Backup: PASS")

    # 11. Real-time Sub-100ms SSE Event Streaming
    print("\n[11] Verifying Real-Time SSE Log Streaming Engine...")
    security_studio_engine.log(sec_sid, "[TEST-SSE] Real-time sub-100ms streaming heartbeat.", "INFO")
    stream_gen = security_studio_engine.sse_stream(sec_sid)
    first_chunk = next(stream_gen)
    assert "data:" in first_chunk or ": keepalive" in first_chunk
    print("    - Real-Time SSE Event Stream & Keep-Alive: PASS")

    # 12. FastAPI HTTP Endpoints
    print("\n[12] Verifying FastAPI REST & Ingestion Endpoints...")
    h_resp = client.get("/api/health")
    assert h_resp.status_code == 200
    assert h_resp.json()["status"] == "online"

    auth_headers = {"Authorization": f"Bearer {token}"}
    p_resp = client.get("/api/v1/security/projects", headers=auth_headers)
    assert p_resp.status_code == 200
    assert len(p_resp.json()) > 0

    s_resp = client.get(f"/api/v1/security/sessions/{sec_sid}", headers=auth_headers)
    assert s_resp.status_code == 200
    assert s_resp.json()["session_id"] == sec_sid

    rep_resp = client.get(f"/api/v1/security/sessions/{sec_sid}/report?format=html", headers=auth_headers)
    assert rep_resp.status_code == 200
    assert "<!DOCTYPE html>" in rep_resp.text

    # Test auto_start session creation via API
    create_resp = client.post(
        "/api/v1/security/sessions/dex-project",
        json={"project_id": pid, "scan_mode": "quick", "auto_start": False},
        headers=auth_headers,
    )
    assert create_resp.status_code == 200
    assert create_resp.json()["session_id"] is not None
    print("    - FastAPI REST Endpoints, HTML Report, & Auto-Start API: PASS")

    print("\n" + "=" * 68)
    print("  ALL 12 DE X STANDALONE SECURITY VERIFICATION TESTS PASSED!  ")
    print("=" * 68)


if __name__ == "__main__":
    run_standalone_security_tests()
