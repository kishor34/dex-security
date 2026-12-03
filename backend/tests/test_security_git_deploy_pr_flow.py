"""
test_security_git_deploy_pr_flow.py
────────────────────────────────────────────────────────────────────────
Verifies Git Branch Isolation, In-Branch Staging & Commit Tracking,
Branch Deployment & Readiness Probes, Executive PR Synthesis,
Squash Merge on 100% PASS, and Asynchronous Job Status Polling in Security Studio.
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

TESTS_DIR = Path(__file__).resolve().parent
BACKEND_DIR = TESTS_DIR.parent
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from github_service import GitHubService, github_service
from security_studio_engine import security_studio_engine
from security_studio_api import app
from fastapi.testclient import TestClient
import auth


@pytest.fixture(scope="module")
def client():
    auth._FAILED_LOGINS.clear()
    auth._REVOKED.clear()
    return TestClient(app)


@pytest.fixture(scope="module")
def admin_token():
    return auth.create_access_token({"email": "admin@dex.com", "role": "Super Admin", "name": "Super Admin"})


@pytest.fixture
def temp_git_repo():
    """Create a temporary initialized git repository on branch main with an initial commit."""
    td = tempfile.mkdtemp(prefix="dex_sec_test_git_")
    repo_path = Path(td)
    try:
        subprocess.run(["git", "init", "-b", "main"], cwd=str(repo_path), check=True, capture_output=True)
        subprocess.run(["git", "config", "user.email", "sec-bot@colakin.com"], cwd=str(repo_path), check=True, capture_output=True)
        subprocess.run(["git", "config", "user.name", "Colakin Security Autonomous Bot"], cwd=str(repo_path), check=True, capture_output=True)

        app_file = repo_path / "app.py"
        app_file.write_text("# Initial application\ndef query():\n    return 'unsecured'\n", encoding="utf-8")
        subprocess.run(["git", "add", "app.py"], cwd=str(repo_path), check=True, capture_output=True)
        subprocess.run(["git", "commit", "-m", "chore: initial commit"], cwd=str(repo_path), check=True, capture_output=True)

        yield repo_path
    finally:
        shutil.rmtree(td, ignore_errors=True)


def test_01_git_branch_isolation_and_commit(temp_git_repo):
    """Verify autonomous branch creation and surgical commit tracking."""
    logs = []
    success, branch = security_studio_engine._create_autofix_branch(
        code_dir=temp_git_repo,
        base_branch="main",
        branch_name="autofix/sec-cwe89-sqli",
        log_fn=logs.append,
    )
    assert success is True
    assert branch == "autofix/sec-cwe89-sqli"

    # Verify current git branch is the isolated branch
    proc = subprocess.run(["git", "branch", "--show-current"], cwd=str(temp_git_repo), check=True, capture_output=True, text=True)
    assert proc.stdout.strip() == "autofix/sec-cwe89-sqli"

    # Modify code and commit to the branch
    app_file = temp_git_repo / "app.py"
    app_file.write_text("# Patched code\ndef query():\n    return 'parameterized'\n", encoding="utf-8")

    commit_sha = security_studio_engine._commit_autofix_branch(
        code_dir=temp_git_repo,
        branch_name=branch,
        commit_message="fix(security): sanitize SQL query in app.py [CWE-89]",
        log_fn=logs.append,
    )
    assert commit_sha != "HEAD"
    assert len(commit_sha) >= 7

    # Verify git log on the isolated branch reflects the commit
    log_proc = subprocess.run(["git", "log", "-1", "--format=%s"], cwd=str(temp_git_repo), check=True, capture_output=True, text=True)
    assert "fix(security): sanitize SQL query" in log_proc.stdout


def test_02_branch_deployment_probing(temp_git_repo):
    """Verify branch deployment probe simulation."""
    logs = []
    res = security_studio_engine._deploy_autofix_branch(
        session_id="test_sess_02",
        s={"app_url": None},
        code_dir=temp_git_repo,
        branch_name="autofix/sec-cwe89-sqli",
        log_fn=logs.append,
    )
    assert isinstance(res, dict)
    assert res.get("deployed") is True
    assert any("[Branch Deploy]" in l for l in logs)


def test_03_executive_pr_content_synthesis():
    """Verify professional PR title and markdown synthesis."""
    pr_dict = security_studio_engine._build_professional_pr_content(
        session_id="test_session_123",
        branch_name="autofix/sec-cwe89-sqli",
        base_branch="main",
        vulnerabilities=[
            {
                "vulnerability_id": "VULN-001",
                "cwe": "CWE-89",
                "title": "SQL Injection in User Search",
                "file": "app.py",
                "severity": "CRITICAL",
                "status": "VERIFIED_FIXED",
            }
        ],
        modified_files=["app.py"],
        diffs=["+ sanitized query"],
        test_results={"score": 100.0, "quality_gate": "PASS"},
        verdict="PASS",
    )

    pr_title = pr_dict["title"]
    pr_body = pr_dict["body"]

    assert "CWE-89" in pr_title or "Security" in pr_title
    assert "VULN-001" in pr_body
    assert "CWE-89" in pr_body
    assert "app.py" in pr_body
    assert "PASS" in pr_body


def test_04_merge_gate_and_guardrail_protection(temp_git_repo):
    """Verify squash-merge executes on 100% PASS and guardrail protects on failure."""
    logs = []
    # 1. Create branch and commit
    security_studio_engine._create_autofix_branch(
        code_dir=temp_git_repo,
        base_branch="main",
        branch_name="autofix/sec-merge-test",
        log_fn=logs.append,
    )
    (temp_git_repo / "app.py").write_text("# Secure\ndef query(): return 'safe'\n", encoding="utf-8")
    security_studio_engine._commit_autofix_branch(
        code_dir=temp_git_repo,
        branch_name="autofix/sec-merge-test",
        commit_message="fix(security): remediate CWE-89",
        log_fn=logs.append,
    )

    pr_payload = {
        "title": "fix: security patch",
        "body": "Verification proof report",
        "branch_name": "autofix/sec-merge-test",
        "base_branch": "main",
    }

    # 2. Case: verification FAILED -> should NOT merge (Guardrail active)
    pr_failed = security_studio_engine._merge_autofix_branch(
        session_id="test_sess_04",
        s={},
        code_dir=temp_git_repo,
        branch_name="autofix/sec-merge-test",
        base_branch="main",
        pr_payload=pr_payload,
        log_fn=logs.append,
        should_merge=False,
    )
    assert pr_failed["merged"] is False
    assert "guardrail active" in pr_failed["reason"].lower()

    # 3. Case: verification PASSED 100% -> should merge to main
    pr_passed = security_studio_engine._merge_autofix_branch(
        session_id="test_sess_04",
        s={},
        code_dir=temp_git_repo,
        branch_name="autofix/sec-merge-test",
        base_branch="main",
        pr_payload=pr_payload,
        log_fn=logs.append,
        should_merge=True,
    )
    assert pr_passed["merged"] is True
    assert pr_passed["merge_commit_sha"] is not None

    # Verify main branch now has the merged content
    proc = subprocess.run(["git", "branch", "--show-current"], cwd=str(temp_git_repo), check=True, capture_output=True, text=True)
    assert proc.stdout.strip() == "main"
    assert (temp_git_repo / "app.py").read_text(encoding="utf-8") == "# Secure\ndef query(): return 'safe'\n"


def test_05_github_service_credential_sanitization():
    """Verify token sanitization in git and API output."""
    raw = "fatal: repository 'https://ghp_abc1234567890SecretToken@github.com/org/repo.git' not found"
    sanitized = github_service.sanitize_git_output(raw)
    assert "ghp_abc1234567890SecretToken" not in sanitized
    assert "***" in sanitized


def test_06_async_autofix_job_state_tracking():
    """Verify in-memory autofix job state management and line polling."""
    job_id = "test_job_456"
    session_id = "test_sess_06"

    # Register initial job
    with security_studio_engine._autofix_lock:
        security_studio_engine._autofix_jobs[job_id] = {
            "job_id": job_id,
            "session_id": session_id,
            "mode": "single",
            "status": "running",
            "phase": 1,
            "phase_label": "Branch Isolation",
            "logs": ["Line 1", "Line 2", "Line 3"],
            "remediated_count": 0,
            "total_defects": 1,
        }

    job = security_studio_engine.get_autofix_job(session_id, job_id)
    assert job is not None
    assert job["status"] == "running"
    assert job["phase"] == 1
    assert len(job["logs"]) == 3

    # Add more logs and complete
    security_studio_engine._update_autofix_job_state(
        session_id=session_id,
        status="completed",
        phase=6,
        phase_label="PR & Merge",
        remediated_count=1,
    )

    job_done = security_studio_engine.get_autofix_job(session_id, job_id)
    assert job_done["status"] == "completed"
    assert job_done["phase"] == 6
    assert job_done["remediated_count"] == 1


def _init_sec_mirror_repo(mirror_path: Path, stale_branch: str = "autofix/sec-batch-stale-old") -> None:
    """Initialize a simulated canonical mirror repo left on a stale autofix branch."""
    subprocess.run(["git", "init", "-b", "main"], cwd=str(mirror_path), check=True, capture_output=True)
    subprocess.run(["git", "config", "user.email", "sec-bot@colakin.com"], cwd=str(mirror_path), check=True, capture_output=True)
    subprocess.run(["git", "config", "user.name", "Colakin Security Bot"], cwd=str(mirror_path), check=True, capture_output=True)
    (mirror_path / "app.py").write_text("# Initial application\ndef query():\n    return 'unsecured'\n", encoding="utf-8")
    subprocess.run(["git", "add", "app.py"], cwd=str(mirror_path), check=True, capture_output=True)
    subprocess.run(["git", "commit", "-m", "chore: initial commit"], cwd=str(mirror_path), check=True, capture_output=True)
    subprocess.run(["git", "checkout", "-b", stale_branch], cwd=str(mirror_path), check=True, capture_output=True)


def test_07_multi_batch_per_batch_main_switch_redeploy_and_mirror_cleanliness(temp_git_repo, monkeypatch):
    """Verify Security multi-batch remediation switches & redeploys main after each batch, syncs mirrors cleanly, and ends on clean main."""
    monkeypatch.delenv("SEC_FAST_AUTOFIX", raising=False)
    monkeypatch.setenv("SEC_AUTOFIX_REDEPLOY_LIVE", "0")

    mirror_td = tempfile.mkdtemp(prefix="dex_sec_mirror_git_")
    mirror_dir = Path(mirror_td)
    try:
        _init_sec_mirror_repo(mirror_dir)

        vulns = [
            {
                "vulnerability_id": f"SEC-BATCH-{i:02d}",
                "cwe": "CWE-89",
                "title": f"SQL Injection Sink {i}",
                "file": "app.py",
                "affected_files": ["app.py"],
                "line_number": i,
                "severity": "HIGH",
                "status": "OPEN",
            }
            for i in range(1, 8)  # 7 sinks -> Batch 1 (5) + Batch 2 (2)
        ]

        sess_id = f"test_sec_multibatch_{os.urandom(4).hex()}"
        security_studio_engine.sessions[sess_id] = {
            "session_id": sess_id,
            "project_id": 8888,
            "project_name": "SecMultiBatchTest",
            "source_type": "dex_project",
            "code_dir": str(temp_git_repo),
            "workspace_path": str(mirror_dir),
            "app_url": "http://127.0.0.1:8000",
            "results": {
                "vulnerabilities": vulns,
                "summary": {"critical": 0, "high": 7, "medium": 0, "low": 0, "fixed": 0, "total": 7},
            },
        }

        deployed_sequence = []
        orig_deploy = security_studio_engine._deploy_autofix_branch

        def _track_deploy(session_id, s, code_dir, branch_name, log_fn):
            cur_code = subprocess.run(["git", "branch", "--show-current"], cwd=str(code_dir), capture_output=True, text=True).stdout.strip()
            cur_mirror = subprocess.run(["git", "branch", "--show-current"], cwd=str(mirror_dir), capture_output=True, text=True).stdout.strip()
            deployed_sequence.append((branch_name, cur_code, cur_mirror))
            return orig_deploy(session_id, s, code_dir, branch_name, log_fn)

        branch_parents = []
        orig_create = security_studio_engine._create_autofix_branch

        def _track_create(code_dir, base_branch, branch_name, log_fn, session_id=None, project_id=None):
            ok, br = orig_create(code_dir, base_branch, branch_name, log_fn, session_id=session_id, project_id=project_id)
            main_sha = subprocess.run(["git", "rev-parse", "main"], cwd=str(code_dir), capture_output=True, text=True).stdout.strip()
            parent_sha = subprocess.run(["git", "rev-parse", branch_name], cwd=str(code_dir), capture_output=True, text=True).stdout.strip()
            branch_parents.append((branch_name, main_sha, parent_sha))
            return ok, br

        batch_no = {"n": 0}

        def _fake_sec_remediate(code_dir, vulnerabilities, **kwargs):
            batch_no["n"] += 1
            idx = batch_no["n"]
            (Path(code_dir) / f"sec_patch_{idx}.py").write_text(f"SEC_BATCH = {idx}\n", encoding="utf-8")
            return {"applied": True, "modified_files": [f"sec_patch_{idx}.py"]}

        with patch.object(security_studio_engine, "_deploy_autofix_branch", side_effect=_track_deploy), \
             patch.object(security_studio_engine, "_create_autofix_branch", side_effect=_track_create), \
             patch("security_studio_engine.remediate_vulnerabilities_with_agy", side_effect=_fake_sec_remediate), \
             patch("security_studio_engine.is_agy_installed", return_value=True), \
             patch.object(security_studio_engine, "_reverify_security_after_autofix", return_value=([], 5, 5, 0, 100.0, "PASS")), \
             patch("urllib.request.urlopen", side_effect=Exception("offline")):
            res = security_studio_engine.diagnose_and_autofix_all(sess_id, target_branch="main")

        assert res["status"] == "completed"
        assert res["current_branch"] == "main"
        assert res["deployed_branch"] == "main"
        assert res["deployed"] is True
        assert len(res["prs"]) == 2
        assert all(pr["merged"] is True for pr in res["prs"])

        # Batch 1 & Batch 2 both branched from current main SHA, and main advanced between batches
        assert len(branch_parents) == 2
        assert branch_parents[0][1] == branch_parents[0][2]
        assert branch_parents[1][1] == branch_parents[1][2]
        assert branch_parents[1][1] != branch_parents[0][1]

        assert [d[0] for d in deployed_sequence] == [
            res["prs"][0]["branch_name"],
            "main",
            res["prs"][1]["branch_name"],
            "main",
        ]
        assert deployed_sequence[1][1:] == ("main", "main")
        assert deployed_sequence[3][1:] == ("main", "main")

        for repo in (temp_git_repo, mirror_dir):
            cur = subprocess.run(["git", "branch", "--show-current"], cwd=str(repo), check=True, capture_output=True, text=True).stdout.strip()
            st = subprocess.run(["git", "status", "--porcelain"], cwd=str(repo), check=True, capture_output=True, text=True).stdout.strip()
            assert cur == "main"
            assert st == "", f"Expected clean git working tree in {repo}, got: {st}"
            assert not (repo / "security_fix_manifest.json").exists()
            assert not (repo / ".dex_security_bak").exists()
            assert (repo / "sec_patch_1.py").exists()
            assert (repo / "sec_patch_2.py").exists()
    finally:
        security_studio_engine.sessions.pop(sess_id, None) if "sess_id" in locals() else None
        shutil.rmtree(mirror_td, ignore_errors=True)


def test_08_guardrail_switches_to_main_and_redeploys_before_next_batch(temp_git_repo, monkeypatch):
    """Verify Security batch guardrail switches code_dir and mirrors back to main and redeploys main before Batch 2."""
    monkeypatch.delenv("SEC_FAST_AUTOFIX", raising=False)
    monkeypatch.setenv("SEC_AUTOFIX_REDEPLOY_LIVE", "0")

    mirror_td = tempfile.mkdtemp(prefix="dex_sec_mirror_guard_")
    mirror_dir = Path(mirror_td)
    try:
        _init_sec_mirror_repo(mirror_dir)

        vulns = [
            {
                "vulnerability_id": f"SEC-GRD-{i:02d}",
                "cwe": "CWE-89",
                "title": f"Sink {i}",
                "file": "app.py",
                "affected_files": ["app.py"],
                "line_number": i,
                "severity": "HIGH",
                "status": "OPEN",
            }
            for i in range(1, 8)
        ]

        sess_id = f"test_sec_guard_{os.urandom(4).hex()}"
        security_studio_engine.sessions[sess_id] = {
            "session_id": sess_id,
            "project_id": 8889,
            "project_name": "SecGuardrailTest",
            "source_type": "dex_project",
            "code_dir": str(temp_git_repo),
            "workspace_path": str(mirror_dir),
            "app_url": "http://127.0.0.1:8000",
            "results": {
                "vulnerabilities": vulns,
                "summary": {"critical": 0, "high": 7, "medium": 0, "low": 0, "fixed": 0, "total": 7},
            },
        }

        deployed_branches = []
        orig_deploy = security_studio_engine._deploy_autofix_branch

        def _track_deploy(session_id, s, code_dir, branch_name, log_fn):
            deployed_branches.append(branch_name)
            return orig_deploy(session_id, s, code_dir, branch_name, log_fn)

        call_no = {"n": 0}

        def _fake_sec_remediate(code_dir, vulnerabilities, **kwargs):
            call_no["n"] += 1
            if call_no["n"] == 1:
                (Path(code_dir) / "sec_unmerged_1.py").write_text("UNMERGED = True\n", encoding="utf-8")
                return {"applied": True, "modified_files": ["sec_unmerged_1.py"]}
            if call_no["n"] == 2:
                return {"applied": False, "modified_files": []}
            assert not (Path(code_dir) / "sec_unmerged_1.py").exists()
            (Path(code_dir) / "sec_merged_2.py").write_text("MERGED = True\n", encoding="utf-8")
            return {"applied": True, "modified_files": ["sec_merged_2.py"]}

        reverify_calls = {"n": 0}

        def _fake_reverify(*args, **kwargs):
            reverify_calls["n"] += 1
            if reverify_calls["n"] <= 2:
                return [vulns[0]], 5, 4, 1, 80.0, "FAIL"
            return [], 2, 2, 0, 100.0, "PASS"

        with patch.object(security_studio_engine, "_deploy_autofix_branch", side_effect=_track_deploy), \
             patch("security_studio_engine.remediate_vulnerabilities_with_agy", side_effect=_fake_sec_remediate), \
             patch("security_studio_engine.is_agy_installed", return_value=True), \
             patch.object(security_studio_engine, "_reverify_security_after_autofix", side_effect=_fake_reverify), \
             patch("urllib.request.urlopen", side_effect=Exception("offline")):
            res = security_studio_engine.diagnose_and_autofix_all(sess_id, target_branch="main")

        assert res["prs"][0]["merged"] is False
        assert res["prs"][1]["merged"] is True
        assert res["current_branch"] == "main"
        assert res["deployed_branch"] == "main"
        assert deployed_branches[-1] == "main"
        assert "main" in deployed_branches[:-1]

        for repo in (temp_git_repo, mirror_dir):
            cur = subprocess.run(["git", "branch", "--show-current"], cwd=str(repo), check=True, capture_output=True, text=True).stdout.strip()
            st = subprocess.run(["git", "status", "--porcelain"], cwd=str(repo), check=True, capture_output=True, text=True).stdout.strip()
            assert cur == "main"
            assert st == ""
            assert not (repo / "sec_unmerged_1.py").exists()
            assert (repo / "sec_merged_2.py").exists()
    finally:
        security_studio_engine.sessions.pop(sess_id, None) if "sess_id" in locals() else None
        shutil.rmtree(mirror_td, ignore_errors=True)

