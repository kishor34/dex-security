# 🛡️ Colakin DeX Standalone Security Studio

Autonomous, multi-tiered security pentesting, AST vulnerability scanning, and surgical auto-fix platform designed to audit DeX ecosystem projects, uploaded ZIP archives, and cloned GitHub repositories.

Styled with the official **Colakin DeX Pure Light Design System** and powered directly by the **Colakin Security Agent & Gemini Real-Time Engine** with zero manual interventions.

---

## 🔐 DeX App Authentication & Account Management

The studio integrates directly with the main **DeX Database** (`backend/dex_v2_fallback.db` / PostgreSQL `dex_db`) and DeX Core API:

### 1. Sign In (Existing DeX Accounts)
- **Account Verification**: Users sign in with existing DeX credentials verified against the DeX PostgreSQL/SQLite database or upstream DeX Keycloak IAM.
- **Custom Bootstrap Admin**: Optional initial admin access can be configured securely in `.env` using `SECURITY_BOOTSTRAP_ADMIN_EMAIL` and a salted `SECURITY_BOOTSTRAP_ADMIN_BCRYPT` hash. No plaintext passwords or backdoor demo accounts exist.
- **Security Standard**: Plaintext passwords are never stored in code or database; authentication is verified in constant time against salted `bcrypt` hashes.
- **JWT Key**: Tokens are signed with HS256 using `SECRET_KEY` from the server environment.

### 2. Create Account (Registration Flow)
- Users can create new DeX accounts directly inside the Standalone Security Studio.
- Automatically provisions a dedicated **Organization**, assigns the requested workspace tier (Enterprise / Business / Professional), configures project limits, and issues an authenticated session token upon creation.

---

## 📦 Supported Project Ingestion Mechanisms

The studio provides whole-project security assurance across 3 ingestion paths:

1. **DeX App Projects (Build-Completed Gating)**:
   - Directly browses projects created in the primary DeX application.
   - **Strict Build-Completed Gating**: Only projects with completed builds (verified wireframe artifacts in `projects_docs/<id>/wireframe-output`, completed generation jobs, active Vercel deployments, or disk workspaces) can be tested. Incomplete or draft projects are visually locked in the UI and strictly rejected with HTTP 400 at the API level.
2. **Uploaded ZIP Archives**:
   - Upload any ZIP archive containing frontend, backend, or fullstack source code. Unpacked securely with path-traversal guards and zip-bomb limits.
3. **GitHub Repositories**:
   - Clones any public or authenticated GitHub repository shallowly (`depth=1`) for immediate automated security pentesting.

---

## 🌟 7-Subtab Comprehensive Security Workspace

Modeled directly after the enterprise **Colakin DeX** security engineering workflow:

1. **Executive Scorecard**:
   - Security Score (0–100) & Grade Badge (`A+`, `A`, `B`, `C`, `D`, `F`).
   - Enterprise Quality Gate (`PASS` / `FAIL`).
   - Vulnerability Tally (Critical, High, Medium, Low/Info).
   - Remediated Defect Count & Fix Rate %.
   - Mean Scan Latency & Total Endpoints Audited.
2. **Subtab 1 — `specs` (Test Specs & Executable Suites)**:
   - Formal FSD-linked security test specifications with P0/P1/P2 priorities and CWE mappings.
   - Generated runnable Python `pytest` backend security test suite (`security_test_suite_{run_id}.py`).
   - Generated runnable Node.js frontend security test suite (`security_test_suite_frontend_{run_id}.js`).
   - Formal Security Test Plan markdown document (`security_test_plan_{run_id}.md`).
3. **Subtab 2 — `pentest` (Vulnerability Pentest Engine)**:
   - Multi-tier vulnerability scanning: AST SAST analysis for 15+ CWEs, live DAST endpoint probing, and Strix dynamic pentest skills.
   - Granular vulnerability inspector with CVSS score, severity badges, CWE tags, affected file/line previews, and working Proof-of-Concept (`curl` command + payload).
4. **Subtab 3 — `audit` (Executive Attestation & Quality Gate)**:
   - Executive penetration testing audit report, compliance verdict, and letter grade certificate.
   - One-click downloads for Markdown (`.md`), standalone HTML reports, and standardized OASIS SARIF v2.1.0 documents.
5. **Subtab 4 — `remediate` (Surgical Auto-Fix & Replay)**:
   - Framework-native deterministic root-cause fixers + AI contextual patching.
   - Immediate AST syntax validation prior to committing any file change with automatic rollback.
   - Interactive unified diff viewer.
   - Diff-scoped fix verification and PoC replay to confirm sink closure and re-evaluate the Quality Gate.
6. **Subtab 5 — `owasp` (OWASP Top 10 Compliance Matrix)**:
   - Comprehensive mapping across OWASP Top 10 (2021) categories (A01: Broken Access Control to A10: SSRF).
   - Compliance percentage gauge and categorized vulnerability status.
7. **Subtab 6 — `surface` (Attack Surface & Route Catalog)**:
   - Complete inventory of discovered API endpoints, HTTP methods, parameter fuzzing targets, authentication requirements, and risk levels.
8. **Subtab 7 — `history` (Pentest Runs & Attestation Timeline)**:
   - Chronological historical audit log with score evolution, remediated defect breakdowns, and one-click run inspection.
9. **Live Collapsible DevOps Terminal**:
   - High-contrast dark drawer with syntax-highlighted log tags (`[SAST]`, `[DAST]`, `[STRIX]`, `[VULN]`, `[FIX]`, `[GATE]`), auto-scroll, copy, clear, and sub-100ms Server-Sent Events (SSE) streaming.

---

## 🚀 Quick Start

### Start Security Studio
Double-click or run:
```bat
start_security_studio.bat
```
or in PowerShell:
```powershell
.\start_security_studio.ps1
```

Access the application:
- **Web Studio**: [http://localhost:5178](http://localhost:5178)
- **API Documentation**: [http://localhost:8027/docs](http://localhost:8027/docs)
- **API Health**: [http://localhost:8027/api/health](http://localhost:8027/api/health)

### Running Verification Tests
Execute the end-to-end verification suite verifying DB, Auth, Ingestion, 4-Stage Security Verification, Auto-Fix, and SARIF exports:
```powershell
cd backend
python test_standalone_security.py
```
"# dex-security" 
"# dex-security" 
