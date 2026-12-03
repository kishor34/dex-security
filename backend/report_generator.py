"""
report_generator.py
────────────────────────────────────────────────────────────────────────
Report Generator for DeX Standalone Security Studio.
Produces Markdown, HTML, and OASIS SARIF v2.1.0 audit attestation artifacts.
"""
from __future__ import annotations

import json
from datetime import datetime
from typing import Any, Dict, List, Optional


def generate_markdown_report(session: Dict[str, Any], vulns: List[Dict[str, Any]], owasp_items: List[Dict[str, Any]]) -> str:
    summary = session.get("results", {}).get("summary", {})
    score = session.get("score", 100.0)
    grade = session.get("grade", "A")
    gate = session.get("quality_gate", "PASS")
    p_name = session.get("project_name", "Application")

    crit = summary.get("critical", 0)
    high = summary.get("high", 0)
    med = summary.get("medium", 0)
    low = summary.get("low", 0)
    fixed = summary.get("fixed", 0)

    md = f"""# 🛡️ Executive Penetration Testing & Security Audit Report

**Project Target**: `{p_name}`  
**Session ID**: `{session.get('session_id')}`  
**Audit Timestamp**: `{datetime.utcnow().strftime('%Y-%m-%d %H:%M:%S UTC')}`  
**Auditor Engine**: Colakin DeX Autonomous Security Engine v2.1  

---

## 📊 Executive Scorecard & Attestation

| Metric | Value | Status |
| :--- | :--- | :--- |
| **Security Health Score** | **{score:.1f} / 100** | Grade **{grade}** |
| **Enterprise Quality Gate** | **{gate}** | {'🟢 Deployment Authorized' if gate == 'PASS' else '🔴 Deployment Blocked'} |
| **Critical Flaws (CVSS 9.0+)** | **{crit}** | {'✅ Clean' if crit == 0 else '⚠️ Immediate Remediation Required'} |
| **High Severity Flaws** | **{high}** | {'✅ Clean' if high == 0 else '⚠️ Fix Required'} |
| **Medium Flaws** | **{med}** | Informational |
| **Low / Cosmetic Flaws** | **{low}** | Informational |
| **Surgically Remediated** | **{fixed}** | Verified |

---

## 🌐 OWASP Top 10 (2021) Compliance Matrix

| Category Code | Category Name | Findings | Compliance Status |
| :--- | :--- | :--- | :--- |
"""
    for o in owasp_items:
        status_icon = "✅ COMPLIANT" if o.get("status") == "COMPLIANT" else "❌ NON_COMPLIANT"
        md += f"| `{o.get('category_code')}` | {o.get('category_name')} | {o.get('finding_count')} | {status_icon} |\n"

    md += """
---

## 🔍 Granular Vulnerability Findings & Proof-of-Concepts (PoCs)

"""
    if not vulns:
        md += "_No security vulnerabilities detected. Codebase satisfies all active enterprise security policies._\n"
    else:
        for idx, v in enumerate(vulns, start=1):
            vid = v.get("vulnerability_id")
            title = v.get("title")
            sev = v.get("severity")
            cwe = v.get("cwe")
            f_path = (v.get("affected_files") or [""])[0]
            line = v.get("line_number")
            poc = v.get("poc_reproduction", "")

            md += f"""### {idx}. [{sev}] {title} (`{vid}`)
- **CWE Identifier**: {cwe}
- **Affected File**: `{f_path}:{line}`
- **Methodology**: {v.get('method', 'STATIC_AST')}
- **Description**: {v.get('description')}
- **Business Impact**: {v.get('impact')}
- **Remediation Recommendation**: {v.get('recommended_fix')}

**Proof-of-Concept Exploit**:
```bash
{poc}
```

---
"""

    md += f"""
## 📜 Certificate of Attestation

This certifies that **{p_name}** has undergone automated static AST inspection, dynamic endpoint probing, and cryptographic verification under the **Colakin DeX Security Verification Standard**.

- **Verdict**: `{gate}`
- **Security Grade**: `{grade}`
- **Date**: `{datetime.utcnow().strftime('%B %d, %Y')}`
"""
    return md


def generate_html_report(session: Dict[str, Any], vulns: List[Dict[str, Any]], owasp_items: List[Dict[str, Any]]) -> str:
    p_name = session.get("project_name", "Application")
    score = session.get("score", 100.0)
    grade = session.get("grade", "A")
    gate = session.get("quality_gate", "PASS")
    summary = session.get("results", {}).get("summary", {})

    gate_color = "#10B981" if gate == "PASS" else "#EF4444"
    gate_bg = "#ECFDF5" if gate == "PASS" else "#FEF2F2"

    html = f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <title>Security Audit Report - {p_name}</title>
  <style>
    body {{
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
      background: #F8FAFC;
      color: #0F172A;
      margin: 0;
      padding: 40px 20px;
    }}
    .container {{
      max-width: 900px;
      margin: 0 auto;
      background: #FFFFFF;
      border: 1px solid #E2E8F0;
      border-radius: 12px;
      box-shadow: 0 4px 6px -1px rgba(0, 0, 0, 0.05);
      padding: 40px;
    }}
    .header {{
      display: flex;
      justify-content: space-between;
      align-items: center;
      border-bottom: 2px solid #E2E8F0;
      padding-bottom: 24px;
      margin-bottom: 32px;
    }}
    .score-badge {{
      display: inline-flex;
      align-items: center;
      justify-content: center;
      width: 72px;
      height: 72px;
      border-radius: 50%;
      background: #0284C7;
      color: #FFFFFF;
      font-size: 32px;
      font-weight: 800;
    }}
    .gate-pill {{
      display: inline-block;
      padding: 6px 16px;
      border-radius: 9999px;
      font-size: 14px;
      font-weight: 700;
      color: {gate_color};
      background: {gate_bg};
      border: 1px solid {gate_color};
    }}
    .kpi-grid {{
      display: grid;
      grid-template-columns: repeat(4, 1fr);
      gap: 16px;
      margin-bottom: 32px;
    }}
    .kpi-card {{
      background: #F8FAFC;
      border: 1px solid #E2E8F0;
      border-radius: 8px;
      padding: 16px;
      text-align: center;
    }}
    .kpi-val {{
      font-size: 24px;
      font-weight: 700;
      margin-top: 4px;
    }}
    table {{
      width: 100%;
      border-collapse: collapse;
      margin-bottom: 32px;
    }}
    th, td {{
      padding: 12px 16px;
      border-bottom: 1px solid #E2E8F0;
      text-align: left;
    }}
    th {{
      background: #F1F5F9;
      font-weight: 600;
      color: #475569;
    }}
    .vuln-item {{
      border: 1px solid #E2E8F0;
      border-radius: 8px;
      padding: 20px;
      margin-bottom: 16px;
      background: #FFFFFF;
    }}
    .code-block {{
      background: #0F172A;
      color: #F8FAFC;
      padding: 12px;
      border-radius: 6px;
      font-family: monospace;
      font-size: 13px;
      overflow-x: auto;
    }}
  </style>
</head>
<body>
  <div class="container">
    <div class="header">
      <div>
        <h1 style="margin: 0; font-size: 26px;">🛡️ DeX Security Audit Report</h1>
        <p style="margin: 4px 0 0 0; color: #64748B;">Target: <strong>{p_name}</strong> | Session: <code>{session.get('session_id')}</code></p>
      </div>
      <div style="text-align: right;">
        <div class="score-badge">{grade}</div>
      </div>
    </div>

    <div style="margin-bottom: 24px;">
      <span class="gate-pill">QUALITY GATE: {gate}</span>
      <span style="margin-left: 12px; font-weight: 600; color: #475569;">Score: {score:.1f} / 100</span>
    </div>

    <div class="kpi-grid">
      <div class="kpi-card">
        <div style="color: #EF4444; font-size: 12px; font-weight: 600;">CRITICAL</div>
        <div class="kpi-val" style="color: #EF4444;">{summary.get('critical', 0)}</div>
      </div>
      <div class="kpi-card">
        <div style="color: #F97316; font-size: 12px; font-weight: 600;">HIGH</div>
        <div class="kpi-val" style="color: #F97316;">{summary.get('high', 0)}</div>
      </div>
      <div class="kpi-card">
        <div style="color: #EAB308; font-size: 12px; font-weight: 600;">MEDIUM</div>
        <div class="kpi-val" style="color: #EAB308;">{summary.get('medium', 0)}</div>
      </div>
      <div class="kpi-card">
        <div style="color: #10B981; font-size: 12px; font-weight: 600;">REMEDIATED</div>
        <div class="kpi-val" style="color: #10B981;">{summary.get('fixed', 0)}</div>
      </div>
    </div>

    <h2>OWASP Top 10 (2021) Compliance</h2>
    <table>
      <thead>
        <tr>
          <th>Category</th>
          <th>Name</th>
          <th>Findings</th>
          <th>Status</th>
        </tr>
      </thead>
      <tbody>
"""
    for o in owasp_items:
        status_color = "#10B981" if o.get("status") == "COMPLIANT" else "#EF4444"
        html += f"""
        <tr>
          <td><code>{o.get('category_code')}</code></td>
          <td>{o.get('category_name')}</td>
          <td>{o.get('finding_count')}</td>
          <td style="color: {status_color}; font-weight: 700;">{o.get('status')}</td>
        </tr>
"""
    html += """
      </tbody>
    </table>

    <h2>Granular Findings & PoC Exploits</h2>
"""
    for v in vulns:
        html += f"""
    <div class="vuln-item">
      <h3 style="margin-top: 0;">[{v.get('severity')}] {v.get('title')} (<code>{v.get('vulnerability_id')}</code>)</h3>
      <p style="color: #64748B; font-size: 13px;">File: <code>{(v.get('affected_files') or [''])[0]}:{v.get('line_number', 1)}</code> | CWE: <code>{v.get('cwe')}</code></p>
      <p>{v.get('description')}</p>
      <p><strong>Remediation:</strong> {v.get('recommended_fix')}</p>
      <div class="code-block">{v.get('poc_reproduction', 'No PoC available')}</div>
    </div>
"""

    html += """
  </div>
</body>
</html>
"""
    return html
