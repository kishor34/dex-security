import React, { useState } from 'react';
import {
  CheckCircle2,
  ShieldCheck,
  Sparkles,
  ArrowRight,
  Cpu,
  Building2,
  Lock,
  Layers,
  GitBranch,
  Terminal,
} from 'lucide-react';

interface AppSecCoverageSectionsProps {
  onStartFree: () => void;
  onBookDemo: () => void;
}

type CoverageTab = 'compare' | 'capabilities' | 'industries' | 'research';

const COMPARISON_ROWS = [
  {
    feature: 'AST Surgical Auto-Fix + Syntax Validation + Atomic Rollback',
    dex: 'Included (CWE-89, CWE-78, CWE-502, CWE-798 & contextual AI)',
    conventional: 'AutoFix PRs (limited rollback & suite replay)',
    legacy: 'Manual Jira tickets or generic advisory snippets',
  },
  {
    feature: 'Whitebox AST + Live DAST + PoC Exploit Replay Verification',
    dex: 'Unified loop with reproducible cURL PoCs & Quality Gate flip',
    conventional: 'Separate scan & pentest modules',
    legacy: 'Disconnected SAST & DAST point tools',
  },
  {
    feature: 'Flexible Target Ingestion (DeX Builds, ZIP Archives, GitHub)',
    dex: 'All 3 native with zip-bomb & path-traversal guards',
    conventional: 'Git / cloud connectors only',
    legacy: 'Complex CI plugin maintenance per repo',
  },
  {
    feature: 'FSD-Linked Executable Test Suites (pytest & Node.js)',
    dex: 'Auto-generated runnable security suites & test plans',
    conventional: 'Not generated',
    legacy: 'Manual QA security scripting',
  },
  {
    feature: 'Executive Attestation (PDF, DOCX, HTML, OASIS SARIF v2.1.0)',
    dex: 'One-click Grade A+–F certificates + OWASP Top 10 Matrix',
    conventional: 'Compliance dashboards & PDF summaries',
    legacy: 'Manual CSV/PDF assembly across 4+ vendors',
  },
  {
    feature: 'DeX Cloud (CSPM, AWS/EKS Reachability, IaC & DSPM)',
    dex: 'Live ingress-to-EKS/Lambda/RDS attack paths + IaC + Containers',
    conventional: 'Basic CSPM, VMs, Containers & DSPM',
    legacy: 'Separate standalone cloud scanner',
  },
  {
    feature: 'DeX AI (OWASP LLM Top 10, AI Code Guard & Shadow AI)',
    dex: 'Multi-agent LLM red-teaming + Copilot/Cursor PR checks + ISO 42001',
    conventional: 'Basic AI SAST & prompt checks',
    legacy: 'No unified LLM & agentic tool-call security',
  },
  {
    feature: 'Endpoint, IDE & Supply-Chain Malware Blocking',
    dex: 'DeX Endpoint & Package Guard + IDE Diagnostics',
    conventional: 'Basic package & device blocking',
    legacy: 'Requires separate endpoint or EDR add-on',
  },
];

const REPLACED_TOOL_CATEGORIES = [
  'Legacy SAST Scanners',
  'Noisy SCA Tools',
  'Standalone CSPM',
  'Manual DAST Vendors',
  'Container Scanners',
  'Kubernetes Auditors',
  'Secret Scanners',
  'Package Firewalls',
  'API Fuzzers',
  'IaC Linters',
  'SBOM Generators',
  'Manual Compliance Tools',
  'Shadow AI Monitors',
  'Offensive Pentest Vendors',
];

const FULL_CAPABILITY_GROUPS = [
  {
    title: 'Code Security (/code)',
    badge: '11 Modules',
    items: [
      { name: 'Dependencies (SCA)', desc: 'Reachability-filtered CVE detection across npm, PyPI, Go, Maven, and Cargo.' },
      { name: 'Code Analysis (SAST & AI SAST)', desc: 'Deep AST taint tracking across Python, JS/TS, React, and Go.' },
      { name: 'Deep PR Review', desc: 'Context-aware pull request security reviews without developer friction.' },
      { name: 'AI Code Quality', desc: 'Catch insecure AI-generated patterns, hallucinations, and weak defaults.' },
      { name: 'Malware Detection', desc: 'Quarantine malicious dependencies and obfuscated install scripts pre-build.' },
      { name: 'Secrets Detection', desc: 'Detect exposed API keys, JWT signing secrets, and credentials with entropy checks.' },
      { name: 'CVE-Free Libraries', desc: 'Recommend hardened drop-in dependency upgrades with zero breaking changes.' },
      { name: 'Licenses & SBOMs', desc: 'Export CycloneDX/SPDX SBOMs and enforce open-source license policies.' },
      { name: 'Outdated Software', desc: 'Flag end-of-life runtimes and unsupported framework versions automatically.' },
      { name: 'Code Coverage', desc: 'Map security test coverage directly against discovered API endpoints.' },
      { name: 'DeX Surgical Auto-Fix', desc: 'One-click AST remediation with syntax checks and PoC verification replay.' },
    ],
  },
  {
    title: 'Cloud & Attack Surface (/cloud)',
    badge: '9 Modules',
    items: [
      { name: 'Cloud Posture (CSPM)', desc: 'Continuous AWS, GCP, and Azure misconfiguration checks.' },
      { name: 'Attack Path Analysis', desc: 'Trace live ingress from internet load balancers to EC2, EKS, and RDS.' },
      { name: 'Virtual Machines', desc: 'Inspect exposed ports, OS CVEs, and SSH bastion reachability.' },
      { name: 'Infrastructure as Code (IaC)', desc: 'Scan Terraform, CloudFormation, and Helm charts pre-deploy.' },
      { name: 'Container & K8s Scanning', desc: 'Audit Docker images, registries, and Kubernetes workload privileges.' },
      { name: 'Hardened Base Images', desc: 'Eliminate base-layer noise with minimal hardened container images.' },
      { name: 'Data Exposure (DSPM)', desc: 'Discover public buckets, unencrypted datastores, and PHI/PII risk.' },
      { name: 'Discovered API Route Catalog', desc: 'Inventory every HTTP route, auth boundary, and fuzzing parameter.' },
      { name: 'Runtime Sensors', desc: 'Correlate live runtime telemetry with static code and cloud context.' },
    ],
  },
  {
    title: 'Autonomous Pentesting (/attack)',
    badge: '8 Modules',
    items: [
      { name: 'AI Web App & API Pentesting', desc: '128 parallel offensive agents probing BOLA/IDOR, SQLi, XSS, and SSRF.' },
      { name: 'Network Pentesting', desc: 'Automated external & internal port, TLS, and service verification.' },
      { name: 'Mobile API Pentesting', desc: 'Validate mobile backend endpoints, token handling, and rate limits.' },
      { name: 'DeX Runner (On-Premise)', desc: 'Execute sandboxed pentests inside private VPCs or air-gapped networks.' },
      { name: 'Dynamic Testing (DAST)', desc: 'Live authenticated HTTP probing with reproducible cURL PoCs.' },
      { name: 'Attack Surface Management (ASM)', desc: 'Continuous discovery of shadow subdomains and exposed services.' },
      { name: 'Executable Test Suites', desc: 'Auto-generate runnable Python pytest & Node.js security verification suites.' },
      { name: 'PoC Replay Verification', desc: 'Confirm every remediation closes the sink before passing Quality Gates.' },
    ],
  },
  {
    title: 'DeX AI Security (/ai)',
    badge: '7 Modules',
    items: [
      { name: 'AI Code Scan (Copilot / Cursor)', desc: 'Detect injection sinks, secret leaks, and hallucinated packages in AI PRs.' },
      { name: 'OWASP LLM Top 10 Pentesting', desc: 'Autonomous red-teaming for LLM01–LLM10 prompt leaks & tool misuse.' },
      { name: 'Indirect Prompt Injection Shield', desc: 'Test RAG documents, PDFs, and web inputs for hidden agent hijack payloads.' },
      { name: 'Tool-Call RBAC & SSRF Guard', desc: 'Verify role authorization on AI function calls and block IMDSv1 SSRF.' },
      { name: 'Shadow AI & MCP Governance', desc: 'Inventory unapproved LLM APIs, browser extensions, and IDE AI plugins.' },
      { name: 'DeX AI Arena Benchmarks', desc: 'Evaluate autonomous exploit detection and AST surgical patch accuracy.' },
      { name: 'ISO 42001 AI Compliance', desc: 'Automated AI management governance evidence and audit attestation.' },
    ],
  },
  {
    title: 'Protect & Governance (/protect)',
    badge: '5 Modules',
    items: [
      { name: 'Device & Endpoint Protection', desc: 'Protect macOS, Windows, and Linux developer machines from rogue installs.' },
      { name: 'In-App Runtime Firewall', desc: 'Block SQL injection, path traversal, and SSRF payloads in live traffic.' },
      { name: 'Bot & Abuse Protection', desc: 'Stop credential stuffing, scraping, and automated API abuse.' },
      { name: 'AI Governance & Shadow AI', desc: 'Monitor and govern unapproved AI tools, MCPs, and IDE plugins.' },
      { name: 'OWASP Top 10 & SARIF Attestation', desc: 'A01–A10 compliance matrix with PDF, Word, HTML, and SARIF v2.1.0 exports.' },
    ],
  },
];

const INDUSTRIES = [
  { name: 'Startups', desc: 'Ship SOC 2-ready code from day one with zero dedicated AppSec headcount.' },
  { name: 'Enterprise', desc: 'Govern hundreds of repositories, org tiers, and quality gates from one studio.' },
  { name: 'FinTech & Banking', desc: 'Eliminate payment gateway SQLi, secret leaks, and authorization bypasses.' },
  { name: 'HealthTech & MedTech', desc: 'Protect HIPAA PHI endpoints, HL7/FHIR APIs, and clinical portals.' },
  { name: 'Government & Public Sector', desc: 'FedRAMP, NIST, and on-premise air-gapped verification workflows.' },
  { name: 'PE & Group Companies', desc: 'Unified multi-portfolio visibility across M&A codebases and ZIP audits.' },
];

const COMPLIANCE_FRAMEWORKS = [
  { name: 'SOC 2 Type II', status: 'Automated Evidence & Gate Checks' },
  { name: 'ISO 27001', status: 'Continuous Control Monitoring' },
  { name: 'ISO 42001 (AI)', status: 'LLM & AI Governance Attestation' },
  { name: 'FedRAMP Ready', status: 'FIPS & On-Premise Runner Support' },
  { name: 'OWASP Top 10 (2021)', status: 'Live A01–A10 Compliance Gauge' },
  { name: 'OWASP ASVS', status: 'Strict Verification Mode' },
  { name: 'HIPAA & MedTech', status: 'PHI Route & Encryption Audits' },
  { name: 'NIS2 & OASIS SARIF v2.1.0', status: 'Standardized Audit Artifacts' },
];

const OPEN_ENGINES = [
  {
    name: 'DeX AST Surgical Engine',
    tag: 'Static + AI',
    desc: 'Deterministic root-cause fixers with AST syntax validation and automatic rollback.',
  },
  {
    name: 'DeX Runtime Firewall',
    tag: 'Protection',
    desc: 'In-process runtime shielding against SQLi, command injection, and SSRF.',
  },
  {
    name: 'DeX Supply-Chain Guard',
    tag: 'Packages & IDEs',
    desc: 'Quarantines typosquatted npm/PyPI packages and malicious browser/IDE plugins.',
  },
  {
    name: 'DeX Threat Intel & Arena',
    tag: 'Research',
    desc: 'Continuous vulnerability database, exploitability benchmarks, and CWE knowledge base.',
  },
];

export const AppSecCoverageSections: React.FC<AppSecCoverageSectionsProps> = ({
  onStartFree,
  onBookDemo,
}) => {
  const [activeTab, setActiveTab] = useState<CoverageTab>('compare');

  return (
    <section
      id="coverage"
      className="bg-[#F8FAFC] py-20 sm:py-28 border-t border-slate-200/80"
    >
      <div className="max-w-[1440px] mx-auto px-4 sm:px-8">
        <div className="flex flex-col lg:flex-row lg:items-end justify-between gap-6 mb-10">
          <div className="max-w-3xl space-y-3">
            <span className="inline-flex items-center gap-1.5 px-3 py-1 rounded-full bg-white border border-blue-200 text-xs font-extrabold uppercase tracking-wider text-[#2563EB]">
              <Sparkles className="w-3.5 h-3.5 text-[#FBBF24]" />
              <span>Complete AppSec Consolidation</span>
            </span>
            <h2 className="text-[2rem] sm:text-[2.75rem] font-extrabold tracking-[-0.03em] leading-[1.1] text-[#0F172A]">
              Why engineering teams replace fragmented scanners &amp; point tools with{' '}
              <span className="text-[#2563EB]">Colakin DeX Security</span>
            </h2>
            <p className="text-[16px] text-[#475569] leading-relaxed">
              Every capability modern AppSec teams expect—plus executable test suites, ZIP/GitHub/DeX
              ingestion, surgical AST auto-fix, and instant SARIF attestation in one unified studio.
            </p>
          </div>

          <div
            className="inline-flex flex-wrap gap-1.5 p-1.5 rounded-2xl bg-white border border-slate-200 shadow-xs"
            role="tablist"
            aria-label="Complete platform coverage"
          >
            {[
              { id: 'compare' as const, label: 'Compare Capabilities' },
              { id: 'capabilities' as const, label: 'All 40 Capabilities' },
              { id: 'industries' as const, label: 'Industries & Compliance' },
              { id: 'research' as const, label: 'Open Engines & Research' },
            ].map((tab) => {
              const active = activeTab === tab.id;
              return (
                <button
                  key={tab.id}
                  type="button"
                  role="tab"
                  aria-selected={active}
                  onClick={() => setActiveTab(tab.id)}
                  className={`px-4 py-2 rounded-xl text-xs sm:text-[13px] font-bold transition-all cursor-pointer ${
                    active
                      ? 'bg-[#2563EB] text-white shadow-sm shadow-blue-500/25'
                      : 'text-[#475569] hover:text-[#0F172A] hover:bg-slate-50'
                  }`}
                >
                  {tab.label}
                </button>
              );
            })}
          </div>
        </div>

        {/* ── Tab 1: Platform Comparison Matrix ───────────────────────────── */}
        {activeTab === 'compare' && (
          <div className="space-y-8 animate-fade-in">
            <div className="rounded-[24px] bg-white border border-slate-200/90 shadow-lg overflow-hidden">
              <div className="overflow-x-auto">
                <table className="w-full text-left border-collapse min-w-[720px]">
                  <thead>
                    <tr className="bg-[#0A1630] text-white text-xs uppercase tracking-wider">
                      <th className="py-4 px-6 font-extrabold">Capability</th>
                      <th className="py-4 px-6 font-extrabold text-[#FBBF24]">
                        Colakin DeX Security
                      </th>
                      <th className="py-4 px-6 font-bold text-blue-200">
                        Conventional AppSec Platforms
                      </th>
                      <th className="py-4 px-6 font-bold text-slate-300">
                        Legacy Point Scanners
                      </th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-200/80 text-[13.5px]">
                    {COMPARISON_ROWS.map((row) => (
                      <tr key={row.feature} className="hover:bg-[#F8FAFC] transition-colors">
                        <td className="py-4 px-6 font-bold text-[#0F172A]">{row.feature}</td>
                        <td className="py-4 px-6 font-semibold text-[#1E40AF] bg-blue-50/50">
                          <span className="inline-flex items-start gap-2">
                            <CheckCircle2 className="w-4 h-4 text-[#10B981] mt-0.5 shrink-0" />
                            <span>{row.dex}</span>
                          </span>
                        </td>
                        <td className="py-4 px-6 text-[#475569]">{row.conventional}</td>
                        <td className="py-4 px-6 text-[#64748B]">{row.legacy}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>

            <div className="rounded-2xl bg-white border border-slate-200/90 p-6 flex flex-col lg:flex-row lg:items-center justify-between gap-4">
              <div className="space-y-1">
                <div className="text-xs font-extrabold uppercase tracking-wider text-[#2563EB]">
                  14+ Standalone Security Tools Replaced
                </div>
                <p className="text-sm font-semibold text-[#334155]">
                  Consolidate code, cloud, pentesting, AI, and endpoint protection in one platform:
                </p>
              </div>
              <div className="flex flex-wrap gap-2">
                {REPLACED_TOOL_CATEGORIES.map((category) => (
                  <span
                    key={category}
                    className="px-3 py-1 rounded-full bg-[#F8FAFC] border border-slate-200 text-xs font-semibold text-[#334155]"
                  >
                    {category}
                  </span>
                ))}
              </div>
            </div>
          </div>
        )}

        {/* ── Tab 2: All 40 Capabilities Grid ─────────────────────────────── */}
        {activeTab === 'capabilities' && (
          <div className="grid grid-cols-1 md:grid-cols-2 gap-6 animate-fade-in">
            {FULL_CAPABILITY_GROUPS.map((group) => (
              <div
                key={group.title}
                className="rounded-2xl bg-white border border-slate-200/90 p-6 sm:p-7 shadow-sm space-y-4"
              >
                <div className="flex items-center justify-between gap-2 border-b border-slate-100 pb-3">
                  <h3 className="text-lg font-extrabold text-[#0F172A] flex items-center gap-2">
                    <Layers className="w-4 h-4 text-[#2563EB]" />
                    <span>{group.title}</span>
                  </h3>
                  <span className="px-2.5 py-0.5 rounded-full bg-blue-50 text-[#2563EB] text-xs font-bold">
                    {group.badge}
                  </span>
                </div>

                <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                  {group.items.map((item) => (
                    <div
                      key={item.name}
                      className="p-3 rounded-xl bg-[#F8FAFC] border border-slate-200/70"
                    >
                      <div className="text-xs font-extrabold text-[#0F172A]">{item.name}</div>
                      <p className="text-[11.5px] text-[#64748B] mt-1 leading-snug">{item.desc}</p>
                    </div>
                  ))}
                </div>
              </div>
            ))}
          </div>
        )}

        {/* ── Tab 3: Industries & Compliance ──────────────────────────────── */}
        {activeTab === 'industries' && (
          <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 animate-fade-in">
            <div className="lg:col-span-7 rounded-2xl bg-white border border-slate-200/90 p-6 sm:p-7 space-y-4">
              <div className="flex items-center gap-2 text-base font-extrabold text-[#0F172A]">
                <Building2 className="w-5 h-5 text-[#2563EB]" />
                <span>Built for High-Velocity &amp; Regulated Industries</span>
              </div>
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3.5">
                {INDUSTRIES.map((ind) => (
                  <div
                    key={ind.name}
                    className="p-4 rounded-xl bg-[#F8FAFC] border border-slate-200/80 space-y-1.5"
                  >
                    <div className="text-sm font-extrabold text-[#0F172A]">{ind.name}</div>
                    <p className="text-xs text-[#475569] leading-relaxed">{ind.desc}</p>
                  </div>
                ))}
              </div>
            </div>

            <div className="lg:col-span-5 rounded-2xl bg-gradient-to-br from-[#0A1630] to-[#0E2152] text-white p-6 sm:p-7 space-y-4">
              <div className="flex items-center gap-2 text-base font-extrabold">
                <Lock className="w-5 h-5 text-[#FBBF24]" />
                <span>Continuous Compliance &amp; Attestation</span>
              </div>
              <div className="space-y-2.5">
                {COMPLIANCE_FRAMEWORKS.map((fw) => (
                  <div
                    key={fw.name}
                    className="flex items-center justify-between gap-2 px-3.5 py-2.5 rounded-xl bg-white/8 border border-white/15 text-xs"
                  >
                    <span className="font-bold text-white flex items-center gap-2">
                      <ShieldCheck className="w-3.5 h-3.5 text-[#34D399]" />
                      {fw.name}
                    </span>
                    <span className="text-blue-200 text-[11px]">{fw.status}</span>
                  </div>
                ))}
              </div>
            </div>
          </div>
        )}

        {/* ── Tab 4: Open Engines & Security Research ─────────────────────── */}
        {activeTab === 'research' && (
          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-5 animate-fade-in">
            {OPEN_ENGINES.map((engine) => (
              <div
                key={engine.name}
                className="rounded-2xl bg-white border border-slate-200/90 p-6 shadow-xs flex flex-col justify-between gap-4"
              >
                <div className="space-y-3">
                  <div className="flex items-center justify-between">
                    <span className="w-9 h-9 rounded-xl bg-blue-50 text-[#2563EB] flex items-center justify-center">
                      {engine.tag === 'Protection' ? (
                        <ShieldCheck className="w-4 h-4" />
                      ) : engine.tag === 'Research' ? (
                        <Terminal className="w-4 h-4" />
                      ) : (
                        <Cpu className="w-4 h-4" />
                      )}
                    </span>
                    <span className="px-2.5 py-0.5 rounded-full bg-amber-50 border border-amber-200 text-amber-800 text-[10.5px] font-bold">
                      {engine.tag}
                    </span>
                  </div>
                  <h3 className="text-base font-extrabold text-[#0F172A]">{engine.name}</h3>
                  <p className="text-xs text-[#475569] leading-relaxed">{engine.desc}</p>
                </div>

                <button
                  type="button"
                  onClick={onStartFree}
                  className="inline-flex items-center gap-1.5 text-xs font-bold text-[#2563EB] hover:text-[#1E40AF] cursor-pointer"
                >
                  <GitBranch className="w-3.5 h-3.5" />
                  <span>Try in Security Studio</span>
                  <ArrowRight className="w-3.5 h-3.5" />
                </button>
              </div>
            ))}
          </div>
        )}

        <div className="mt-10 flex flex-wrap items-center justify-center gap-4">
          <button
            type="button"
            onClick={onStartFree}
            className="dex-pill-btn-primary text-white text-sm font-bold px-6 py-3 rounded-full inline-flex items-center gap-2 cursor-pointer"
          >
            <span>Start Free Consolidation Audit</span>
            <ArrowRight className="w-4 h-4" />
          </button>
          <button
            type="button"
            onClick={onBookDemo}
            className="px-6 py-3 rounded-full text-sm font-semibold text-[#0F172A] bg-white border border-slate-300 hover:border-[#2563EB]/50 cursor-pointer"
          >
            Request Custom Architecture Comparison
          </button>
        </div>
      </div>
    </section>
  );
};
