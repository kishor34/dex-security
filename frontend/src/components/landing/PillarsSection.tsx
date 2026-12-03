import React, { useState } from 'react';
import { ArrowRight, Code2, Cloud, Crosshair, ShieldCheck, Layers, Sparkles, Bot } from 'lucide-react';
import { PILLAR_CARDS, type PillarCardData } from './landingData';
import { AnimatedDexScreen } from './AnimatedDexScreens';

interface PillarsSectionProps {
  onStartFree: () => void;
  onBookDemo: () => void;
  onExpandRaw: (src: string, title: string) => void;
}

const PILLAR_BADGE_ICONS: Record<PillarCardData['id'], React.ReactNode> = {
  code: <Code2 className="w-4 h-4 text-[#2563EB]" />,
  cloud: <Cloud className="w-4 h-4 text-[#2563EB]" />,
  attack: <Crosshair className="w-4 h-4 text-[#2563EB]" />,
  ai: <Bot className="w-4 h-4 text-[#2563EB]" />,
  protect: <ShieldCheck className="w-4 h-4 text-[#2563EB]" />,
};

const CAPABILITY_DETAILS: Record<string, string> = {
  'AST Surgical Auto-Fix': 'Rewrites vulnerable AST nodes with syntax verification and atomic rollback.',
  'CWE-89 SQLi Guard': 'Converts concatenated SQL strings into parameterized SQLAlchemy / ORM bindings.',
  'CWE-78 Command Guard': 'Enforces shell=False and shlex.split tokenization across subprocess calls.',
  'Secrets Detection': 'Detects hardcoded JWT keys, tokens, and credentials and extracts them to env vars.',
  'Syntax Verification': 'Validates parsed AST before writing any patch to disk.',
  'Atomic Rollback': 'Snapshots pre-fix files and restores cleanly if any check fails.',
  'Deep PR Review': 'Reviews pull requests with full application context and zero noisy false positives.',
  'Reachable SCA': 'Filters dependency CVEs down to actually imported and reachable call sites.',
  'SBOM Generation': 'Generates audit-ready dependency inventories across builds and containers.',
  'Clean Dependencies': 'Recommends CVE-free package upgrades and blocks typosquatted libraries.',
  'Quality Gate Policies': 'Enforces Grade A–F PASS/FAIL policies before deployment.',
  'Attack Surface Catalog': 'Catalogs all discovered HTTP methods, routes, and fuzzing entrypoints.',
  'Cloud Posture (CSPM)': 'Continuously monitors AWS, GCP, and Azure posture and IAM blast radius.',
  'API Route Discovery': 'Extracts backend and frontend endpoints directly from source and live probes.',
  'Infrastructure as Code': 'Finds misconfigurations in Terraform, Kubernetes manifests, and Dockerfiles.',
  'Container Scanning': 'Inspects image layers and runtime packages for reachable exploits.',
  'Data Exposure (DSPM)': 'Locates unencrypted buckets, exposed PHI/PII tables, and public endpoints.',
  'Cloud Attack Paths': 'Connects public internet ingress through load balancers to EC2 and RDS.',
  'AI Pentesting': 'Deploys autonomous whitebox and blackbox exploit agents across your target.',
  'Executable pytest Suites': 'Generates runnable Python pytest suites mapped to security specs.',
  'Node.js Security Suites': 'Generates runnable Node.js frontend security verification suites.',
  'Continuous DAST': 'Probes live endpoints for XSS, BOLA/IDOR, SSRF, and auth bypasses.',
  'OWASP Top 10': 'Maps every finding across OWASP Top 10 (2021) A01–A10 categories.',
  'cURL PoC Replay': 'Replays proof-of-concept exploits after patching to confirm sink closure.',
  'API Fuzzing': 'Fuzzes query parameters, headers, and JSON payloads safely in sandbox.',
  'On-Premise Runner': 'Runs autonomous audits inside private VPCs or air-gapped infrastructure.',
  'OWASP Top 10 Matrix': 'Real-time compliance percentage gauge and category status.',
  'Executive Attestation': 'Issues Grade A+–F certificates and executive penetration testing reports.',
  'PDF / Word / HTML / SARIF': 'One-click exports in PDF, DOCX, standalone HTML, and OASIS SARIF v2.1.0.',
  'Audit History Timeline': 'Tracks score evolution, remediated defects, and historical run logs.',
  'Virtual Machines': 'Audits EC2/VM instances for exposed SSH/HTTP ports and reachable CVEs.',
  'Kubernetes Workloads': 'Inspects EKS clusters, ingress controllers, pods, and RBAC privileges.',
  'Hardened Images': 'Replaces bloated base layers with minimal, zero-CVE hardened container images.',
  'AI Code Scan (Copilot / Cursor)': 'Detects injection sinks, secret leaks, and hallucinated imports in AI-authored code.',
  'OWASP LLM Top 10 Pentesting': 'Tests LLM01–LLM10 prompt injection, system prompt leaks, and excessive agency.',
  'Prompt Injection Guard': 'Blocks indirect prompt injection hidden inside PDFs, emails, and RAG documents.',
  'Tool-Call RBAC & SSRF Shield': 'Enforces strict role authorization on agent tool calls and blocks IMDSv1 SSRF.',
  'Shadow AI Governance': 'Inventories and governs unapproved LLM endpoints, IDE plugins, and MCP servers.',
  'DeX AI Arena Benchmarks': 'Benchmarks autonomous exploit detection and AST surgical patching accuracy.',
  'ISO 42001 Compliance': 'Generates continuous AI management and governance compliance evidence.',
  'Device Protection': 'Secures macOS, Windows, and Linux engineering laptops from malicious plugins.',
  'Runtime Shield': 'Blocks exploit payloads and shadow AI leaks in real time.',
};

export const PillarsSection: React.FC<PillarsSectionProps> = ({
  onStartFree,
  onBookDemo,
  onExpandRaw,
}) => {
  const [rawCapturePreview, setRawCapturePreview] = useState<Record<string, boolean>>({});
  const [selectedCap, setSelectedCap] = useState<Record<string, string>>({});

  const toggleView = (id: string) => {
    setRawCapturePreview((prev) => ({ ...prev, [id]: !prev[id] }));
  };

  const handlePillarCta = (action: PillarCardData['ctaAction']) => {
    if (action === 'demo') {
      onBookDemo();
    } else {
      onStartFree();
    }
  };

  return (
    <section
      id="pillars"
      className="bg-gradient-to-b from-[#F8FAFC] via-[#F1F5F9]/80 to-[#F8FAFC] py-20 sm:py-28 border-t border-slate-200/70"
    >
      <div className="max-w-[1440px] mx-auto px-4 sm:px-8">
        <div className="max-w-3xl mb-14 sm:mb-16 space-y-4">
          <h2 className="text-[2.1rem] sm:text-[3rem] lg:text-[3.4rem] font-extrabold tracking-[-0.03em] leading-[1.08] text-[#0F172A]">
            One unified security plane, from prompt to production.
          </h2>
          <p className="text-[17px] sm:text-[18px] text-[#475569] leading-relaxed">
            Start with the workflow you need most. Every DeX Security module delivers out-of-the-box
            remediation powered by the same application context—no manual pipeline glue required.
          </p>
        </div>

        <div className="space-y-8 sm:space-y-10">
          {PILLAR_CARDS.map((card, idx) => {
            const showRawImage = Boolean(rawCapturePreview[card.id]);
            const reverseOrder = idx % 2 === 1;
            const activeCap = selectedCap[card.id] || card.capabilities[0];

            return (
              <article
                key={card.id}
                id={card.anchorId}
                className="rounded-[26px] bg-white border border-slate-200/90 shadow-[0_12px_40px_-16px_rgba(15,23,42,0.08)] overflow-hidden p-6 sm:p-10 lg:p-12"
              >
                <div className="grid grid-cols-1 lg:grid-cols-12 gap-8 lg:gap-12 items-center">
                  {/* Text & Interactive Capabilities Column */}
                  <div
                    className={`lg:col-span-5 space-y-5 ${
                      reverseOrder ? 'lg:order-2' : 'lg:order-1'
                    }`}
                  >
                    <div className="inline-flex items-center gap-2 px-3 py-1 rounded-full bg-blue-50 border border-blue-200/80 text-xs font-extrabold uppercase tracking-wider text-[#2563EB]">
                      {PILLAR_BADGE_ICONS[card.id]}
                      <span>{card.eyebrow}</span>
                    </div>

                    <h3 className="text-[1.75rem] sm:text-[2.2rem] font-extrabold tracking-[-0.025em] leading-[1.12] text-[#0F172A]">
                      {card.title}
                    </h3>

                    <p className="text-[15.5px] text-[#475569] leading-relaxed">
                      {card.description}
                    </p>

                    {/* Clickable Capability Chips */}
                    <div className="flex flex-wrap gap-2 pt-1">
                      {card.capabilities.map((cap) => {
                        const isSelected = activeCap === cap;
                        return (
                          <button
                            key={cap}
                            type="button"
                            onClick={() =>
                              setSelectedCap((prev) => ({ ...prev, [card.id]: cap }))
                            }
                            className={`px-3 py-1 rounded-full text-[12px] font-semibold border transition-all cursor-pointer ${
                              isSelected
                                ? 'bg-[#2563EB] text-white border-[#2563EB] shadow-xs'
                                : 'bg-[#F8FAFC] text-[#334155] border-slate-200 hover:border-[#2563EB]/40 hover:text-[#2563EB]'
                            }`}
                          >
                            {cap}
                          </button>
                        );
                      })}
                    </div>

                    {/* Interactive Capability Spotlight */}
                    <div className="rounded-xl bg-[#F8FAFC] border border-blue-200/70 px-3.5 py-2.5 text-xs text-[#334155]">
                      <div className="font-bold text-[#1E40AF] flex items-center gap-1.5 mb-0.5">
                        <Sparkles className="w-3.5 h-3.5 text-[#FBBF24]" />
                        <span>{activeCap}</span>
                      </div>
                      <p className="text-[#475569] leading-snug">
                        {CAPABILITY_DETAILS[activeCap] || card.description}
                      </p>
                    </div>

                    <div className="pt-2 flex flex-wrap items-center gap-3">
                      <button
                        type="button"
                        onClick={() => handlePillarCta(card.ctaAction)}
                        className="dex-pill-btn-primary text-white text-[14px] font-bold px-6 py-3 rounded-full inline-flex items-center gap-2 transition-all cursor-pointer"
                      >
                        <span>{card.ctaLabel}</span>
                        <ArrowRight className="w-4 h-4" />
                      </button>

                      <button
                        type="button"
                        onClick={() => toggleView(card.id)}
                        className="px-4 py-2.5 rounded-full text-[13px] font-semibold text-[#334155] bg-[#F8FAFC] border border-slate-200 hover:border-[#2563EB]/40 hover:text-[#2563EB] inline-flex items-center gap-1.5 transition-all cursor-pointer"
                      >
                        <Layers className="w-3.5 h-3.5 text-[#2563EB]" />
                        <span>{showRawImage ? 'Live Animated View' : 'View Studio Capture'}</span>
                      </button>
                    </div>
                  </div>

                  {/* Visual Column: Crisp Live Animated Screen OR Studio Capture */}
                  <div
                    className={`lg:col-span-7 ${
                      reverseOrder ? 'lg:order-1' : 'lg:order-2'
                    }`}
                  >
                    <div className="rounded-2xl overflow-hidden border border-slate-200/90 bg-[#F8FAFC] shadow-lg min-h-[340px]">
                      {showRawImage ? (
                        <img
                          src={card.image}
                          alt={card.alt}
                          loading="lazy"
                          onClick={() => onExpandRaw(card.image, card.alt)}
                          className="w-full h-auto object-contain cursor-zoom-in"
                        />
                      ) : (
                        <AnimatedDexScreen variant={card.id} onExpandRaw={onExpandRaw} />
                      )}
                    </div>
                  </div>
                </div>
              </article>
            );
          })}
        </div>
      </div>
    </section>
  );
};
