export interface ColakinMenuCardItem {
  label: string;
  description: string;
  href: string;
  accent: 'blue' | 'yellow';
}

export interface MegaMenuColumn {
  heading: string;
  items: ColakinMenuCardItem[];
}

export interface IndustryCard {
  title: string;
  bullets: string[];
  cta: string;
  href: string;
}

export const PLATFORM_MEGA_MENU: {
  columns: MegaMenuColumn[];
  featureCard: {
    eyebrow: string;
    title: string;
    description: string;
    bullets: string[];
    primaryCta: string;
    secondaryCta: string;
    primaryHref: string;
    secondaryHref: string;
  };
} = {
  columns: [
    {
      heading: 'CODE & AST SECURITY',
      items: [
        {
          label: 'AST Surgical Auto-Fix',
          description: 'Synthesize deterministic patches with syntax validation and atomic rollback.',
          href: '#pillar-code',
          accent: 'blue',
        },
        {
          label: 'SAST & AI Code Guard',
          description: 'Detect injection sinks, unsafe deserialization, and hardcoded secrets pre-merge.',
          href: '#pillar-code',
          accent: 'yellow',
        },
        {
          label: 'Reachable SCA & SBOM',
          description: 'Filter noisy dependency CVEs down to actually reachable call paths.',
          href: '#pillar-code',
          accent: 'blue',
        },
        {
          label: 'Security Specs & Suites',
          description: 'Auto-generate runnable pytest and Node.js security suites traced to FSDs.',
          href: '#pillar-attack',
          accent: 'yellow',
        },
      ],
    },
    {
      heading: 'DeX CLOUD & SURFACE',
      items: [
        {
          label: 'DeX Cloud (CSPM & Reachability)',
          description: 'Map public ingress through load balancers to EC2, EKS, and RDS.',
          href: '#pillar-cloud',
          accent: 'blue',
        },
        {
          label: 'Attack Surface & API Routes',
          description: 'Catalog exposed APIs, auth boundaries, and fuzzing entrypoints live.',
          href: '#pillar-cloud',
          accent: 'yellow',
        },
        {
          label: 'Container, K8s & IaC Audits',
          description: 'Uncover misconfigurations across Kubernetes workloads and Terraform.',
          href: '#pillar-cloud',
          accent: 'blue',
        },
        {
          label: 'Virtual Machines & DSPM',
          description: 'Audit VM CVEs, SSH ports, IAM roles, and sensitive S3/RDS exposure.',
          href: '#pillar-cloud',
          accent: 'yellow',
        },
      ],
    },
    {
      heading: 'DeX AI, PENTEST & PROTECT',
      items: [
        {
          label: 'DeX AI (OWASP LLM + AI SAST)',
          description: 'Audit Copilot/Cursor code, prompt injection, and Shadow AI tools.',
          href: '#pillar-ai',
          accent: 'blue',
        },
        {
          label: 'Autonomous AI Pentesting',
          description: 'Launch parallel exploit agents with reproducible cURL PoC verification.',
          href: '#pillar-attack',
          accent: 'yellow',
        },
        {
          label: 'OWASP Top 10 & Attestation',
          description: 'A01–A10 compliance scoring and Grade A+ PDF/HTML/SARIF exports.',
          href: '#pillar-protect',
          accent: 'blue',
        },
        {
          label: 'Endpoint & Supply Guard',
          description: 'Block rogue packages, risky IDE plugins, and unapproved AI tools.',
          href: '#pillar-protect',
          accent: 'yellow',
        },
      ],
    },
  ],
  featureCard: {
    eyebrow: 'DeX SECURITY STUDIO',
    title: 'One autonomous plane for everything you secure',
    description: 'Unify AST scanning, live exploit probes, and surgical fixes from prompt to prod.',
    bullets: [
      'AST + DAST exploit verification',
      '1-click surgical PR remediation',
      'OASIS SARIF v2.1.0 & Grade A gates',
    ],
    primaryCta: 'Explore DeX Security',
    secondaryCta: 'See Live Pipeline',
    primaryHref: '#pillars',
    secondaryHref: '#sdlc-pipeline',
  },
};

export const SOLUTIONS_MEGA_MENU: {
  featureCard: {
    eyebrow: string;
    title: string;
    description: string;
    bullets: string[];
    cta: string;
    href: string;
  };
  cards: IndustryCard[];
} = {
  featureCard: {
    eyebrow: 'INDUSTRIES & USE CASES',
    title: 'Start with DeX Solutions',
    description: 'Continuous AppSec tailored for regulated and high-velocity software teams.',
    bullets: [
      'Zero false-positive alert fatigue',
      'Sub-3-minute finding-to-fix loop',
      'Built-in SOC 2 & OWASP evidence',
    ],
    cta: 'View All Use Cases',
    href: '#use-cases',
  },
  cards: [
    {
      title: 'FinTech & Enterprise SaaS',
      bullets: [
        'Stop SQLi, BOLA/IDOR, and payment gateway flaws before release',
        'Enforce Quality Gate PASS/FAIL checks across CI/CD pipelines',
        'Export SARIF v2.1.0 and PDF attestation reports for auditors',
      ],
      cta: 'Explore FinTech Security',
      href: '#testimonials',
    },
    {
      title: 'HealthTech, MedTech & AI Apps',
      bullets: [
        'Protect PHI/PII endpoints, HL7 imports, and LLM tool-call paths',
        'Verify zero regressions with automated PoC exploit replay',
        'Lock down developer workstations against supply-chain malware',
      ],
      cta: 'Explore Compliance Matrix',
      href: '#pillar-protect',
    },
  ],
};

export const DEX_SECURITY_MEGA_MENU: {
  featureCard: {
    eyebrow: string;
    title: string;
    description: string;
    bullets: string[];
    cta: string;
    href: string;
  };
  links: ColakinMenuCardItem[];
} = {
  featureCard: {
    eyebrow: 'DeX SECURITY SUITE',
    title: 'Start with DeX Security',
    description: 'Ingest DeX projects, ZIP archives, or GitHub repos for autonomous security assurance.',
    bullets: [
      '7-subtab Security Studio workspace',
      '29+ autonomous pentest skills',
      'Verified AST fixes with zero regressions',
    ],
    cta: 'Explore Studio Pillars',
    href: '#pillars',
  },
  links: [
    {
      label: 'Target Ingestion',
      description: 'Audit DeX ecosystem builds, uploaded ZIPs, or cloned GitHub repos.',
      href: '#hero-showcase',
      accent: 'blue',
    },
    {
      label: 'Security Specs & Suites',
      description: 'FSD-linked contracts with runnable pytest and Node.js test suites.',
      href: '#pillar-attack',
      accent: 'yellow',
    },
    {
      label: 'Vulnerability Pentest',
      description: 'AST + DAST scanning with CVSS scoring and live cURL PoCs.',
      href: '#pillar-attack',
      accent: 'blue',
    },
    {
      label: 'Surgical Auto-Fix',
      description: 'Framework-native patches with unified diffs and PoC replay.',
      href: '#pillar-code',
      accent: 'yellow',
    },
    {
      label: 'OWASP Top 10 Matrix',
      description: 'Real-time A01–A10 compliance gauge and category breakdown.',
      href: '#pillar-protect',
      accent: 'blue',
    },
    {
      label: 'DeX Cloud (CSPM & Topology)',
      description: 'AWS, GCP, Azure, EKS, Lambda & VPC attack-path reachability.',
      href: '#pillar-cloud',
      accent: 'yellow',
    },
    {
      label: 'DeX AI (LLM Top 10 & AI Guard)',
      description: 'AI code scanning, prompt injection red-teaming & ISO 42001 governance.',
      href: '#pillar-ai',
      accent: 'blue',
    },
    {
      label: 'Executive Attestation',
      description: 'Grade A+–F certificates and one-click PDF, HTML, DOCX, and SARIF exports.',
      href: '#pillar-protect',
      accent: 'yellow',
    },
  ],
};

export interface HeroTab {
  id: 'code' | 'cloud' | 'attack' | 'ai' | 'protect';
  label: string;
  shortLabel: string;
  tagline: string;
  image: string;
  alt: string;
  targetSection: string;
}

export const HERO_TABS: HeroTab[] = [
  {
    id: 'code',
    label: 'DeX /code',
    shortLabel: '/code',
    tagline: 'Surgical AST Auto-Fix resolves SQLi & secrets with unified diffs and zero regressions',
    image: '/assets/dex-ui/dex-ui-autofix-diff-view.jpg',
    alt: 'Colakin DeX Security AGY CLI Autonomous Self-Healing modal showing AST patch diff and verified merge',
    targetSection: '#pillar-code',
  },
  {
    id: 'cloud',
    label: 'DeX /cloud',
    shortLabel: '/cloud',
    tagline: 'DeX Cloud maps AWS, EKS, Lambda, IaC & attack-path reachability in real time',
    image: '/assets/dex-themed/06-reachability-analysis-window.png',
    alt: 'Colakin DeX Cloud Reachability Analysis correlating EKS Cluster, AWS Lambda, EC2, and RDS',
    targetSection: '#pillar-cloud',
  },
  {
    id: 'attack',
    label: 'DeX /attack',
    shortLabel: '/attack',
    tagline: 'Autonomous pentest engine verifies CWE exploit paths with reproducible cURL PoCs',
    image: '/assets/dex-ui/dex-ui-agent-reasoning-exploit-log.jpg',
    alt: 'Colakin DeX Security Vulnerability Pentest showing OS Command Injection PoC and live SSE stream',
    targetSection: '#pillar-attack',
  },
  {
    id: 'ai',
    label: 'DeX /ai',
    shortLabel: '/ai',
    tagline: 'DeX AI audits Copilot/Cursor code, OWASP LLM Top 10 prompt leaks & shadow AI tools',
    image: '/assets/dex-themed/15-pentest-dark-agents-grid.png',
    alt: 'Colakin DeX AI Multi-Agent OWASP LLM Top 10 Swarm testing prompt injection and tool misuse',
    targetSection: '#pillar-ai',
  },
  {
    id: 'protect',
    label: 'DeX /protect',
    shortLabel: '/protect',
    tagline: 'Real-time OWASP Top 10 compliance matrix, endpoint malware blocking & A+ attestation',
    image: '/assets/dex-ui/dex-ui-owasp-compliance.png',
    alt: 'Colakin DeX Security OWASP Top 10 Compliance Matrix across A01 through A10 categories',
    targetSection: '#pillar-protect',
  },
];

export const LOGO_BAR_COMPANIES: { name: string; storyId?: string }[] = [
  { name: 'FinCore', storyId: 'fincore' },
  { name: 'Northstar Pay' },
  { name: 'CloudScale', storyId: 'cloudscale' },
  { name: 'Kestrel Bio' },
  { name: 'Veloce Cloud' },
  { name: 'Helios AI' },
  { name: 'StrataGrid' },
  { name: 'VaultLedger', storyId: 'vaultledger' },
  { name: 'PulseOps' },
  { name: 'Meridian Tech' },
  { name: 'Axis Mobility' },
  { name: 'NordicStack', storyId: 'nordicstack' },
];

export const KEY_METRICS = [
  { value: '99%', label: 'fewer false-positive alerts' },
  { value: '<3min', label: 'from discovery to verified patch' },
  { value: '18h', label: 'reclaimed per engineer / week' },
  { value: '<4min', label: 'to isolate supply-chain malware' },
];

export interface AuraAgentPill {
  id: 'detect' | 'fix' | 'deploy' | 'verify';
  name: string;
  status: string;
  positionClass: string;
  tiltClass: string;
}

export const AURA_AGENTS: AuraAgentPill[] = [
  {
    id: 'detect',
    name: 'Detect-agent',
    status: 'mapping API routes & running AST + whitebox pentest',
    positionClass: 'lg:-translate-x-10 lg:-translate-y-4',
    tiltClass: '-rotate-1',
  },
  {
    id: 'fix',
    name: 'Fix-agent',
    status: 'synthesizing surgical AST patch & opening pull request',
    positionClass: 'lg:translate-x-8 lg:translate-y-2',
    tiltClass: 'rotate-1',
  },
  {
    id: 'deploy',
    name: 'Deploy-agent',
    status: 'promoting validated branch to isolated staging target',
    positionClass: 'lg:-translate-x-6 lg:translate-y-3',
    tiltClass: 'rotate-1',
  },
  {
    id: 'verify',
    name: 'Verify-agent',
    status: 'replaying PoC exploit & confirming Quality Gate PASS',
    positionClass: 'lg:translate-x-10 lg:-translate-y-2',
    tiltClass: '-rotate-1',
  },
];

export interface SdlcStage {
  id: 'detect' | 'fix' | 'deploy' | 'verify';
  label: string;
  totalAgents: number;
  complete: number;
  running: number;
  queued: number;
  headlineStatus: string;
  logs: { agent: string; message: string; time: string; badge?: string }[];
}

export const SDLC_STAGES: SdlcStage[] = [
  {
    id: 'detect',
    label: 'Detect',
    totalAgents: 128,
    complete: 85,
    running: 9,
    queued: 34,
    headlineStatus: 'detect · running whitebox AST audit & live route probes',
    logs: [
      {
        agent: 'detect-agent',
        message: 'parsing PR diff and building tainted call-graph across API routes',
        time: '00:01.4s',
        badge: 'SAST + AST',
      },
      {
        agent: 'detect-agent',
        message: 'tracing unsanitized query parameter into app/routes/payments.py:15',
        time: '00:02.9s',
        badge: 'REACHABLE',
      },
      {
        agent: 'detect-agent',
        message: 'confirming command injection sink via sandboxed PoC probe',
        time: '00:04.1s',
        badge: 'CWE-78',
      },
    ],
  },
  {
    id: 'fix',
    label: 'Fix',
    totalAgents: 128,
    complete: 97,
    running: 12,
    queued: 19,
    headlineStatus: 'fix · generating AST-verified remediation pull request',
    logs: [
      {
        agent: 'fix-agent',
        message: 'inspecting repository sanitization patterns & parameterized ORM helpers',
        time: '00:05.8s',
        badge: 'CONTEXT',
      },
      {
        agent: 'fix-agent',
        message: 'enforcing shell=False with shlex.split and bound SQLAlchemy parameters',
        time: '00:07.2s',
        badge: 'AST PATCH',
      },
      {
        agent: 'fix-agent',
        message: 'validating syntax tree & opening branch autofix/sec-batch-2',
        time: '00:09.0s',
        badge: 'PR OPENED',
      },
    ],
  },
  {
    id: 'deploy',
    label: 'Deploy',
    totalAgents: 128,
    complete: 106,
    running: 21,
    queued: 1,
    headlineStatus: 'deploy · staging patched build for verification',
    logs: [
      {
        agent: 'deploy-agent',
        message: 'shipping remediation branch to isolated staging preview',
        time: '00:11.3s',
        badge: 'CI/CD',
      },
      {
        agent: 'deploy-agent',
        message: 'waiting for container readiness & health-check probes',
        time: '00:14.6s',
        badge: 'HEALTHY',
      },
      {
        agent: 'deploy-agent',
        message: 'running generated pytest & Node.js security suites across endpoints',
        time: '00:17.2s',
        badge: '200 OK',
      },
    ],
  },
  {
    id: 'verify',
    label: 'Verify',
    totalAgents: 128,
    complete: 124,
    running: 3,
    queued: 1,
    headlineStatus: 'verify · replaying PoC exploit & issuing attestation',
    logs: [
      {
        agent: 'verify-agent',
        message: 'replaying original cURL PoC payload against patched staging endpoint',
        time: '00:19.1s',
        badge: 'POC REPLAY',
      },
      {
        agent: 'verify-agent',
        message: 'sink closure confirmed; Quality Gate flipped to PASS (100.0 / 100 · A+)',
        time: '00:21.5s',
        badge: 'GATE PASS',
      },
      {
        agent: 'verify-agent',
        message: 'exported OASIS SARIF v2.1.0 & executive attestation PDF/HTML',
        time: '00:22.8s',
        badge: 'ATTESTED',
      },
    ],
  },
];

export interface PillarCardData {
  id: 'code' | 'cloud' | 'attack' | 'ai' | 'protect';
  anchorId: string;
  eyebrow: string;
  title: string;
  description: string;
  capabilities: string[];
  ctaLabel: string;
  ctaAction: 'register' | 'demo' | 'pentest' | 'protect';
  image: string;
  secondaryImage?: string;
  secondaryLabel?: string;
  alt: string;
}

export const PILLAR_CARDS: PillarCardData[] = [
  {
    id: 'code',
    anchorId: 'pillar-code',
    eyebrow: 'DeX Code',
    title: 'Ship hardened code from first commit to release.',
    description:
      'Pinpoint reachable vulnerabilities, rogue dependencies, leaked secrets, and insecure patterns early—then patch them automatically with AST-verified surgical fixes.',
    capabilities: [
      'AST Surgical Auto-Fix',
      'CWE-89 SQLi Guard',
      'CWE-78 Command Guard',
      'Secrets Detection',
      'Syntax Verification',
      'Atomic Rollback',
      'Deep PR Review',
      'Reachable SCA',
      'SBOM Generation',
      'Clean Dependencies',
      'Quality Gate Policies',
    ],
    ctaLabel: 'Start for free',
    ctaAction: 'register',
    image: '/assets/dex-ui/dex-ui-autofix-scorecard.jpg',
    secondaryImage: '/assets/dex-ui/dex-ui-autofix-diff-view.jpg',
    secondaryLabel: 'AST Patch Diff',
    alt: 'Colakin DeX Security Studio Surgical Auto-Fix Scorecard showing 100.0/100 Grade A+ and remediation standards',
  },
  {
    id: 'cloud',
    anchorId: 'pillar-cloud',
    eyebrow: 'DeX Cloud',
    title: 'Secure your cloud with real-time reachability.',
    description:
      'Gain live visibility into AWS, GCP, Azure, Kubernetes clusters, virtual machines, IaC, and data flows—prioritizing exposed attack paths over noisy theoretical alerts.',
    capabilities: [
      'Cloud Posture (CSPM)',
      'Cloud Attack Paths',
      'Virtual Machines',
      'Infrastructure as Code',
      'Container Scanning',
      'Kubernetes Workloads',
      'Hardened Images',
      'Data Exposure (DSPM)',
      'Attack Surface Catalog',
    ],
    ctaLabel: 'Book a demo',
    ctaAction: 'demo',
    image: '/assets/dex-themed/06-reachability-analysis-window.png',
    secondaryImage: '/assets/dex-ui/dex-ui-attack-surface.png',
    secondaryLabel: 'Attack Surface',
    alt: 'Colakin DeX Cloud Reachability Analysis correlating EKS cluster, AWS Lambda, EC2, and RDS',
  },
  {
    id: 'attack',
    anchorId: 'pillar-attack',
    eyebrow: 'DeX Attack',
    title: 'Validate what’s exploitable before attackers do.',
    description:
      'Launch autonomous whitebox and blackbox pentest agents against running APIs and web apps—complete with FSD-linked test suites and reproducible cURL PoCs.',
    capabilities: [
      'AI Pentesting',
      'Executable pytest Suites',
      'Node.js Security Suites',
      'Continuous DAST',
      'OWASP Top 10',
      'cURL PoC Replay',
      'API Fuzzing',
      'On-Premise Runner',
    ],
    ctaLabel: 'Explore DeX Attack',
    ctaAction: 'pentest',
    image: '/assets/dex-ui/dex-ui-agent-reasoning-exploit-log.jpg',
    secondaryImage: '/assets/dex-ui/dex-ui-specs-suites.png',
    secondaryLabel: 'Specs & Suites',
    alt: 'Colakin DeX Security Vulnerability Pentest showing OS Command Injection finding and live PoC exploit',
  },
  {
    id: 'ai',
    anchorId: 'pillar-ai',
    eyebrow: 'DeX AI',
    title: 'Secure AI-generated code, LLM agents, and shadow AI.',
    description:
      'Audit AI-authored commits, run automated OWASP LLM Top 10 red-teaming against agentic workflows, and enforce ISO 42001 governance across every AI model and MCP tool.',
    capabilities: [
      'AI Code Scan (Copilot / Cursor)',
      'OWASP LLM Top 10 Pentesting',
      'Prompt Injection Guard',
      'Tool-Call RBAC & SSRF Shield',
      'Shadow AI Governance',
      'DeX AI Arena Benchmarks',
      'ISO 42001 Compliance',
    ],
    ctaLabel: 'Explore DeX AI',
    ctaAction: 'pentest',
    image: '/assets/dex-themed/15-pentest-dark-agents-grid.png',
    secondaryImage: '/assets/dex-themed/11-custom-rules-yaml-card.png',
    secondaryLabel: 'Custom AI Policies',
    alt: 'Colakin DeX AI Multi-Agent OWASP LLM Top 10 Pentest and AI Governance Swarm',
  },
  {
    id: 'protect',
    anchorId: 'pillar-protect',
    eyebrow: 'DeX Protect',
    title: 'Prove compliance and defend every endpoint.',
    description:
      'Generate Grade A+–F executive attestation reports, track OWASP Top 10 status across every audit run, and block supply-chain malware across developer workstations.',
    capabilities: [
      'OWASP Top 10 Matrix',
      'Executive Attestation',
      'PDF / Word / HTML / SARIF',
      'Audit History Timeline',
      'Device Protection',
      'Runtime Shield',
    ],
    ctaLabel: 'Explore DeX Protect',
    ctaAction: 'protect',
    image: '/assets/dex-ui/dex-ui-attestation-report.png',
    secondaryImage: '/assets/dex-ui/dex-ui-security-dashboard.png',
    secondaryLabel: 'Audit History',
    alt: 'Colakin DeX Security Executive Attestation Report with Grade A+ Quality Gate PASS and export options',
  },
];

export interface TestimonialItem {
  id: string;
  company: string;
  quote: string;
  author: string;
  role: string;
  metrics: { value: string; label: string }[];
  videoTitle: string;
  storySummary: string;
}

export const TESTIMONIALS: TestimonialItem[] = [
  {
    id: 'fincore',
    company: 'FinCore',
    quote:
      "DeX Security's surgical auto-fix and reachability filtering let our product squads stay shipping instead of triaging noisy scanner backlogs.",
    author: 'Elena Vance',
    role: 'VP of Application Security, FinCore',
    metrics: [
      { value: '2,500+', label: 'Developers protected' },
      { value: '15 min', label: 'Mean triage response' },
      { value: 'Same day', label: 'Critical patch merge' },
    ],
    videoTitle: 'How FinCore scales continuous AppSec across 2,500+ engineers',
    storySummary:
      'FinCore unified AST code analysis, reachability mapping, and automated PR remediation into one workflow—eliminating 99% of unexploitable alerts across thousands of weekly deploys.',
  },
  {
    id: 'cloudscale',
    company: 'CloudScale',
    quote:
      'Full security verification on even our largest pull requests finishes in under 10 minutes. Engineers get exact root-cause context and a verified patch right away.',
    author: 'Marcus Lindqvist',
    role: 'Platform Security Lead, CloudScale',
    metrics: [
      { value: '<10 min', label: 'Large PR security check' },
      { value: '99%', label: 'False-positive reduction' },
      { value: 'Zero', label: 'Manual triage queue' },
    ],
    videoTitle: 'How CloudScale accelerated pull request security gates',
    storySummary:
      'By running AST checks and sandboxed PoC replay directly inside CI pull requests, CloudScale catches high-impact flaws without slowing down global release velocity.',
  },
  {
    id: 'vaultledger',
    company: 'VaultLedger',
    quote:
      'The biggest shift is zero friction between AppSec and engineering. When DeX Security flags an issue, developers know it is genuinely exploitable and already has a fix.',
    author: 'Devon Brooks',
    role: 'Head of Product Security, VaultLedger',
    metrics: [
      { value: '50+', label: 'Daily production deploys' },
      { value: '2 weeks', label: 'Threat-to-custom-rule cycle' },
      { value: '200', label: 'Surgical AutoFixes / month' },
    ],
    videoTitle: 'How VaultLedger turned AppSec into an autonomous engineering partner',
    storySummary:
      'With 200 AST-verified fixes merged every month alongside 50+ daily deployments, VaultLedger replaced manual security ticket queues with self-healing PR workflows.',
  },
  {
    id: 'nordicstack',
    company: 'NordicStack',
    quote:
      'DeX Security uncovered chained API and container risks our legacy SCA tools completely missed, then generated SARIF attestations our enterprise auditors loved.',
    author: 'Henrik Solberg',
    role: 'Director of Security Engineering, NordicStack',
    metrics: [
      { value: '100%', label: 'Multi-repo coverage' },
      { value: 'AST + DAST', label: 'Chained risk correlation' },
      { value: 'SARIF v2.1', label: 'Automated audit exports' },
    ],
    videoTitle: 'How NordicStack closed multi-service blind spots with DeX Security',
    storySummary:
      'NordicStack combined static AST scanning, cloud attack-path correlation, and live exploit verification to secure hundreds of microservices from one control plane.',
  },
];

export const USE_CASE_CARDS = [
  {
    id: 'ingest',
    title: 'Ingest DeX builds, ZIPs & GitHub repos',
    description:
      'Launch Quick, Deep, or Strict OWASP ASVS pentests across live DeX projects, uploaded ZIP archives, or cloned repositories.',
    targetSection: '#hero-showcase',
    previewImage: '/assets/dex-ui/dex-ui-target-ingestion.png',
  },
  {
    id: 'secure-ai',
    title: 'Secure code with AST Auto-Fix',
    description:
      'Detect SQLi, command injection, and secret leaks, then apply syntax-verified patches with atomic rollback.',
    targetSection: '#pillar-code',
    previewImage: '/assets/dex-ui/dex-ui-autofix-diff-view.jpg',
  },
  {
    id: 'offensive-ai',
    title: 'Run continuous offensive AI',
    description:
      'Deploy autonomous pentest agents with CVSS scoring, affected file previews, and reproducible cURL PoCs.',
    targetSection: '#pillar-attack',
    previewImage: '/assets/dex-ui/dex-ui-agent-reasoning-exploit-log.jpg',
  },
  {
    id: 'consolidate',
    title: 'Track multi-project Quality Gates',
    description:
      'Monitor Security Scores (0–100), PASS/FAIL verdicts, and historical attestation timelines across every workspace.',
    targetSection: '#pillar-protect',
    previewImage: '/assets/dex-ui/dex-ui-security-dashboard.png',
  },
  {
    id: 'owasp',
    title: 'Automate OWASP Top 10 compliance',
    description:
      'Continuously evaluate A01 through A10 categories and export audit-ready PDF, HTML, DOCX, and SARIF v2.1.0 documents.',
    targetSection: '#pillar-protect',
    previewImage: '/assets/dex-ui/dex-ui-owasp-compliance.png',
  },
  {
    id: 'supply-chain',
    title: 'Protect developer endpoints & supply chain',
    description:
      'Block malicious npm/PyPI packages, rogue IDE plugins, and shadow AI usage across engineering workstations.',
    targetSection: '#pillar-protect',
    previewImage: '/assets/dex-themed/04-device-protection-activity.png',
  },
];

export const PERSONA_CARDS = [
  {
    id: 'devs',
    audience: 'For developers',
    headline: 'Security that opens a verified fix PR instead of a ticket.',
    speaker: 'Engineering Lead · Developer Experience',
    cta: "+ I'm a developer",
    videoTitle: 'DeX Security for Developers — Surgical AST Auto-Fix & IDE Guard',
    previewImage: '/assets/dex-ui/dex-ui-autofix-diff-view.jpg',
  },
  {
    id: 'security',
    audience: 'For security teams',
    headline: 'Turn confirmed PoC exploits into verified fixes.',
    speaker: 'Platform Security Lead · AppSec Ops',
    cta: "+ I'm a security leader",
    videoTitle: 'DeX Security for AppSec Teams — Pentest Engine & PoC Replay',
    previewImage: '/assets/dex-ui/dex-ui-agent-reasoning-exploit-log.jpg',
  },
  {
    id: 'ciso',
    audience: 'For CISOs',
    headline: 'Enforce Grade A Quality Gates and OWASP attestation at AI speed.',
    speaker: 'Chief Information Security Officer',
    cta: "+ I'm a CISO",
    videoTitle: 'DeX Security for CISOs — Executive Attestation & OWASP Compliance',
    previewImage: '/assets/dex-ui/dex-ui-attestation-report.png',
  },
];

export const OVERLAY_WHO_WE_ARE_LINKS = [
  { label: 'AST Surgical Auto-Fix', href: '#pillar-code' },
  { label: 'Autonomous Pentesting', href: '#pillar-attack' },
  { label: 'Attack Surface & Cloud', href: '#pillar-cloud' },
  { label: 'OWASP Top 10 & SARIF', href: '#pillar-protect' },
  { label: 'Customer Impact', href: '#testimonials' },
  { label: 'Book a Live Demo', href: '#book-demo' },
];

export const COLAKIN_OFFICES = [
  { city: 'MELBOURNE, AUSTRALIA', address: 'Level 10, 440 Collins Street, Melbourne VIC 3000' },
  { city: 'CHENNAI, INDIA', address: 'Tidel Park, Taramani, Chennai, TN 600113' },
  { city: 'DALLAS, USA', address: 'Dallas Fort Worth Technology Corridor, TX' },
];

export const FOOTER_NAV_LINKS = [
  { label: 'Platform', href: '#pillars' },
  { label: 'Solutions', href: '#use-cases' },
  { label: 'DeX Security', href: '#sdlc-pipeline' },
  { label: 'Pricing', href: '#final-cta' },
  { label: 'About Us', href: '#use-cases' },
];

export const COMPLIANCE_BADGES = [
  'SOC 2 Compliant',
  'ISO 27001 Compliant',
  'OWASP ASVS Ready',
  'SARIF v2.1.0 Certified',
];
