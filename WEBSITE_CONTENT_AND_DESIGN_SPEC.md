# Colakin DeX Security — Complete Website Content, UI Design System, Assets & Animation Specification

> **Developer Handoff Ready**: Upload or provide this single specification document together with the `frontend/public/assets/` folder to any frontend developer or coding agent to build or maintain the complete **Colakin DeX Security** marketing & onboarding website from scratch with exact copy, layout structure, design tokens, animations, logos, and screenshots.

---

## 1. Executive Summary & Architectural Principles

- **Product Name**: **Colakin DeX Security** (always preserve exact casing `DeX` — capital `D`, lowercase `e`, capital `X`; never use CSS `text-transform: uppercase` on `DeX`).
- **Strategic Positioning**: Unified autonomous AppSec & continuous pentesting platform across all 5 product pillars (`DeX Code`, `DeX Cloud`, `DeX Attack`, `DeX AI`, `DeX Protect`), combined with **Colakin (`colakin.com` / `colakin.ai`)** header, footer, color system, and **Colakin DeX Security Studio** product telemetry.
- **Tech Stack**:
  - **Framework**: React 18 + TypeScript + Vite
  - **Styling**: Tailwind CSS 3 + custom CSS utilities/keyframes in `src/index.css`
  - **Icons**: `lucide-react`
  - **Fonts**: `DM Sans` (400–700), `Inter Tight` (500–800), `Inter` (300–900), `Outfit` (500–900), `JetBrains Mono` (400–700) loaded in `index.html`.
- **Page Cadence (Light / Dark Rhythm)**:
  1. **Floating Colakin Header** (transparent over Hero dot-grid wash)
  2. **Hero & 5-Tab Animated Showcase** (Light radial wash + dot-grid)
  3. **Social Proof Marquee & 4.7/5 Rating** (Pure White)
  4. **Problem Statement & 4 Key Metrics** (Pure White)
  5. **Application Context Graph & 4 Floating Agent Pills** (Light blue-tinted surface + animated aura)
  6. **Autonomous SDLC Pipeline Simulator** (Dark DeX Navy `#0A1630 → #0E2152 → #090D16`)
  7. **5-Pillar Platform Breakdown (`Code`, `Cloud`, `Attack`, `AI`, `Protect`)** (Soft Slate `#F8FAFC → #F1F5F9`)
  8. **Customer Stories (`#testimonials`)** (Neutral `#F1F5F9`)
  9. **Mission & 6 Use-Case Grid** (White)
  10. **Role-Based Persona Video Cards** (Dark DeX Navy)
  11. **Complete AppSec Consolidation & Competitor Comparison (`#coverage`)** (Light `#F8FAFC`)
  12. **Integrations Orbit** (White)
  13. **Final Conversion CTA** (Dark DeX Navy-to-Blue gradient)
  14. **Colakin 3-Row Royal-Blue Footer** (`#2563EB → #173A9E`)

---

## 2. Design System, Colors & Typography Tokens

### 2.1 Color Palette (Colakin DeX Security Theme)
| Token / Role | Hex / CSS Value | Usage |
| :--- | :--- | :--- |
| **Primary Brand Blue** | `#2563EB` | Primary CTAs, active tabs, accent badges, header borders, footer base |
| **Brand Blue Dark / Hover** | `#1E40AF` / `#1D4ED8` | Button hover states, gradient ends, dark blue accents |
| **DeX Gold Accent** | `#FBBF24` | Featured highlights, dark-section emphasis, mobile active underline, secondary icon tiles |
| **DeX Gold Soft** | `#FDE68A` | Hover highlights on dark/blue backgrounds, eyebrows |
| **Light Blue Glow** | `#93C5FD` / `#BFD3FF` | Dark-section body text, agent badges, radial aura |
| **DeX Navy Dark Gradient** | `#0A1630` → `#0E2152` → `#090D16` | SDLC dark section, Persona dark section, Terminal cards (never flat `#000000` for sections) |
| **Pure Light Surfaces** | `#FFFFFF`, `#F8FAFC`, `#F1F5F9` | Page backgrounds, metric cards, alternating bands |
| **Text Colors (Light Mode)** | `#0F172A` (heading), `#334155` / `#475569` (body), `#64748B` (muted), `#26364F` (nav pills) | High-contrast readable hierarchy |
| **Status Semantic Colors** | Success `#10B981` / `#34D399` · Warning `#F59E0B` · Alert/Exploit `#EF4444` | Quality Gate PASS, PoC Exploitable, CWE badges |

### 2.2 Signature Surface & Button CSS
- **Hero Dot-Grid & Blue-to-Amber Gradient Wash** (flows behind the `96px` transparent floating header using `-mt-[76px] lg:-mt-[96px] pt-[110px] lg:pt-[142px]`):
  ```css
  background:
    radial-gradient(circle at 12% 10%, rgba(37, 99, 235, 0.14) 0%, rgba(248, 250, 252, 0) 46%),
    radial-gradient(circle at 88% 8%, rgba(251, 191, 36, 0.14) 0%, rgba(248, 250, 252, 0) 44%),
    linear-gradient(180deg, #FFFFFF 0%, #F8FAFC 70%, #F1F5F9 100%);
  ```
- **Light Dot Matrix**:
  ```css
  .dex-dot-matrix-light {
    background-image: radial-gradient(rgba(15, 23, 42, 0.08) 1px, transparent 1.2px);
    background-size: 20px 20px;
  }
  ```
- **Dark Dot Matrix**:
  ```css
  .dex-dot-matrix-dark {
    background-image:
      radial-gradient(rgba(147, 197, 253, 0.14) 1px, transparent 1.3px),
      radial-gradient(rgba(251, 191, 36, 0.06) 1px, transparent 1.3px);
    background-size: 24px 24px, 48px 48px;
    background-position: 0 0, 12px 12px;
  }
  ```
- **Primary Pill Button (`.dex-pill-btn-primary`)**:
  ```css
  background: linear-gradient(135deg, #2563eb 0%, #1d4ed8 100%);
  box-shadow:
    0px -6px 12px 0px rgba(255, 255, 255, 0.22) inset,
    0px 8px 22px -6px rgba(37, 99, 235, 0.48);
  ```
- **Colakin Floating Nav Pill**:
  - Height `42px`, `padding: 0 18px`, `border-radius: 999px`
  - Default: `bg-white/92 border border-[#2563EB]/15 text-[#26364f] shadow-[0_10px_26px_rgba(15,39,91,0.08),inset_0_1px_0_rgba(255,255,255,0.95)]`
  - Hover / Expanded: `bg-white border-[#2563EB]/30 shadow-[0_14px_32px_rgba(15,39,91,0.11),0_0_0_4px_rgba(37,99,235,0.06)]`

### 2.3 Typography Mapping
- **Header & Footer Chrome**: `'DM Sans', 'Inter Tight', Arial, sans-serif` (weights `400`, `500`, `600`, `700`).
- **Footer `"Connect with us"` & Overlay Headings**: `'Inter Tight', Arial, sans-serif` (weights `500`–`800`).
- **Main Page Display & Body**: `'Inter', 'Outfit', system-ui, sans-serif` (`h1` `2.6rem` → `4.5rem`, `font-extrabold`, `tracking-[-0.035em]`, `leading-[1.04]`).
- **Code, Agent Pills, Terminal Logs & Metrics**: `'JetBrains Mono', ui-monospace, Menlo, monospace`.

---

## 3. Complete Asset, Logo & Screenshot Inventory

All static assets live in `dex-security-main/frontend/public/assets/` (served at `/assets/...`).

### 3.1 Official DeX Security Logos & Icons
| Public URL Path | Usage |
| :--- | :--- |
| `/assets/DeX-Security-lockup-light.svg` | Top-left navbar brand logo on light surfaces (`h-[34px] lg:h-[42px]`) |
| `/assets/DeX-Security-lockup-dark.svg` | Blue footer logo (`h-9 sm:h-10`) & blue half of 50/50 hamburger overlay (`h-11`) |
| `/assets/DeX-Security-app-icon.svg` | Page favicon, Hero eyebrow badge (`w-4 h-4`), Studio chrome bar (`w-5 h-5`), mega-menu feature badge, modal headers |
| `/assets/DeX-Security-mark-light.svg` / `DeX-Security-mark-dark.svg` | Standalone DeX Security shield-triangle mark variants |
| `/assets/DeX-Security-word-light.svg` / `DeX-Security-word-dark.svg` | Standalone DeX Security wordmark variants |
| `/assets/dex-icon-blue.svg` | Studio workspace & LoginPage icon |

### 3.2 Real Colakin DeX Security Studio Screenshots (`public/assets/dex-ui/`)
Used as **Raw Capture Lightbox** targets and **View Studio Capture** views so users can inspect full-resolution app screens at 100% zoom without blurry downscaling:
| Public URL Path | Screen Content | Linked Location |
| :--- | :--- | :--- |
| `/assets/dex-ui/dex-ui-autofix-diff-view.jpg` | AGY CLI Autonomous Self-Healing modal, `7/7 Sinks Remediated`, unified diff on `app/routes/auth.py` | `DeX /code` Raw Capture & Code Pillar secondary |
| `/assets/dex-ui/dex-ui-autofix-scorecard.jpg` | `fintech-payment-gateway` `100.0/100 Grade A+` Surgical Auto-Fix scorecard & remediation standards | `Code` Pillar `View Studio Capture` |
| `/assets/dex-ui/dex-ui-attack-surface.png` | `medicare-patient-portal` Attack Surface & Discovered API Routes + live SSE stream | `Cloud` Pillar secondary |
| `/assets/dex-ui/dex-ui-agent-reasoning-exploit-log.jpg` | Vulnerability Pentest split-pane (`CWE-78` OS Command Injection + `curl` PoC + SSE stream) | `DeX /attack` Raw Capture & Attack Pillar `View Studio Capture` |
| `/assets/dex-ui/dex-ui-specs-suites.png` | Security Specifications & Traceability (`SEC-SPEC-001..004`, Python `pytest` & Node.js suite exports) | Attack Pillar secondary |
| `/assets/dex-ui/dex-ui-owasp-compliance.png` | `OWASP Top 10 (2021) Compliance Matrix` (`A01`–`A07`) | `DeX /protect` Raw Capture |
| `/assets/dex-ui/dex-ui-attestation-report.png` | Executive Attestation Report (`100.0/100 Grade A+`, PDF/Word/HTML export) | `Protect` Pillar `View Studio Capture` |
| `/assets/dex-ui/dex-ui-security-dashboard.png` | Security Audit History & Attestations (`cloudvault-iam-service`, `medicare-patient-portal`, `fintech-payment-gateway`) | `Protect` Pillar secondary |
| `/assets/dex-ui/dex-ui-target-ingestion.png` | Target Ingestion (DeX Ecosystem Projects, Upload ZIP Archive, Clone GitHub Repository) | Walkthrough Scene 1 & Use-Case 1 |

### 3.3 Stylized DeX-Themed Graphics (`public/assets/dex-themed/` & `/assets/`)
| Public URL Path | Visual Description | Linked Location |
| :--- | :--- | :--- |
| `/assets/dex-themed/06-reachability-analysis-window.png` | `DeX Reachability Analysis`: DeX EKS Cluster + AWS Lambda + Go Binary + `CVE-2025-66478` | `DeX /cloud` Raw Capture & Cloud Pillar `View Studio Capture` |
| `/assets/dex-themed/15-pentest-dark-agents-grid.png` | `Colakin DeX Autonomous Pentest`: Multi-agent OWASP LLM + API Swarm (`LLM07`, `LLM01`, `LLM05`, `LLM08`, `A10 SSRF`) | `DeX /ai` Raw Capture & AI Pillar `View Studio Capture` |
| `/assets/dex-themed/13-integrations-orbit.png` | Concentric Integrations Orbit (DeX mark surrounded by AWS, GCP, Azure, GitHub, GitLab, Bitbucket, Jira, Slack) | Integrations Section (`#integrations`) |
| `/assets/dex-video-preview.png` | `"What is DeX? Watch the Launch Walkthrough | Click to play video | 2 min"` poster | Testimonial Video Poster Card |
| `/assets/dex-themed/01`–`05`, `07`–`12`, `14` | Additional DeX UI mockups (VM reachability, SQLi modal, endpoints guard, custom YAML rules, toxic chain, IDE guard) | Available for secondary views / future subpages |

---

## 4. Animations & Interactive Motion Specifications

### 4.1 CSS Keyframes (`src/index.css`)
- **Logo Marquee (`.dex-marquee-track`)**: Infinite horizontal scroll (`34s linear infinite`, pauses on `:hover`), duplicating the company array `[...companies, ...companies]` translating `0 → -50%`.
- **Context Graph Aura (`.dex-aura-ring`)**: `9s ease-in-out infinite` scaling `1 → 1.06`, rotating `0deg → 4deg`, opacity `0.72 → 0.95`.
- **Floating Agent Pills (`.dex-float-slow`)**: `5.5s ease-in-out infinite` translating `Y: 0px → -6px → 0px`, staggered with `animationDelay: index * 0.45s`.
- **Reduced Motion**: `@media (prefers-reduced-motion: reduce)` disables all infinite keyframe animations.

### 4.2 Interactive Animated Studio Screens (`AnimatedDexScreens.tsx`)
Instead of downscaling static full-page screenshots into blurry cards, **every Hero tab, Pillar visual, Persona thumbnail, and Walkthrough scene renders a crisp live HTML/SVG/Tailwind Studio UI** with continuous state animations:
1. **`AnimatedCodeScreen` (`DeX /code`)**:
   - `2200ms` interval cycling `step` `0 → 3`.
   - Smoothly animates progress bar (`42% → 74% → 100%`), counter (`3/7 → 5/7 → 7/7 Sinks Remediated`), diff line green highlights (`+ from sqlalchemy import text`, `+ import os`, `+ JWT_SIGNING_SECRET = os.getenv(...)`), and `QUALITY GATE: PASS (100.0 / 100 · A+)`. Includes manual `Replay Animation` button.
2. **`AnimatedCloudScreen` (`DeX /cloud`)**:
   - `2300ms` interval cycling 3 live workloads (`DeX EKS Cluster`, `AWS Production Cloud`, `VPC EC2 & RDS Mesh`).
   - Animates node pulse on the active vulnerable workload, pulsing gradient connector bars, and active card ring highlight. Users can click any of the 3 workload rows.
3. **`AnimatedAttackScreen` (`DeX /attack`)**:
   - `2800ms` interval cycling 3 real findings (`CWE-78 OS Command Injection`, `CWE-89 SQL Injection`, `CWE-22 Path Traversal`).
   - Updates the right-hand target file path, AST patch guidance, `curl` Proof-of-Concept command, and dark `SSE Live` stream bar. Users can click any finding card directly.
4. **`AnimatedAiScreen` (`DeX /ai`)**:
   - `2200ms` interval cycling 4 autonomous LLM exploit agents (`DeX Attacker #1` `LLM07 Prompt Leak`, `#2` `LLM01 Indirect Injection`, `#3` `LLM05 Output XSS`, `#4` `LLM08 Excessive Agency`).
   - Highlights the active agent card with `#FBBF24` gold border/ring and displays the `AI Code Guard & Shadow AI Governance` + `DeX AI Arena: 99.1% Accuracy` status bar.
5. **`AnimatedProtectScreen` (`DeX /protect`)**:
   - `2400ms` interval cycling remediation wave across `OWASP Top 10 (2021)` rows (`FIXED` / `PATCHED` → `COMPLIANT`), paired with `A+` `100.0 / 100` scorecard, export badges (`PDF`, `Word`, `HTML`, `SARIF`), and `Endpoint & Package Guard (133 Threats Blocked)`.

### 4.3 Interactive Pipeline, Pills & Modals
- **SDLC Simulator (`AgentsAndSdlc.tsx`)**: `3800ms` auto-cycling across `01 Detect → 02 Fix → 03 Deploy → 04 Verify` (pauses on user tab click; includes Play/Pause toggle). Clicking any floating Aura Agent pill jumps smoothly to `#sdlc-pipeline` and activates that stage.
- **Pillar Capability Chips (`PillarsSection.tsx`)**: Every capability pill is clickable and updates an inline Capability Spotlight box with the exact technical description, plus a `View Studio Capture` / `Live Animated View` toggle.
- **Walkthrough Video Modal (`InteractiveModals.tsx`)**: Cycles every `3600ms` through the 4 animated screens (`01 Ingest & Map → 02 Pentest & PoC → 03 Surgical Auto-Fix → 04 Attest & Export`) with Play/Pause and scene scrubber buttons.
- **Raw Capture Modal (`RawCaptureModal`)**: Clicking `Raw Capture` on any animated screen opens the full-resolution real `screenshots/dex-ui-*` or `dex-themed/*` PNG/JPG in a scrollable lightbox.

---

## 5. Complete Section-by-Section Content & Layout Blueprint

### Section 0: Header (`LandingNavbar.tsx`)
- **Geometry**: Transparent floating bar over hero wash (`96px` height desktop, `76px` mobile; `max-width: 1440px`, `px-5 lg:px-7`). Gains `bg-white/85 backdrop-blur-md shadow` on scroll `> 18px`.
- **Left**: `DeX-Security-lockup-light.svg` (`h-[34px] lg:h-[42px]`).
- **Center (Desktop `>= 1024px`) — 5 Floating White Pill Buttons**:
  1. `Platform ▾` — Opens 3-column mega-menu (`CODE & AST SECURITY`, `DeX CLOUD & SURFACE`, `DeX AI, PENTEST & PROTECT`) + Right blue gradient featured card (`DeX SECURITY STUDIO`: *"One autonomous plane for everything you secure"*, 3 checkmarks, buttons `Explore DeX Security →` & `See Live Pipeline →`).
  2. `Solutions ▾` — Left blue featured card (`INDUSTRIES & USE CASES`: *"Start with DeX Solutions"*, `View All Use Cases →`) + 2 white bordered cards (`FinTech & Enterprise SaaS`, `HealthTech, MedTech & AI Apps`).
  3. `DeX Security ▾` — Left blue featured card (`DeX SECURITY SUITE`: *"Start with DeX Security"*, `Explore Studio Pillars →`) + 2-column grid of 8 alternating blue/yellow tile items (*Target Ingestion*, *Security Specs & Suites*, *Vulnerability Pentest*, *Surgical Auto-Fix*, *OWASP Top 10 Matrix*, *DeX Cloud (CSPM & Topology)*, *DeX AI (LLM Top 10 & AI Guard)*, *Executive Attestation*).
  4. `Pricing` — Scrolls to `#final-cta`.
  5. `About Us` — Scrolls to `#use-cases`.
- **Right**: `Login` pill (`/login`), `Start for Free` blue pill (`/register`), and `42×42px` rounded-square blue-bordered Hamburger trigger.
- **50/50 Split-Panel Overlay (Desktop)** / **Tabbed Blue Drawer (Mobile)**:
  - Left 50% (Royal Blue `#2563EB → #1E40AF`): `DeX-Security-lockup-dark.svg`, `"What We Secure"` (`Platform +`, `Solutions +`, `DeX Security Studio +`, `Pricing →`), `Start for Free`, `Login to Studio`.
  - Right 50% (White): Close `X`, `"Who We Are"` (`About Colakin DeX Security →`, 6 links), and 3 Colakin offices (`MELBOURNE, AUSTRALIA`, `CHENNAI, INDIA`, `DALLAS, USA`).
  - Mobile tabs: `What We Secure` | `Who We Are` with `#FBBF24` active bottom underline and collapsible accordions.

### Section 1: Hero & 5-Tab Showcase (`HeroAndProof.tsx`)
- **Eyebrow Badge**: `[DeX-Security-app-icon.svg] COLAKIN PRESENTS • DeX Security`
- **H1**: `Secure everything devs build, ship & run.` (`build, ship & run.` in blue gradient `#2563EB → #1D4ED8 → #0A1630`)
- **Subheadline**: `Continuous, autonomous AppSec, AST surgical auto-fix, and live exploit verification that gets developers back to building.`
- **CTAs**: `Start for Free →` (primary blue pill) · `Book a Demo` (white outlined pill) · `▶ Watch DeX Security` (opens `VideoWalkthroughModal`)
- **Trust Micro-Copy**: `Trusted by 200k+ engineering teams | See results in 30sec.`
- **5 Interactive Showcase Tabs**: `DeX /code` · `DeX /cloud` · `DeX /attack` · `DeX /ai` · `DeX /protect` → renders `<AnimatedDexScreen />`.

### Section 2: Social Proof Marquee
- **Header**: `Powering autonomous security across modern engineering organizations` + `★★★★★ Trusted by 200k+ orgs | 4.7/5`
- **Marquee Logos**: `FinCore`, `Northstar Pay`, `CloudScale`, `Kestrel Bio`, `Veloce Cloud`, `Helios AI`, `StrataGrid`, `VaultLedger`, `PulseOps`, `Meridian Tech`, `Axis Mobility`, `NordicStack`.

### Section 3: Problem Statement & 4 Key Metrics (`#metrics`)
- **H2**: `Engineering speed has evolved. Security tools haven’t. Fragmented scanners bury developers in false alarms while real exploit paths slip through—so DeX Security rebuilt AppSec around autonomous action.`
- **4 Metric Cards**:
  - `99%` — `fewer false-positive alerts`
  - `<3min` — `from discovery to verified patch`
  - `18h` — `reclaimed per engineer / week`
  - `<4min` — `to isolate supply-chain malware`

### Section 4: Application Context Graph & Floating Agent Pills (`AgentsAndSdlc.tsx`)
- **Eyebrow**: `Application Context Graph`
- **H2**: `Security with full context of your application`
- **Body**: `DeX Security builds a live graph of your codebase, endpoints, and runtime dependencies—then deploys autonomous agents to prove real exploitability and deliver verified fixes to production.`
- **4 Floating Pills** (over `.dex-aura-ring` gradient):
  1. `Detect-agent`: `mapping API routes & running AST + whitebox pentest`
  2. `Fix-agent`: `synthesizing surgical AST patch & opening pull request`
  3. `Deploy-agent`: `promoting validated branch to isolated staging target`
  4. `Verify-agent`: `replaying PoC exploit & confirming Quality Gate PASS`

### Section 5: Autonomous SDLC Pipeline Simulator (`#sdlc-pipeline`, Dark DeX Navy)
- **H2**: `From detection to verified fix, autonomously. The only security studio that does the work.`
- **Body**: `DeX Security agents reason across your codebase, inspect every pull request, and replay exploits in staging—remediating risk while your engineers keep building.`
- **CTA**: `Launch your agents →`
- **4 Clickable Terminal Stages (`128 total agents`)**:
  - `01 Detect` (`85 complete · 9 running · 34 queued`): `detect · running whitebox AST audit & live route probes`
  - `02 Fix` (`97 complete · 12 running · 19 queued`): `fix · generating AST-verified remediation pull request`
  - `03 Deploy` (`106 complete · 21 running · 1 queued`): `deploy · staging patched build for verification`
  - `04 Verify` (`124 complete · 3 running · 1 queued`): `verify · replaying PoC exploit & issuing attestation`

### Section 6: 5 Platform Pillars (`#pillars`)
- **H2**: `One unified security plane, from prompt to production.`
- **Cards** (alternating left/right layout, clickable capability pills + `Capability Spotlight` + `Live Animated View` / `View Studio Capture` toggle):
  1. **DeX Code** (`#pillar-code`): *"Ship hardened code from first commit to release."* (11 chips)
  2. **DeX Cloud** (`#pillar-cloud`): *"Secure your cloud with real-time reachability."* (9 chips)
  3. **DeX Attack** (`#pillar-attack`): *"Validate what’s exploitable before attackers do."* (8 chips)
  4. **DeX AI** (`#pillar-ai`): *"Secure AI-generated code, LLM agents, and shadow AI."* (7 chips)
  5. **DeX Protect** (`#pillar-protect`): *"Prove compliance and defend every endpoint."* (6 chips)

### Section 7: Customer Stories (`#testimonials`)
- **4 Interactive Tabs**:
  - **FinCore** (Elena Vance, VP of Application Security): `2,500+ Developers protected` · `15 min Mean triage response` · `Same day Critical patch merge`
  - **CloudScale** (Marcus Lindqvist, Platform Security Lead): `<10 min Large PR security check` · `99% False-positive reduction` · `Zero Manual triage queue`
  - **VaultLedger** (Devon Brooks, Head of Product Security): `50+ Daily production deploys` · `2 weeks Threat-to-custom-rule cycle` · `200 Surgical AutoFixes / month`
  - **NordicStack** (Henrik Solberg, Director of Security Engineering): `100% Multi-repo coverage` · `AST + DAST Chained risk correlation` · `SARIF v2.1 Automated audit exports`
- **Actions**: `▶ Watch video` (opens `VideoWalkthroughModal`) and `Read full story` (opens `StoryModal`).

### Section 8: Mission & 6 Use-Case Cards (`#use-cases`)
- **H2**: `At the frontier of solving security’s toughest bottlenecks. Our mission? Get devs back to building.`
- **6 Cards**: `Ingest DeX builds, ZIPs & GitHub repos` · `Secure code with AST Auto-Fix` · `Run continuous offensive AI` · `Track multi-project Quality Gates` · `Automate OWASP Top 10 compliance` · `Protect developer endpoints & supply chain`.

### Section 9: Role-Based Persona Video Grid (`#personas`, Dark DeX Navy)
- **Eyebrow**: `DeX FOR ENGINEERING AND SECURITY`
- **H2**: `Built for devs. Trusted by security.`
- **3 Cards** (each containing a live animated preview behind a play button):
  1. `For developers`: *"Security that opens a verified fix PR instead of a ticket."* (`+ I'm a developer`)
  2. `For security teams`: *"Turn confirmed PoC exploits into verified fixes."* (`+ I'm a security leader`)
  3. `For CISOs`: *"Enforce Grade A Quality Gates and OWASP attestation at AI speed."* (`+ I'm a CISO`)

### Section 10: Complete AppSec Consolidation & Platform Comparison (`#coverage`)
- **H2**: `Why engineering teams replace fragmented scanners & point tools with Colakin DeX Security`
- **4 Tabs**:
  1. **Compare Capabilities**: 8-row comparison matrix (**Colakin DeX Security** vs **Conventional AppSec Platforms** vs **Legacy Point Scanners**) + 14 standalone tool category chips (*Legacy SAST Scanners, Noisy SCA Tools, Standalone CSPM, Manual DAST Vendors, Container Scanners, Kubernetes Auditors, Secret Scanners, Package Firewalls, API Fuzzers, IaC Linters, SBOM Generators, Manual Compliance Tools, Shadow AI Monitors, Offensive Pentest Vendors*).
  2. **All 40 Capabilities**: Full cards across `Code Security (/code) · 11`, `Cloud & Attack Surface (/cloud) · 9`, `Autonomous Pentesting (/attack) · 8`, `DeX AI Security (/ai) · 7`, `Protect & Governance (/protect) · 5`.
  3. **Industries & Compliance**: 6 Industries (*Startups, Enterprise, FinTech & Banking, HealthTech & MedTech, Government & Public Sector, PE & Group Companies*) + 8 Compliance Frameworks (*SOC 2 Type II, ISO 27001, ISO 42001, FedRAMP Ready, OWASP Top 10 (2021), OWASP ASVS, HIPAA & MedTech, NIS2 & OASIS SARIF v2.1.0*).
  4. **Open Engines & Research**: *DeX AST Surgical Engine*, *DeX Runtime Firewall*, *DeX Supply-Chain Guard*, *DeX Threat Intel & Arena*.

### Section 11: Integrations (`#integrations`) & Final CTA (`#final-cta`)
- **Integrations H2**: `We work right where your developers work` + `/assets/dex-themed/13-integrations-orbit.png` + `Explore Integrations →`.
- **Final CTA H2**: `Get secure today, quickly and for free.` + `Start for Free →` + `Book a demo` + `No credit card required | Scan results in 32 seconds | Trusted by 200k+ orgs`.

### Section 12: Colakin 3-Row Royal-Blue Footer (`#footer`)
- **Row 1**: Left `DeX-Security-lockup-dark.svg` + `"Connect with us ◯→"` button; Right vertical stack (`Platform`, `Solutions`, `DeX Security`, `Pricing`, `About Us`).
- **Row 2**: LinkedIn `in` circle + 4 compliance badges (`SOC 2 Compliant`, `ISO 27001 Compliant`, `OWASP ASVS Ready`, `SARIF v2.1.0 Certified`) + `1px` white divider + `Contact`.
- **Row 3**: `Australia   India   United States` | `Cookie Policy   Cookie settings   security@colakin.com` | `© 2026 COLAKIN AI • DeX Security • ALL RIGHTS RESERVED`.

---

## 6. Routing, Auth Integration & File Architecture

### 6.1 Public vs Authenticated Routing (`App.tsx` + `LoginPage.tsx`)
- **Unauthenticated**:
  - `/` → `LandingPage`
  - `/login` → `LoginPage` (`initialMode="login"`, with `← Back to Overview`)
  - `/register` or `/signup` → `LoginPage` (`initialMode="register"`, with `← Back to Overview`)
- **Authenticated**:
  - `/`, `/runs`, `/workspace/:sessionId/:subtab` → Studio Workspace
  - `/landing` → `LandingPage` with `Open Studio ↗` CTA in header
- Browser `popstate` keeps Back/Forward navigation synchronized between public and authenticated views.

### 6.2 Source File Tree (`dex-security-main/frontend/src/components/landing/`)
- `landingData.ts` — All navigation, hero tabs, metrics, aura agents, SDLC stages, 5 pillars, testimonials, use cases, personas, overlay links, offices, and compliance data.
- `AnimatedDexScreens.tsx` — 5 animated Studio screens + `RawCaptureModal`.
- `LandingNavbar.tsx` — Colakin floating pill header + mega-menus + 50/50 overlay + mobile drawer.
- `HeroAndProof.tsx` — Hero wash, dot-grid, 5-tab showcase, marquee, and 4 key metrics.
- `AgentsAndSdlc.tsx` — Context aura pills + dark SDLC pipeline simulator.
- `PillarsSection.tsx` — 5 interactive pillar cards with capability spotlights and studio-capture toggle.
- `TestimonialsAndPersonas.tsx` — Tabbed customer stories, 6 use cases, 3 dark persona cards.
- `AppSecCoverageSections.tsx` — 4-tab comparison, 40 capabilities, industries/compliance, and open research.
- `IntegrationsAndFooter.tsx` — Integrations orbit, final conversion CTA, and Colakin 3-row blue footer.
- `InteractiveModals.tsx` — `VideoWalkthroughModal`, `StoryModal`, and `BookDemoModal`.
- `LandingPage.tsx` — Root orchestrator.

---

## 7. Developer Start Checklist

1. Verify `frontend/public/assets/` contains `DeX-Security-lockup-light.svg`, `DeX-Security-lockup-dark.svg`, `DeX-Security-app-icon.svg`, `dex-video-preview.png`, `dex-ui/*`, and `dex-themed/*`.
2. Ensure Google Fonts (`DM Sans`, `Inter Tight`, `Inter`, `Outfit`, `JetBrains Mono`) are loaded in `frontend/index.html`.
3. Install dependencies (`npm install`) and run `npm run build` (`tsc && vite build`) inside `frontend/` to confirm zero TypeScript or bundler errors.
4. Verify interactive flows at `1440×900` and `375×812`:
   - Mega-menus (`Platform`, `Solutions`, `DeX Security`) and 50/50 hamburger overlay open/close cleanly.
   - All 5 Hero tabs (`DeX /code`, `/cloud`, `/attack`, `/ai`, `/protect`) animate smoothly and `Raw Capture` opens the lightbox.
   - SDLC tabs (`01 Detect`–`04 Verify`), Pillar capability chips, `#coverage` 4 tabs, `Watch DeX Security` tour modal, `Book a Demo` modal, and `/login` ↔ `/` routing all work without console errors.
