import React from 'react';
import { ArrowRight, ShieldCheck } from 'lucide-react';
import { FOOTER_NAV_LINKS, COMPLIANCE_BADGES } from './landingData';

interface IntegrationsAndFooterProps {
  onStartFree: () => void;
  onBookDemo: () => void;
  onNavigateAnchor: (href: string) => void;
}

export const IntegrationsAndFooter: React.FC<IntegrationsAndFooterProps> = ({
  onStartFree,
  onBookDemo,
  onNavigateAnchor,
}) => {
  return (
    <>
      {/* ── Section 10: Integrations Hub ──────────────────────────────────── */}
      <section id="integrations" className="bg-white py-20 sm:py-28">
        <div className="max-w-[1440px] mx-auto px-4 sm:px-8">
          <div className="grid grid-cols-1 lg:grid-cols-12 gap-10 lg:gap-14 items-center">
            <div className="lg:col-span-5 space-y-5">
              <span className="inline-flex items-center px-3.5 py-1 rounded-full bg-[#0F172A] text-white text-xs font-bold tracking-wide">
                Integrations
              </span>
              <h2 className="text-[2.1rem] sm:text-[2.85rem] font-extrabold tracking-[-0.03em] leading-[1.08] text-[#0F172A]">
                We work right where your developers work
              </h2>
              <p className="text-[16.5px] text-[#475569] leading-relaxed">
                Instead of adding yet another dashboard to monitor, DeX Security plugs directly
                into your Git repositories, cloud accounts, IDEs, CI/CD pipelines, and messaging
                channels—surfacing verified fixes only when action matters.
              </p>
              <div className="pt-2">
                <button
                  type="button"
                  onClick={onStartFree}
                  className="dex-pill-btn-primary text-white text-[14.5px] font-bold px-6 py-3 rounded-full inline-flex items-center gap-2 cursor-pointer"
                >
                  <span>Explore Integrations</span>
                  <ArrowRight className="w-4 h-4" />
                </button>
              </div>
            </div>

            <div className="lg:col-span-7">
              <div className="rounded-[28px] bg-[#F8FAFC] border border-slate-200/90 p-4 sm:p-6 shadow-lg">
                <img
                  src="/assets/dex-themed/13-integrations-orbit.png"
                  alt="Colakin DeX Security integrations across GitHub, GitLab, AWS, GCP, Azure, Jira, Slack, and Bitbucket"
                  loading="lazy"
                  className="w-full h-auto rounded-2xl object-contain"
                />
              </div>
            </div>
          </div>
        </div>
      </section>

      {/* ── Section 11: Final Conversion CTA ──────────────────────────────── */}
      <section
        id="final-cta"
        className="relative overflow-hidden bg-gradient-to-br from-[#0A1630] via-[#0E2152] to-[#1E40AF] text-white py-20 sm:py-24"
      >
        <div className="absolute inset-0 dex-dot-matrix-dark opacity-70 pointer-events-none" />
        <div className="absolute -bottom-24 right-1/4 w-[520px] h-[520px] bg-[#2563EB]/25 rounded-full blur-3xl pointer-events-none" />

        <div className="relative z-10 max-w-4xl mx-auto px-4 sm:px-8 text-center space-y-6">
          <h2 className="text-[2.25rem] sm:text-[3.25rem] font-extrabold tracking-[-0.03em] leading-[1.06]">
            Get secure today, quickly and for free.
          </h2>
          <p className="text-base sm:text-[18px] text-[#BFD3FF] max-w-2xl mx-auto leading-relaxed">
            Unify your code, cloud, and runtime protection in one autonomous studio. Connect a
            repository or upload an archive to see what DeX Security agents uncover in seconds.
          </p>

          <div className="flex flex-wrap items-center justify-center gap-3.5 pt-2">
            <button
              type="button"
              onClick={onStartFree}
              className="px-7 py-3.5 rounded-full bg-[#FBBF24] hover:bg-[#FDE68A] text-[#0A1630] font-extrabold text-[15px] shadow-lg shadow-amber-500/20 inline-flex items-center gap-2 transition-all cursor-pointer"
            >
              <span>Start for Free</span>
              <ArrowRight className="w-4 h-4" />
            </button>

            <button
              type="button"
              onClick={onBookDemo}
              className="px-7 py-3.5 rounded-full bg-white/10 hover:bg-white/20 text-white border border-white/25 font-bold text-[15px] backdrop-blur-sm transition-all cursor-pointer"
            >
              Book a demo
            </button>
          </div>

          <div className="pt-2 flex flex-wrap items-center justify-center gap-x-4 gap-y-2 text-[13px] text-[#BFD3FF]">
            <span>No credit card required</span>
            <span className="opacity-50">|</span>
            <span>Scan results in 32 seconds</span>
            <span className="opacity-50">|</span>
            <span className="font-semibold text-white">Trusted by 200k+ orgs</span>
          </div>

          <div className="flex items-center justify-center gap-6 pt-2 text-xs font-bold tracking-wider uppercase text-blue-200/75">
            <span>FinCore</span>
            <span>·</span>
            <span>CloudScale</span>
            <span>·</span>
            <span>VaultLedger</span>
          </div>
        </div>
      </section>

      {/* ── Colakin.com Minimalist 3-Row Full-Bleed Blue Footer (DeX Security Branding) ── */}
      <footer
        id="footer"
        style={{ fontFamily: "'DM Sans', Arial, sans-serif" }}
        className="w-full bg-gradient-to-br from-[#2563EB] via-[#2253CE] to-[#173A9E] text-white"
      >
        <div className="max-w-[1290px] mx-auto px-4 sm:px-6 py-12 lg:py-14">
          {/* Row 1: Left DeX Security Logo + "Connect with us" -> Right Vertical Nav Stack */}
          <div className="flex flex-col lg:flex-row lg:items-start justify-between gap-8 pb-8">
            <div className="space-y-5">
              <img
                src="/assets/DeX-Security-lockup-dark.svg"
                alt="DeX Security"
                className="h-9 sm:h-10 w-auto object-contain"
              />

              <button
                type="button"
                onClick={onBookDemo}
                className="group inline-flex items-end gap-4 text-left cursor-pointer"
              >
                <span
                  style={{ fontFamily: "'Inter Tight', Arial, sans-serif" }}
                  className="text-[2.4rem] sm:text-[2.95rem] font-semibold leading-[1.03] tracking-tight text-white group-hover:text-[#FDE68A] transition-colors"
                >
                  Connect
                  <br />
                  with us
                </span>
                <span className="mb-1.5 w-10 h-10 rounded-full border-[1.8px] border-white group-hover:border-[#FBBF24] group-hover:bg-[#FBBF24] group-hover:text-[#0A1630] flex items-center justify-center transition-all">
                  <ArrowRight className="w-5 h-5" />
                </span>
              </button>
            </div>

            {/* Right: Single Vertical Stack of 5 Links (wraps inline on mobile) */}
            <nav
              aria-label="Footer navigation"
              className="flex flex-wrap lg:flex-col gap-x-6 gap-y-2.5 lg:w-[198px]"
            >
              {FOOTER_NAV_LINKS.map((link) => (
                <button
                  key={link.label}
                  type="button"
                  onClick={() => onNavigateAnchor(link.href)}
                  className="text-left text-[15px] font-medium text-white hover:text-[#FDE68A] transition-colors cursor-pointer"
                >
                  {link.label}
                </button>
              ))}
            </nav>
          </div>

          {/* Row 2: LinkedIn Icon | Full Hairline Divider | Contact Link */}
          <div className="flex flex-col lg:flex-row lg:items-center gap-4 lg:gap-6 py-4">
            <div className="flex items-center gap-3 shrink-0">
              <a
                href="#footer"
                onClick={(e) => {
                  e.preventDefault();
                  onBookDemo();
                }}
                aria-label="Colakin DeX Security on LinkedIn"
                className="w-6 h-6 rounded-full bg-[#E6EEFF] text-[#1E40AF] hover:bg-[#FBBF24] hover:text-[#0A1630] font-black text-[12px] flex items-center justify-center transition-colors"
              >
                in
              </a>
              <div className="hidden sm:flex flex-wrap items-center gap-2">
                {COMPLIANCE_BADGES.map((badge) => (
                  <span
                    key={badge}
                    className="inline-flex items-center gap-1 px-2.5 py-0.5 rounded-full bg-white/12 border border-white/20 text-[11px] font-medium text-blue-50"
                  >
                    <ShieldCheck className="w-3 h-3 text-[#FBBF24]" />
                    <span>{badge}</span>
                  </span>
                ))}
              </div>
            </div>

            <div className="flex-1 h-px bg-white/65" />

            <div className="lg:w-[198px] shrink-0">
              <button
                type="button"
                onClick={onBookDemo}
                className="text-[15px] font-medium text-white hover:text-[#FDE68A] transition-colors cursor-pointer"
              >
                Contact
              </button>
            </div>
          </div>

          {/* Row 3: Regions | Legal | Copyright */}
          <div
            id="compliance-badges"
            className="pt-4 flex flex-col lg:flex-row lg:items-center justify-between gap-4 text-[13px]"
          >
            <div className="flex items-center gap-[18px] font-medium tracking-[-0.192px] whitespace-nowrap text-white">
              <span>Australia</span>
              <span>India</span>
              <span>United States</span>
            </div>

            <div className="flex flex-wrap items-center gap-5 text-white/85">
              <button
                type="button"
                onClick={() => onNavigateAnchor('#compliance-badges')}
                className="hover:text-white transition-colors cursor-pointer"
              >
                Cookie Policy
              </button>
              <button
                type="button"
                onClick={() => onNavigateAnchor('#compliance-badges')}
                className="hover:text-white transition-colors cursor-pointer"
              >
                Cookie settings
              </button>
              <a
                href="mailto:security@colakin.com"
                className="hover:text-white transition-colors"
              >
                security@colakin.com
              </a>
            </div>

            <div className="text-[11.5px] font-medium tracking-wide text-white/90">
              &copy; {new Date().getFullYear()} COLAKIN AI &bull; DeX Security &bull; ALL RIGHTS
              RESERVED
            </div>
          </div>
        </div>
      </footer>
    </>
  );
};
