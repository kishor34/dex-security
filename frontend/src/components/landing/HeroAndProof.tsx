import React, { useState, useEffect } from 'react';
import { ArrowRight, Code2, Cloud, Crosshair, ShieldCheck, Star, Play, Bot } from 'lucide-react';
import { HERO_TABS, LOGO_BAR_COMPANIES, KEY_METRICS, type HeroTab } from './landingData';
import { AnimatedDexScreen } from './AnimatedDexScreens';

interface HeroAndProofProps {
  onStartFree: () => void;
  onBookDemo: () => void;
  onWatchWalkthrough: () => void;
  onNavigateAnchor: (href: string) => void;
  onExpandRaw: (src: string, title: string) => void;
}

const TAB_ICONS: Record<HeroTab['id'], React.ReactNode> = {
  code: <Code2 className="w-4 h-4" />,
  cloud: <Cloud className="w-4 h-4" />,
  attack: <Crosshair className="w-4 h-4" />,
  ai: <Bot className="w-4 h-4" />,
  protect: <ShieldCheck className="w-4 h-4" />,
};

export const HeroAndProof: React.FC<HeroAndProofProps> = ({
  onStartFree,
  onBookDemo,
  onWatchWalkthrough,
  onNavigateAnchor,
  onExpandRaw,
}) => {
  const [activeTabId, setActiveTabId] = useState<HeroTab['id']>('code');
  const [autoCycle, setAutoCycle] = useState(false);

  useEffect(() => {
    if (!autoCycle) return;
    const timer = setInterval(() => {
      setActiveTabId((current) => {
        const idx = HERO_TABS.findIndex((t) => t.id === current);
        return HERO_TABS[(idx + 1) % HERO_TABS.length].id;
      });
    }, 5200);
    return () => clearInterval(timer);
  }, [autoCycle]);

  const activeTab = HERO_TABS.find((t) => t.id === activeTabId) || HERO_TABS[0];

  return (
    <>
      {/* ── Section 1: Hero & Interactive 4-Tab Real DeX Security Showcase ── */}
      {/* Negative top margin lets colakin.com's dot-grid + blue-to-amber wash flow behind the 96px floating header */}
      <section
        id="top"
        className="relative overflow-hidden -mt-[76px] lg:-mt-[96px] pt-[110px] lg:pt-[142px] pb-16 sm:pb-24 bg-[#F8FAFC]"
      >
        {/* Colakin.com Signature Dot-Grid + Cool-Blue Top-Left & Warm-Amber Top-Right Wash */}
        <div
          className="absolute inset-0 pointer-events-none"
          style={{
            background:
              'radial-gradient(circle at 12% 10%, rgba(37, 99, 235, 0.14) 0%, rgba(248, 250, 252, 0) 46%), radial-gradient(circle at 88% 8%, rgba(251, 191, 36, 0.14) 0%, rgba(248, 250, 252, 0) 44%), linear-gradient(180deg, #FFFFFF 0%, #F8FAFC 70%, #F1F5F9 100%)',
          }}
        />
        <div className="absolute inset-0 dex-dot-matrix-light opacity-65 pointer-events-none" />

        <div className="relative max-w-[1440px] mx-auto px-4 sm:px-8">
          <div className="max-w-4xl mx-auto text-center space-y-6">
            <div className="inline-flex items-center gap-2 px-3.5 py-1 rounded-full bg-white/90 border border-[#2563EB]/20 shadow-xs text-[11px] font-bold tracking-[0.16em] text-[#1E40AF]">
              <img
                src="/assets/DeX-Security-app-icon.svg"
                alt=""
                aria-hidden="true"
                className="w-4 h-4 object-contain"
              />
              <span>
                <span className="uppercase">COLAKIN PRESENTS</span> &bull; DeX Security
              </span>
            </div>

            <h1 className="text-[2.6rem] sm:text-[3.75rem] lg:text-[4.5rem] font-extrabold tracking-[-0.035em] leading-[1.04] text-[#0F172A]">
              Secure everything devs{' '}
              <span className="bg-gradient-to-r from-[#2563EB] via-[#1D4ED8] to-[#0A1630] bg-clip-text text-transparent">
                build, ship &amp; run.
              </span>
            </h1>

            <p className="text-lg sm:text-[1.375rem] text-[#334155] font-medium max-w-2xl mx-auto leading-relaxed">
              Continuous, autonomous AppSec, AST surgical auto-fix, and live exploit verification
              that gets developers back to building.
            </p>

            {/* Primary & Secondary CTAs */}
            <div className="flex flex-wrap items-center justify-center gap-3.5 pt-2">
              <button
                type="button"
                onClick={onStartFree}
                className="dex-pill-btn-primary text-white font-bold text-[15px] px-7 py-3.5 rounded-full transition-all flex items-center gap-2 cursor-pointer"
              >
                <span>Start for Free</span>
                <ArrowRight className="w-4 h-4" />
              </button>

              <button
                type="button"
                onClick={onBookDemo}
                className="px-7 py-3.5 rounded-full text-[15px] font-semibold text-[#0F172A] bg-white border border-slate-300 hover:border-[#2563EB]/50 hover:bg-blue-50/40 shadow-xs transition-all cursor-pointer"
              >
                Book a Demo
              </button>

              <button
                type="button"
                onClick={onWatchWalkthrough}
                className="px-5 py-3.5 rounded-full text-[14px] font-semibold text-[#2563EB] hover:text-[#1E40AF] hover:bg-blue-50/70 transition-all flex items-center gap-2 cursor-pointer"
              >
                <span className="w-7 h-7 rounded-full bg-[#2563EB]/10 flex items-center justify-center">
                  <Play className="w-3.5 h-3.5 fill-[#2563EB] text-[#2563EB] ml-0.5" />
                </span>
                <span>Watch DeX Security</span>
              </button>
            </div>

            <div className="flex items-center justify-center gap-3 text-[13px] font-medium text-[#64748B]">
              <span>Trusted by 200k+ engineering teams</span>
              <span className="text-slate-300">|</span>
              <span className="text-[#0F172A] font-semibold">See results in 30sec.</span>
            </div>
          </div>

          {/* Interactive 4-Tab Product Showcase (Real DeX Security Studio Screens) */}
          <div id="hero-showcase" className="mt-12 sm:mt-14 max-w-[1200px] mx-auto">
            {/* 4 Selector Pills */}
            <div className="flex flex-wrap items-center justify-center gap-2 sm:gap-3 mb-5">
              {HERO_TABS.map((tab) => {
                const isActive = tab.id === activeTabId;
                return (
                  <button
                    key={tab.id}
                    type="button"
                    onClick={() => {
                      setActiveTabId(tab.id);
                      setAutoCycle(false);
                    }}
                    className={`px-4 sm:px-5 py-2.5 rounded-full text-[13.5px] sm:text-[14px] font-bold flex items-center gap-2 transition-all cursor-pointer border ${
                      isActive
                        ? 'bg-[#0A1630] text-white border-[#0A1630] shadow-md shadow-blue-900/15'
                        : 'bg-white text-[#334155] border-slate-200 hover:border-[#2563EB]/40 hover:text-[#2563EB]'
                    }`}
                  >
                    <span className={isActive ? 'text-[#FBBF24]' : 'text-[#2563EB]'}>
                      {TAB_ICONS[tab.id]}
                    </span>
                    <span className="font-mono tracking-tight">{tab.label}</span>
                  </button>
                );
              })}
            </div>

            {/* Product Preview Frame */}
            <div className="relative rounded-[24px] p-2 sm:p-3 bg-gradient-to-b from-white via-white to-slate-100/90 border border-slate-200/90 shadow-[0_24px_70px_-20px_rgba(15,23,42,0.18)]">
              <div className="flex flex-wrap items-center justify-between gap-3 px-3 sm:px-4 pb-2.5 pt-1 text-xs">
                <div className="flex items-center gap-2 text-[#334155] font-medium">
                  <span className="w-2 h-2 rounded-full bg-[#2563EB] animate-pulse" />
                  <span>{activeTab.tagline}</span>
                </div>
                <button
                  type="button"
                  onClick={() => onNavigateAnchor(activeTab.targetSection)}
                  className="text-[#2563EB] hover:text-[#1E40AF] font-bold inline-flex items-center gap-1 cursor-pointer"
                >
                  <span>Explore {activeTab.shortLabel}</span>
                  <ArrowRight className="w-3.5 h-3.5" />
                </button>
              </div>

              <div className="relative rounded-[16px] overflow-hidden border border-slate-200/90 bg-[#F8FAFC] min-h-[380px] sm:min-h-[430px]">
                <AnimatedDexScreen variant={activeTabId} onExpandRaw={onExpandRaw} />
              </div>
            </div>
          </div>
        </div>
      </section>

      {/* ── Section 2: Social Proof Logo Bar ──────────────────────────────── */}
      <section className="bg-white border-y border-slate-200/70 py-8 overflow-hidden">
        <div className="max-w-[1440px] mx-auto px-4 sm:px-8 flex flex-col md:flex-row items-center justify-between gap-4 mb-5">
          <p className="text-xs font-bold uppercase tracking-widest text-[#64748B]">
            Powering autonomous security across modern engineering organizations
          </p>
          <div className="inline-flex items-center gap-2 px-3.5 py-1.5 rounded-full bg-[#F8FAFC] border border-slate-200 text-xs font-bold text-[#0F172A]">
            <div className="flex items-center gap-0.5 text-[#FBBF24]">
              {[...Array(5)].map((_, i) => (
                <Star key={i} className="w-3.5 h-3.5 fill-[#FBBF24] text-[#FBBF24]" />
              ))}
            </div>
            <span>Trusted by 200k+ orgs</span>
            <span className="text-slate-300">|</span>
            <span className="text-[#2563EB]">4.7/5</span>
          </div>
        </div>

        <div className="relative overflow-hidden py-2">
          <div className="dex-marquee-track flex items-center gap-10 sm:gap-14">
            {[...LOGO_BAR_COMPANIES, ...LOGO_BAR_COMPANIES].map((company, idx) => (
              <button
                key={`${company.name}-${idx}`}
                type="button"
                onClick={() => onNavigateAnchor('#testimonials')}
                className="shrink-0 text-slate-400 hover:text-[#0F172A] font-extrabold text-lg sm:text-xl tracking-tight transition-colors cursor-pointer select-none px-2"
              >
                {company.name}
              </button>
            ))}
          </div>
        </div>
      </section>

      {/* ── Section 3: Problem Statement & Key Metrics ────────────────────── */}
      <section id="metrics" className="bg-white py-20 sm:py-28">
        <div className="max-w-[1440px] mx-auto px-4 sm:px-8">
          <div className="max-w-4xl mb-14 sm:mb-16">
            <h2 className="text-[2rem] sm:text-[2.75rem] lg:text-[3.25rem] font-extrabold tracking-[-0.03em] leading-[1.12] text-[#0F172A]">
              Engineering speed has evolved. Security tools haven’t.{' '}
              <span className="text-[#64748B]">
                Fragmented scanners bury developers in false alarms while real exploit paths slip
                through—so DeX Security rebuilt AppSec around autonomous action.
              </span>
            </h2>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-5 sm:gap-6">
            {KEY_METRICS.map((metric) => (
              <div
                key={metric.label}
                className="rounded-2xl bg-[#F8FAFC] border border-slate-200/90 p-7 sm:p-8 hover:border-[#2563EB]/40 hover:shadow-lg hover:shadow-blue-900/5 transition-all"
              >
                <div className="text-[2.75rem] sm:text-[3.25rem] font-black tracking-tight text-[#2563EB] leading-none mb-3 font-mono">
                  {metric.value}
                </div>
                <p className="text-[15px] font-semibold text-[#334155] leading-snug">
                  {metric.label}
                </p>
              </div>
            ))}
          </div>
        </div>
      </section>
    </>
  );
};
