import React, { useState } from 'react';
import { ArrowRight, Play, Quote, Sparkles, BookOpen, ShieldCheck, Terminal, FileCode2, Activity, Lock, Layers } from 'lucide-react';
import {
  TESTIMONIALS,
  USE_CASE_CARDS,
  PERSONA_CARDS,
  type TestimonialItem,
} from './landingData';
import { AnimatedDexScreen, type AnimatedScreenVariant } from './AnimatedDexScreens';

interface TestimonialsAndPersonasProps {
  onOpenVideo: (title: string, posterImage?: string) => void;
  onOpenStory: (story: TestimonialItem) => void;
  onNavigateAnchor: (href: string) => void;
  onStartFree: () => void;
}

export const TestimonialsAndPersonas: React.FC<TestimonialsAndPersonasProps> = ({
  onOpenVideo,
  onOpenStory,
  onNavigateAnchor,
  onStartFree,
}) => {
  const [activeTestimonialId, setActiveTestimonialId] = useState<string>(TESTIMONIALS[0].id);

  const activeTestimonial =
    TESTIMONIALS.find((t) => t.id === activeTestimonialId) || TESTIMONIALS[0];

  return (
    <>
      {/* ── Section 7: Customer Stories & Quantified Impact ───────────────── */}
      <section
        id="testimonials"
        className="bg-[#F1F5F9]/85 py-20 sm:py-28 border-t border-slate-200/70"
      >
        <div className="max-w-[1440px] mx-auto px-4 sm:px-8">
          <div className="flex flex-col md:flex-row md:items-end justify-between gap-6 mb-10">
            <div className="space-y-3 max-w-2xl">
              <span className="inline-flex items-center gap-1.5 px-3 py-1 rounded-full bg-white border border-slate-200 text-xs font-extrabold uppercase tracking-wider text-[#2563EB]">
                Customer Impact
              </span>
              <h2 className="text-[2rem] sm:text-[2.75rem] font-extrabold tracking-[-0.03em] leading-[1.1] text-[#0F172A]">
                Engineering teams ship faster when security does the heavy lifting.
              </h2>
            </div>

            {/* Company Selector Tabs */}
            <div
              className="inline-flex flex-wrap gap-1.5 p-1.5 rounded-2xl bg-white border border-slate-200 shadow-xs"
              role="tablist"
              aria-label="Customer testimonials"
            >
              {TESTIMONIALS.map((item) => {
                const isActive = item.id === activeTestimonialId;
                return (
                  <button
                    key={item.id}
                    type="button"
                    role="tab"
                    aria-selected={isActive}
                    onClick={() => setActiveTestimonialId(item.id)}
                    className={`px-4 py-2 rounded-xl text-[13.5px] font-bold transition-all cursor-pointer ${
                      isActive
                        ? 'bg-[#2563EB] text-white shadow-sm shadow-blue-500/25'
                        : 'text-[#475569] hover:text-[#0F172A] hover:bg-slate-50'
                    }`}
                  >
                    {item.company}
                  </button>
                );
              })}
            </div>
          </div>

          {/* Active Testimonial Card */}
          <div className="rounded-[28px] bg-white border border-slate-200/90 shadow-xl shadow-slate-900/5 overflow-hidden p-6 sm:p-10 lg:p-12">
            <div className="grid grid-cols-1 lg:grid-cols-12 gap-8 lg:gap-12 items-center">
              {/* Quote & Metrics */}
              <div className="lg:col-span-7 space-y-6">
                <div className="inline-flex items-center gap-2 text-[#2563EB]">
                  <Quote className="w-7 h-7 fill-[#2563EB]/10" />
                  <span className="text-sm font-black tracking-tight uppercase text-[#0F172A]">
                    {activeTestimonial.company}
                  </span>
                </div>

                <blockquote className="text-[1.45rem] sm:text-[1.85rem] font-bold tracking-[-0.02em] leading-[1.28] text-[#0F172A]">
                  “{activeTestimonial.quote}”
                </blockquote>

                <div>
                  <div className="text-[15px] font-extrabold text-[#0F172A]">
                    {activeTestimonial.author}
                  </div>
                  <div className="text-[13.5px] font-medium text-[#64748B]">
                    {activeTestimonial.role}
                  </div>
                </div>

                {/* 3 Quantified Metrics */}
                <div className="grid grid-cols-1 sm:grid-cols-3 gap-4 pt-2">
                  {activeTestimonial.metrics.map((metric) => (
                    <div
                      key={metric.label}
                      className="rounded-2xl bg-[#F8FAFC] border border-slate-200/90 p-4"
                    >
                      <div className="text-2xl font-black text-[#2563EB] font-mono">
                        {metric.value}
                      </div>
                      <div className="text-xs font-semibold text-[#475569] mt-1">
                        {metric.label}
                      </div>
                    </div>
                  ))}
                </div>

                <div className="flex flex-wrap items-center gap-3 pt-2">
                  <button
                    type="button"
                    onClick={() =>
                      onOpenVideo(activeTestimonial.videoTitle, '/assets/dex-video-preview.png')
                    }
                    className="dex-pill-btn-primary text-white text-[13.5px] font-bold px-5 py-2.5 rounded-full inline-flex items-center gap-2 cursor-pointer"
                  >
                    <Play className="w-3.5 h-3.5 fill-white" />
                    <span>Watch video</span>
                  </button>

                  <button
                    type="button"
                    onClick={() => onOpenStory(activeTestimonial)}
                    className="px-5 py-2.5 rounded-full text-[13.5px] font-semibold text-[#0F172A] bg-white border border-slate-300 hover:border-[#2563EB]/50 hover:text-[#2563EB] inline-flex items-center gap-2 transition-all cursor-pointer"
                  >
                    <BookOpen className="w-3.5 h-3.5" />
                    <span>Read full story</span>
                  </button>
                </div>
              </div>

              {/* Video Poster / Preview Card */}
              <div className="lg:col-span-5">
                <button
                  type="button"
                  onClick={() =>
                    onOpenVideo(activeTestimonial.videoTitle, '/assets/dex-video-preview.png')
                  }
                  className="group relative w-full rounded-2xl overflow-hidden bg-[#0A1630] border border-blue-900/40 shadow-xl aspect-[16/10] text-left cursor-pointer"
                >
                  <img
                    src="/assets/dex-video-preview.png"
                    alt={activeTestimonial.videoTitle}
                    className="w-full h-full object-cover opacity-90 group-hover:scale-105 transition-transform duration-500"
                  />
                  <div className="absolute inset-0 bg-gradient-to-t from-[#0A1630]/95 via-[#0A1630]/35 to-transparent" />
                  <div className="absolute inset-0 flex items-center justify-center">
                    <span className="w-16 h-16 rounded-full bg-[#2563EB] group-hover:bg-[#1D4ED8] text-white shadow-xl shadow-blue-600/40 flex items-center justify-center transition-transform group-hover:scale-110">
                      <Play className="w-6 h-6 fill-white ml-0.5" />
                    </span>
                  </div>
                  <div className="absolute bottom-4 left-4 right-4 flex items-center justify-between gap-2 text-white">
                    <div>
                      <div className="text-[11px] font-mono uppercase tracking-wider text-[#FBBF24] font-bold">
                        {activeTestimonial.company} Case Study
                      </div>
                      <div className="text-sm font-bold leading-snug">
                        {activeTestimonial.videoTitle}
                      </div>
                    </div>
                  </div>
                </button>
              </div>
            </div>
          </div>
        </div>
      </section>

      {/* ── Section 8: Mission & 6 Use-Case Grid ──────────────────────────── */}
      <section id="use-cases" className="bg-white py-20 sm:py-28">
        <div className="max-w-[1440px] mx-auto px-4 sm:px-8">
          <div className="max-w-4xl mb-12 sm:mb-14 space-y-4">
            <h2 className="text-[2rem] sm:text-[2.85rem] lg:text-[3.25rem] font-extrabold tracking-[-0.03em] leading-[1.1] text-[#0F172A]">
              At the frontier of solving security’s toughest bottlenecks.{' '}
              <span className="text-[#2563EB]">Our mission? Get devs back to building.</span>
            </h2>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-5 sm:gap-6">
            {USE_CASE_CARDS.map((card, idx) => {
              const cardIcon =
                idx === 0 ? (
                  <Layers className="w-5 h-5 text-[#2563EB]" />
                ) : idx === 1 ? (
                  <FileCode2 className="w-5 h-5 text-[#2563EB]" />
                ) : idx === 2 ? (
                  <Terminal className="w-5 h-5 text-[#2563EB]" />
                ) : idx === 3 ? (
                  <Activity className="w-5 h-5 text-[#2563EB]" />
                ) : idx === 4 ? (
                  <ShieldCheck className="w-5 h-5 text-[#2563EB]" />
                ) : (
                  <Lock className="w-5 h-5 text-[#2563EB]" />
                );
              const badgeLabels = [
                'DeX Builds · ZIP · GitHub',
                'AST Auto-Fix · CWE-89/78',
                '128 Exploit Agents · cURL PoC',
                '0–100 Score · Grade A+',
                'OWASP A01–A10 · SARIF v2.1',
                'Endpoints · IDE · Packages',
              ];
              return (
                <button
                  key={card.id}
                  type="button"
                  onClick={() => onNavigateAnchor(card.targetSection)}
                  className="group text-left rounded-2xl bg-[#F8FAFC] border border-slate-200/90 hover:border-[#2563EB]/50 hover:bg-white hover:shadow-xl hover:shadow-blue-900/5 transition-all p-6 flex flex-col justify-between gap-5 cursor-pointer"
                >
                  <div className="space-y-4">
                    <div className="flex items-center justify-between gap-2">
                      <span className="w-11 h-11 rounded-xl bg-white border border-slate-200 shadow-2xs flex items-center justify-center group-hover:border-[#2563EB]/40 group-hover:scale-105 transition-all">
                        {cardIcon}
                      </span>
                      <span className="px-2.5 py-1 rounded-full bg-blue-50 border border-blue-200/80 text-[10.5px] font-mono font-bold text-[#1E40AF]">
                        {badgeLabels[idx]}
                      </span>
                    </div>
                    <div className="space-y-2">
                      <h3 className="text-[18px] font-extrabold text-[#0F172A] group-hover:text-[#2563EB] transition-colors">
                        {card.title}
                      </h3>
                      <p className="text-[14px] text-[#475569] leading-relaxed">
                        {card.description}
                      </p>
                    </div>
                  </div>
                  <span className="inline-flex items-center gap-1.5 text-[13px] font-bold text-[#2563EB]">
                    <span>Explore workflow</span>
                    <ArrowRight className="w-3.5 h-3.5 group-hover:translate-x-0.5 transition-transform" />
                  </span>
                </button>
              );
            })}
          </div>
        </div>
      </section>

      {/* ── Section 9: Role-Based Persona Video Grid (DeX Navy Dark) ──────── */}
      <section
        id="personas"
        className="relative overflow-hidden bg-gradient-to-b from-[#0A1630] via-[#0E2152] to-[#090D16] text-white py-20 sm:py-28"
      >
        <div className="absolute inset-0 dex-dot-matrix-dark opacity-60 pointer-events-none" />
        <div className="relative z-10 max-w-[1440px] mx-auto px-4 sm:px-8">
          <div className="max-w-3xl mb-12 sm:mb-14 space-y-3">
            <div className="inline-flex items-center gap-2 text-xs font-extrabold tracking-[0.16em] text-[#FBBF24]">
              <Sparkles className="w-3.5 h-3.5" />
              <span>
                DeX <span className="uppercase">FOR ENGINEERING AND SECURITY</span>
              </span>
            </div>
            <h2 className="text-[2.1rem] sm:text-[3rem] font-extrabold tracking-[-0.03em] leading-[1.08]">
              Built for devs. Trusted by security.
            </h2>
          </div>

          <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
            {PERSONA_CARDS.map((persona) => {
              const variant: AnimatedScreenVariant =
                persona.id === 'devs' ? 'code' : persona.id === 'security' ? 'attack' : 'protect';
              return (
                <div
                  key={persona.id}
                  className="group rounded-2xl bg-[#0D162C]/90 border border-blue-400/20 hover:border-[#FBBF24]/50 overflow-hidden shadow-xl transition-all flex flex-col justify-between"
                >
                  {/* 16:9 Interactive Animated Preview Thumbnail */}
                  <button
                    type="button"
                    onClick={() => onOpenVideo(persona.videoTitle, persona.previewImage)}
                    className="relative h-[220px] w-full overflow-hidden bg-[#F8FAFC] text-left cursor-pointer"
                  >
                    <div className="w-full h-full pointer-events-none scale-[0.92] origin-top opacity-95">
                      <AnimatedDexScreen variant={variant} />
                    </div>
                    <div className="absolute inset-0 bg-gradient-to-t from-[#0A1630]/95 via-[#0A1630]/45 to-transparent" />
                    <div className="absolute inset-0 flex items-center justify-center">
                      <span className="w-14 h-14 rounded-full bg-[#2563EB]/95 group-hover:bg-[#FBBF24] text-white group-hover:text-[#0A1630] shadow-xl flex items-center justify-center transition-all group-hover:scale-110">
                        <Play className="w-5 h-5 fill-current ml-0.5" />
                      </span>
                    </div>
                    <div className="absolute bottom-3 left-4 right-4 text-[11.5px] font-semibold text-blue-100/95">
                      {persona.speaker}
                    </div>
                  </button>

                  {/* Copy & Role CTA */}
                  <div className="p-6 sm:p-7 flex-1 flex flex-col justify-between gap-5">
                    <div className="space-y-2.5">
                      <div className="text-xs font-extrabold uppercase tracking-wider text-[#93C5FD]">
                        {persona.audience}
                      </div>
                      <h3 className="text-[1.35rem] font-extrabold leading-snug text-white">
                        {persona.headline}
                      </h3>
                    </div>

                    <button
                      type="button"
                      onClick={onStartFree}
                      className="inline-flex items-center gap-1.5 text-[13.5px] font-bold text-[#FBBF24] hover:text-[#FDE68A] transition-colors self-start cursor-pointer"
                    >
                      <span>{persona.cta}</span>
                      <ArrowRight className="w-3.5 h-3.5" />
                    </button>
                  </div>
                </div>
              );
            })}
          </div>
        </div>
      </section>
    </>
  );
};
