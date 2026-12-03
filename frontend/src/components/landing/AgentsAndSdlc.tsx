import React, { useState, useEffect } from 'react';
import { ArrowRight, CheckCircle2, Clock, Cpu, Sparkles, Terminal, Pause, Play } from 'lucide-react';
import { AURA_AGENTS, SDLC_STAGES, type SdlcStage } from './landingData';

interface AgentsAndSdlcProps {
  onLaunchAgents: () => void;
}

export const AgentsAndSdlc: React.FC<AgentsAndSdlcProps> = ({ onLaunchAgents }) => {
  const [activeStageId, setActiveStageId] = useState<SdlcStage['id']>('detect');
  const [isAutoPlaying, setIsAutoPlaying] = useState(true);

  useEffect(() => {
    if (!isAutoPlaying) return;
    const timer = setInterval(() => {
      setActiveStageId((prev) => {
        const idx = SDLC_STAGES.findIndex((s) => s.id === prev);
        return SDLC_STAGES[(idx + 1) % SDLC_STAGES.length].id;
      });
    }, 3800);
    return () => clearInterval(timer);
  }, [isAutoPlaying]);

  const activeStage = SDLC_STAGES.find((s) => s.id === activeStageId) || SDLC_STAGES[0];

  const handleSelectStage = (id: SdlcStage['id']) => {
    setActiveStageId(id);
    setIsAutoPlaying(false);
  };

  return (
    <>
      {/* ── Section 4: Application Context & Floating Agent Aura ──────────── */}
      <section className="relative overflow-hidden bg-gradient-to-b from-white via-[#F8FAFC] to-[#EEF4FF]/60 py-20 sm:py-28">
        <div className="max-w-[1440px] mx-auto px-4 sm:px-8">
          <div className="relative rounded-[32px] bg-white border border-slate-200/90 shadow-[0_20px_70px_-24px_rgba(37,99,235,0.18)] px-6 sm:px-12 py-14 sm:py-20 overflow-hidden">
            {/* Animated Eclipse Aura (DeX Blue & Gold) */}
            <div className="absolute inset-0 flex items-center justify-center pointer-events-none">
              <div className="dex-aura-ring w-[460px] sm:w-[680px] h-[460px] sm:h-[680px] rounded-full border border-[#2563EB]/20 bg-gradient-to-tr from-[#2563EB]/10 via-[#93C5FD]/15 to-[#FBBF24]/15 blur-2xl" />
            </div>
            <div className="absolute inset-0 flex items-center justify-center pointer-events-none">
              <div className="w-[320px] sm:w-[460px] h-[320px] sm:h-[460px] rounded-full border border-[#2563EB]/20 shadow-[0_0_90px_rgba(37,99,235,0.18)]" />
            </div>

            <div className="relative z-10 grid grid-cols-1 lg:grid-cols-12 gap-10 items-center">
              {/* Left Copy */}
              <div className="lg:col-span-5 space-y-5 text-center lg:text-left">
                <span className="inline-flex items-center gap-1.5 px-3 py-1 rounded-full bg-blue-50 border border-blue-200/80 text-[#2563EB] text-xs font-bold uppercase tracking-wider">
                  <Sparkles className="w-3.5 h-3.5 text-[#FBBF24]" />
                  <span>Application Context Graph</span>
                </span>
                <h2 className="text-[2rem] sm:text-[2.75rem] font-extrabold tracking-[-0.03em] leading-[1.08] text-[#0F172A]">
                  Security with full context of your application
                </h2>
                <p className="text-[16px] sm:text-[17px] text-[#334155] leading-relaxed">
                  DeX Security builds a live graph of your codebase, endpoints, and runtime
                  dependencies—then deploys autonomous agents to prove real exploitability and
                  deliver verified fixes to production.
                </p>
              </div>

              {/* Right: 4 Floating Agent Pills */}
              <div className="lg:col-span-7 grid grid-cols-1 sm:grid-cols-2 gap-4 sm:gap-5">
                {AURA_AGENTS.map((agent, index) => {
                  const isActive = activeStageId === agent.id;
                  return (
                    <button
                      key={agent.id}
                      type="button"
                      onClick={() => {
                        handleSelectStage(agent.id);
                        document
                          .getElementById('sdlc-pipeline')
                          ?.scrollIntoView({ behavior: 'smooth', block: 'center' });
                      }}
                      style={{ animationDelay: `${index * 0.45}s` }}
                      className={`dex-float-slow text-left rounded-2xl p-4 sm:p-5 bg-white/95 backdrop-blur-md border transition-all cursor-pointer ${agent.positionClass} ${agent.tiltClass} ${
                        isActive
                          ? 'border-[#2563EB] shadow-xl shadow-blue-600/15 ring-2 ring-[#2563EB]/20'
                          : 'border-slate-200/90 shadow-md hover:border-[#2563EB]/50 hover:shadow-lg'
                      }`}
                    >
                      <div className="flex items-center justify-between gap-2 mb-2">
                        <span className="inline-flex items-center gap-2 font-mono text-xs font-extrabold text-[#0F172A]">
                          <span
                            className={`w-2.5 h-2.5 rounded-full ${
                              agent.id === 'verify'
                                ? 'bg-[#10B981]'
                                : agent.id === 'fix'
                                ? 'bg-[#FBBF24]'
                                : 'bg-[#2563EB]'
                            }`}
                          />
                          {agent.name}
                        </span>
                        <span className="px-2 py-0.5 rounded-full bg-slate-100 text-[10px] font-mono font-bold text-[#475569]">
                          ACTIVE
                        </span>
                      </div>
                      <p className="font-mono text-[12px] text-[#475569] leading-relaxed">
                        {agent.status}
                      </p>
                    </button>
                  );
                })}
              </div>
            </div>
          </div>
        </div>
      </section>

      {/* ── Section 5: Autonomous SDLC Pipeline Simulator (DeX Navy Dark) ─── */}
      <section
        id="sdlc-pipeline"
        className="relative overflow-hidden bg-gradient-to-b from-[#0A1630] via-[#0E2152] to-[#090D16] text-white py-20 sm:py-28"
      >
        <div className="absolute inset-0 dex-dot-matrix-dark opacity-70 pointer-events-none" />
        <div className="absolute top-0 left-1/2 -translate-x-1/2 w-[820px] h-[380px] bg-[#2563EB]/20 rounded-full blur-3xl pointer-events-none" />

        <div className="relative z-10 max-w-[1440px] mx-auto px-4 sm:px-8">
          <div className="max-w-3xl mx-auto text-center space-y-5 mb-12 sm:mb-14">
            <h2 className="text-[2.1rem] sm:text-[3rem] lg:text-[3.4rem] font-extrabold tracking-[-0.03em] leading-[1.08]">
              From detection to verified fix,{' '}
              <span className="text-[#FBBF24]">autonomously.</span> The only security studio that
              does the work.
            </h2>
            <p className="text-base sm:text-[18px] text-[#BFD3FF] leading-relaxed max-w-2xl mx-auto">
              DeX Security agents reason across your codebase, inspect every pull request, and
              replay exploits in staging—remediating risk while your engineers keep building.
            </p>
            <div className="pt-2">
              <button
                type="button"
                onClick={onLaunchAgents}
                className="dex-pill-btn-primary text-white font-bold text-[15px] px-7 py-3.5 rounded-full inline-flex items-center gap-2 transition-all cursor-pointer"
              >
                <span>Launch your agents</span>
                <ArrowRight className="w-4 h-4" />
              </button>
            </div>
          </div>

          {/* Interactive SDLC Terminal Card (.sdlc-anim) */}
          <div className="max-w-[1140px] mx-auto rounded-2xl bg-[#090D16]/95 border border-blue-400/25 shadow-[0_30px_90px_-20px_rgba(0,0,0,0.65)] overflow-hidden backdrop-blur-md">
            {/* Terminal Top Bar + 4 Clickable Stage Tabs */}
            <div className="border-b border-slate-800/90 px-4 sm:px-6 py-3.5 flex flex-wrap items-center justify-between gap-4 bg-[#0B1221]">
              <div className="flex items-center gap-2">
                <span className="w-2.5 h-2.5 rounded-full bg-red-400/80" />
                <span className="w-2.5 h-2.5 rounded-full bg-[#FBBF24]/90" />
                <span className="w-2.5 h-2.5 rounded-full bg-[#10B981]/90" />
                <span className="ml-2 text-xs font-mono text-slate-400 hidden sm:inline">
                  dex-autonomous-sdlc — live orchestration
                </span>
              </div>

              <div className="flex flex-wrap items-center gap-1.5" role="tablist" aria-label="SDLC pipeline stages">
                {SDLC_STAGES.map((stage, idx) => {
                  const isActive = stage.id === activeStageId;
                  return (
                    <button
                      key={stage.id}
                      type="button"
                      role="tab"
                      aria-selected={isActive}
                      onClick={() => handleSelectStage(stage.id)}
                      className={`px-3.5 py-1.5 rounded-lg text-xs font-mono font-bold transition-all cursor-pointer flex items-center gap-1.5 ${
                        isActive
                          ? 'bg-[#2563EB] text-white shadow-sm shadow-blue-500/40'
                          : 'text-slate-400 hover:text-white hover:bg-slate-800/80'
                      }`}
                    >
                      <span className="text-[10px] opacity-75">0{idx + 1}</span>
                      <span>{stage.label}</span>
                    </button>
                  );
                })}
                <button
                  type="button"
                  onClick={() => setIsAutoPlaying((prev) => !prev)}
                  className="ml-1 p-1.5 rounded-lg text-slate-400 hover:text-white hover:bg-slate-800 cursor-pointer"
                  title={isAutoPlaying ? 'Pause simulation' : 'Resume simulation'}
                  aria-label={isAutoPlaying ? 'Pause simulation' : 'Resume simulation'}
                >
                  {isAutoPlaying ? <Pause className="w-3.5 h-3.5" /> : <Play className="w-3.5 h-3.5" />}
                </button>
              </div>
            </div>

            {/* Agent Swarm Status Strip */}
            <div className="px-4 sm:px-6 py-3.5 border-b border-slate-800/80 bg-[#0D1526] flex flex-wrap items-center justify-between gap-3 text-xs font-mono">
              <div className="flex flex-wrap items-center gap-3 text-slate-300">
                <span className="inline-flex items-center gap-1.5 text-white font-bold">
                  <Cpu className="w-3.5 h-3.5 text-[#93C5FD]" />
                  {activeStage.totalAgents} total agents
                </span>
                <span className="text-slate-600">·</span>
                <span className="inline-flex items-center gap-1.5 text-[#34D399]">
                  <CheckCircle2 className="w-3.5 h-3.5" />
                  {activeStage.complete} complete
                </span>
                <span className="text-slate-600">·</span>
                <span className="inline-flex items-center gap-1.5 text-[#FBBF24]">
                  <span className="w-2 h-2 rounded-full bg-[#FBBF24] animate-pulse" />
                  {activeStage.running} running
                </span>
                <span className="text-slate-600">·</span>
                <span className="inline-flex items-center gap-1.5 text-slate-400">
                  <Clock className="w-3.5 h-3.5" />
                  {activeStage.queued} queued
                </span>
              </div>

              <div className="text-[#93C5FD] font-semibold">{activeStage.headlineStatus}</div>
            </div>

            {/* Live Monospace Log Feed */}
            <div className="p-5 sm:p-7 space-y-3 font-mono text-[12.5px] sm:text-[13px]">
              {activeStage.logs.map((entry, idx) => (
                <div
                  key={`${activeStage.id}-${idx}`}
                  className="flex flex-col sm:flex-row sm:items-center justify-between gap-2 rounded-xl bg-[#0F172A]/85 border border-slate-800/90 px-4 py-3 animate-fade-in"
                >
                  <div className="flex flex-wrap items-center gap-2.5 min-w-0">
                    <Terminal className="w-3.5 h-3.5 text-[#93C5FD] shrink-0" />
                    <span className="px-2 py-0.5 rounded bg-[#2563EB]/20 border border-[#2563EB]/40 text-[#93C5FD] text-[11px] font-bold shrink-0">
                      {entry.agent}
                    </span>
                    <span className="text-slate-100 break-words">{entry.message}</span>
                  </div>

                  <div className="flex items-center gap-2.5 shrink-0 self-end sm:self-center">
                    {entry.badge && (
                      <span
                        className={`px-2 py-0.5 rounded text-[10px] font-bold tracking-wider ${
                          entry.badge.includes('PASS') || entry.badge.includes('ATTESTED')
                            ? 'bg-emerald-500/15 text-[#34D399] border border-emerald-500/30'
                            : entry.badge.includes('CWE')
                            ? 'bg-amber-500/15 text-[#FBBF24] border border-amber-500/30'
                            : 'bg-blue-500/15 text-[#93C5FD] border border-blue-500/30'
                        }`}
                      >
                        {entry.badge}
                      </span>
                    )}
                    <span className="text-[11px] text-slate-500 tabular-nums">{entry.time}</span>
                  </div>
                </div>
              ))}
            </div>
          </div>
        </div>
      </section>
    </>
  );
};
