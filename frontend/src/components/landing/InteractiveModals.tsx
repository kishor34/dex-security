import React, { useState, useEffect } from 'react';
import {
  X,
  Play,
  Pause,
  CheckCircle2,
  ArrowRight,
  Terminal,
  ShieldCheck,
  Sparkles,
} from 'lucide-react';
import type { TestimonialItem } from './landingData';
import { AnimatedDexScreen, type AnimatedScreenVariant } from './AnimatedDexScreens';

interface VideoWalkthroughModalProps {
  isOpen: boolean;
  title: string;
  posterImage?: string;
  onClose: () => void;
  onStartFree: () => void;
}

const WALKTHROUGH_SCENES: {
  id: string;
  variant: AnimatedScreenVariant;
  label: string;
  headline: string;
  caption: string;
}[] = [
  {
    id: 'detect',
    variant: 'cloud',
    label: '01 · Ingest & Map',
    headline: 'Ingest DeX projects, ZIPs, or GitHub repositories',
    caption:
      'Auto-discover frontend & API targets, map public ingress paths, and launch autonomous scans.',
  },
  {
    id: 'attack',
    variant: 'attack',
    label: '02 · Pentest & PoC',
    headline: 'Verify real CWE exploits with live cURL PoCs',
    caption:
      'AST + DAST agents confirm OS Command Injection, SQLi, and auth boundary flaws with real proof-of-concept payloads.',
  },
  {
    id: 'fix',
    variant: 'code',
    label: '03 · Surgical Auto-Fix',
    headline: 'Generate AST-verified patches & merge cleanly',
    caption:
      'Review unified diffs, validate zero syntax regressions, and remediate every sink in one click.',
  },
  {
    id: 'verify',
    variant: 'protect',
    label: '04 · Attest & Export',
    headline: 'Quality Gate PASS (100.0/100 · A+) & SARIF export',
    caption:
      'Issue executive PDF, Word, HTML, and OASIS SARIF v2.1.0 attestation reports with full OWASP Top 10 coverage.',
  },
];

export const VideoWalkthroughModal: React.FC<VideoWalkthroughModalProps> = ({
  isOpen,
  title,
  onClose,
  onStartFree,
}) => {
  const [sceneIdx, setSceneIdx] = useState(0);
  const [playing, setPlaying] = useState(true);

  useEffect(() => {
    if (!isOpen) return;
    setSceneIdx(0);
    setPlaying(true);
  }, [isOpen, title]);

  useEffect(() => {
    if (!isOpen || !playing) return;
    const timer = setInterval(() => {
      setSceneIdx((prev) => (prev + 1) % WALKTHROUGH_SCENES.length);
    }, 3600);
    return () => clearInterval(timer);
  }, [isOpen, playing]);

  if (!isOpen) return null;

  const scene = WALKTHROUGH_SCENES[sceneIdx];

  return (
    <div
      className="fixed inset-0 z-50 bg-[#0A1630]/80 backdrop-blur-md flex items-center justify-center p-4"
      role="dialog"
      aria-modal="true"
      aria-label={title}
    >
      <div className="w-full max-w-4xl rounded-3xl bg-[#090D16] border border-blue-400/30 shadow-2xl overflow-hidden text-white">
        {/* Top Bar */}
        <div className="px-5 py-3.5 border-b border-slate-800 flex items-center justify-between gap-3 bg-[#0B1221]">
          <div className="flex items-center gap-2.5 min-w-0">
            <img
              src="/assets/DeX-Security-app-icon.svg"
              alt="DeX Security"
              className="w-5 h-5 object-contain shrink-0"
            />
            <span className="text-sm font-bold truncate">{title}</span>
          </div>
          <button
            type="button"
            onClick={onClose}
            className="p-1.5 rounded-lg text-slate-400 hover:text-white hover:bg-slate-800 cursor-pointer"
            aria-label="Close walkthrough"
          >
            <X className="w-5 h-5" />
          </button>
        </div>

        {/* Interactive Player Viewport */}
        <div className="relative bg-[#F8FAFC] overflow-hidden border-b border-slate-800">
          <div className="min-h-[340px] sm:min-h-[410px]">
            <AnimatedDexScreen variant={scene.variant} />
          </div>

          {/* Live Caption Strip */}
          <div className="bg-[#0A1630] px-5 py-3.5 flex flex-col sm:flex-row sm:items-center justify-between gap-3 border-t border-blue-400/20">
            <div>
              <div className="text-[11px] font-mono font-bold uppercase tracking-wider text-[#FBBF24]">
                {scene.label} &mdash; {scene.headline}
              </div>
              <p className="text-xs text-blue-100/90 mt-0.5">{scene.caption}</p>
            </div>

            <button
              type="button"
              onClick={() => setPlaying((p) => !p)}
              className="self-start sm:self-center px-4 py-2 rounded-full bg-[#2563EB] hover:bg-[#1D4ED8] text-white text-xs font-bold inline-flex items-center gap-1.5 shadow-lg cursor-pointer shrink-0"
            >
              {playing ? <Pause className="w-3.5 h-3.5" /> : <Play className="w-3.5 h-3.5" />}
              <span>{playing ? 'Pause Tour' : 'Play Tour'}</span>
            </button>
          </div>
        </div>

        {/* Scrubber & CTA Bar */}
        <div className="px-5 py-4 bg-[#0B1221] border-t border-slate-800 flex flex-wrap items-center justify-between gap-4">
          <div className="flex flex-wrap items-center gap-2">
            {WALKTHROUGH_SCENES.map((item, i) => (
              <button
                key={item.id}
                type="button"
                onClick={() => {
                  setSceneIdx(i);
                  setPlaying(false);
                }}
                className={`px-3 py-1.5 rounded-lg text-xs font-mono font-bold transition-all cursor-pointer ${
                  i === sceneIdx
                    ? 'bg-[#2563EB] text-white'
                    : 'bg-slate-800/80 text-slate-400 hover:text-white'
                }`}
              >
                {item.label}
              </button>
            ))}
          </div>

          <button
            type="button"
            onClick={() => {
              onClose();
              onStartFree();
            }}
            className="px-5 py-2 rounded-full bg-[#FBBF24] hover:bg-[#FDE68A] text-[#0A1630] text-xs font-extrabold inline-flex items-center gap-1.5 cursor-pointer"
          >
            <span>Try DeX Security Free</span>
            <ArrowRight className="w-3.5 h-3.5" />
          </button>
        </div>
      </div>
    </div>
  );
};

interface StoryModalProps {
  story: TestimonialItem | null;
  onClose: () => void;
  onStartFree: () => void;
}

export const StoryModal: React.FC<StoryModalProps> = ({ story, onClose, onStartFree }) => {
  if (!story) return null;

  return (
    <div
      className="fixed inset-0 z-50 bg-[#0A1630]/75 backdrop-blur-sm flex items-center justify-center p-4"
      role="dialog"
      aria-modal="true"
    >
      <div className="w-full max-w-2xl rounded-3xl bg-white border border-slate-200 shadow-2xl overflow-hidden text-[#0F172A]">
        <div className="px-6 py-4 border-b border-slate-200 flex items-center justify-between">
          <div className="flex items-center gap-2">
            <ShieldCheck className="w-5 h-5 text-[#2563EB]" />
            <span className="font-extrabold text-sm">{story.company} Customer Story</span>
          </div>
          <button
            type="button"
            onClick={onClose}
            className="p-1.5 rounded-lg text-slate-400 hover:text-slate-700 hover:bg-slate-100 cursor-pointer"
          >
            <X className="w-5 h-5" />
          </button>
        </div>

        <div className="p-6 sm:p-8 space-y-5">
          <h3 className="text-xl sm:text-2xl font-extrabold leading-snug">{story.videoTitle}</h3>
          <blockquote className="p-4 rounded-2xl bg-[#F8FAFC] border border-slate-200 text-[15px] font-semibold text-[#1E293B]">
            “{story.quote}”
            <footer className="mt-2 text-xs text-[#64748B] font-medium">
              — {story.author}, {story.role}
            </footer>
          </blockquote>

          <p className="text-[14.5px] text-[#475569] leading-relaxed">{story.storySummary}</p>

          <div className="grid grid-cols-3 gap-3">
            {story.metrics.map((m) => (
              <div key={m.label} className="rounded-xl bg-blue-50/70 border border-blue-100 p-3">
                <div className="text-lg font-black text-[#2563EB] font-mono">{m.value}</div>
                <div className="text-[11px] font-semibold text-[#475569]">{m.label}</div>
              </div>
            ))}
          </div>

          <div className="flex justify-end gap-3 pt-2">
            <button
              type="button"
              onClick={onClose}
              className="px-4 py-2 rounded-full text-xs font-bold text-slate-600 hover:bg-slate-100 cursor-pointer"
            >
              Close
            </button>
            <button
              type="button"
              onClick={() => {
                onClose();
                onStartFree();
              }}
              className="dex-pill-btn-primary text-white text-xs font-bold px-5 py-2.5 rounded-full inline-flex items-center gap-1.5 cursor-pointer"
            >
              <span>Start Free Audit</span>
              <ArrowRight className="w-3.5 h-3.5" />
            </button>
          </div>
        </div>
      </div>
    </div>
  );
};

interface BookDemoModalProps {
  isOpen: boolean;
  onClose: () => void;
  onStartFree: () => void;
}

export const BookDemoModal: React.FC<BookDemoModalProps> = ({ isOpen, onClose, onStartFree }) => {
  const [name, setName] = useState('');
  const [workEmail, setWorkEmail] = useState('');
  const [company, setCompany] = useState('');
  const [submitted, setSubmitted] = useState(false);

  if (!isOpen) return null;

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    if (!workEmail.trim()) return;
    setSubmitted(true);
  };

  const resetAndClose = () => {
    setSubmitted(false);
    setName('');
    setWorkEmail('');
    setCompany('');
    onClose();
  };

  return (
    <div
      className="fixed inset-0 z-50 bg-[#0A1630]/75 backdrop-blur-sm flex items-center justify-center p-4"
      role="dialog"
      aria-modal="true"
      aria-label="Book a DeX Security Demo"
    >
      <div className="w-full max-w-lg rounded-3xl bg-white border border-slate-200 shadow-2xl overflow-hidden text-[#0F172A]">
        <div className="px-6 py-4 bg-gradient-to-r from-[#0A1630] to-[#1E40AF] text-white flex items-center justify-between">
          <div className="flex items-center gap-2">
            <Sparkles className="w-4 h-4 text-[#FBBF24]" />
            <span className="font-extrabold text-sm">Book a Live DeX Security Demo</span>
          </div>
          <button
            type="button"
            onClick={resetAndClose}
            className="p-1.5 rounded-lg text-blue-200 hover:text-white hover:bg-white/10 cursor-pointer"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        {submitted ? (
          <div className="p-7 text-center space-y-4">
            <div className="w-12 h-12 rounded-2xl bg-emerald-50 border border-emerald-200 flex items-center justify-center mx-auto">
              <CheckCircle2 className="w-6 h-6 text-[#10B981]" />
            </div>
            <h3 className="text-xl font-extrabold">Demo request received</h3>
            <p className="text-sm text-[#475569] leading-relaxed">
              Our security engineering team will reach out to{' '}
              <span className="font-bold text-[#0F172A]">{workEmail}</span> shortly. Want to run
              your first scan immediately?
            </p>
            <div className="flex flex-wrap items-center justify-center gap-3 pt-2">
              <button
                type="button"
                onClick={() => {
                  resetAndClose();
                  onStartFree();
                }}
                className="dex-pill-btn-primary text-white text-xs font-bold px-5 py-2.5 rounded-full inline-flex items-center gap-1.5 cursor-pointer"
              >
                <span>Launch Studio Now</span>
                <ArrowRight className="w-3.5 h-3.5" />
              </button>
              <button
                type="button"
                onClick={resetAndClose}
                className="px-4 py-2 rounded-full text-xs font-bold text-slate-600 hover:bg-slate-100 cursor-pointer"
              >
                Close
              </button>
            </div>
          </div>
        ) : (
          <form onSubmit={handleSubmit} className="p-6 sm:p-7 space-y-4">
            <p className="text-xs text-[#475569] leading-relaxed">
              See how Colakin DeX Security scans your codebase, replays live exploits, and ships
              AST-verified patches in under 3 minutes.
            </p>

            <div className="space-y-1.5">
              <label className="block text-xs font-bold text-slate-700">Full Name</label>
              <input
                type="text"
                required
                value={name}
                onChange={(e) => setName(e.target.value)}
                placeholder="Alex Lee"
                className="w-full h-10 px-3.5 rounded-xl border border-slate-200 text-sm focus:outline-none focus:border-[#2563EB]"
              />
            </div>

            <div className="space-y-1.5">
              <label className="block text-xs font-bold text-slate-700">Work Email</label>
              <input
                type="email"
                required
                value={workEmail}
                onChange={(e) => setWorkEmail(e.target.value)}
                placeholder="alex@company.com"
                className="w-full h-10 px-3.5 rounded-xl border border-slate-200 text-sm focus:outline-none focus:border-[#2563EB]"
              />
            </div>

            <div className="space-y-1.5">
              <label className="block text-xs font-bold text-slate-700">Organization</label>
              <input
                type="text"
                value={company}
                onChange={(e) => setCompany(e.target.value)}
                placeholder="Example Co"
                className="w-full h-10 px-3.5 rounded-xl border border-slate-200 text-sm focus:outline-none focus:border-[#2563EB]"
              />
            </div>

            <div className="pt-2 flex items-center justify-between gap-3">
              <span className="inline-flex items-center gap-1.5 text-[11px] font-mono text-slate-500">
                <Terminal className="w-3.5 h-3.5 text-[#2563EB]" />
                30-min live technical walkthrough
              </span>
              <button
                type="submit"
                className="dex-pill-btn-primary text-white text-xs font-bold px-6 py-2.5 rounded-full cursor-pointer"
              >
                Request Demo
              </button>
            </div>
          </form>
        )}
      </div>
    </div>
  );
};
