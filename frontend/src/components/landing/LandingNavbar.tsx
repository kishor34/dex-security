import React, { useState, useEffect, useRef } from 'react';
import {
  ChevronDown,
  Menu,
  X,
  ArrowRight,
  ArrowUpRight,
  Check,
  Plus,
  Shield,
  Sparkles,
  LogIn,
} from 'lucide-react';
import {
  PLATFORM_MEGA_MENU,
  SOLUTIONS_MEGA_MENU,
  DEX_SECURITY_MEGA_MENU,
  OVERLAY_WHO_WE_ARE_LINKS,
  COLAKIN_OFFICES,
} from './landingData';

interface LandingNavbarProps {
  onLogin: () => void;
  onStartFree: () => void;
  onBookDemo: () => void;
  onNavigateAnchor: (href: string) => void;
  isAuthenticated?: boolean;
  onOpenStudio?: () => void;
}

type DesktopDropdownId = 'platform' | 'solutions' | 'dex-security' | null;

export const LandingNavbar: React.FC<LandingNavbarProps> = ({
  onLogin,
  onStartFree,
  onBookDemo,
  onNavigateAnchor,
  isAuthenticated,
  onOpenStudio,
}) => {
  const [openMenu, setOpenMenu] = useState<DesktopDropdownId>(null);
  const [overlayOpen, setOverlayOpen] = useState(false);
  const [mobileTab, setMobileTab] = useState<'what' | 'who'>('what');
  const [mobileAccordion, setMobileAccordion] = useState<string | null>('platform');
  const [scrolled, setScrolled] = useState(false);
  const navRef = useRef<HTMLElement>(null);

  useEffect(() => {
    const onScroll = () => setScrolled(window.scrollY > 18);
    window.addEventListener('scroll', onScroll, { passive: true });
    return () => window.removeEventListener('scroll', onScroll);
  }, []);

  useEffect(() => {
    const handleClickOutside = (e: MouseEvent) => {
      if (navRef.current && !navRef.current.contains(e.target as Node)) {
        setOpenMenu(null);
      }
    };
    document.addEventListener('mousedown', handleClickOutside);
    return () => document.removeEventListener('mousedown', handleClickOutside);
  }, []);

  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        setOpenMenu(null);
        setOverlayOpen(false);
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, []);

  const handleAction = (href: string) => {
    setOpenMenu(null);
    setOverlayOpen(false);
    if (href === '#book-demo') {
      onBookDemo();
      return;
    }
    onNavigateAnchor(href);
  };

  const pillBaseClass =
    'h-[42px] px-[18px] rounded-full text-[14px] font-medium text-[#26364f] flex items-center gap-1.5 transition-all duration-200 cursor-pointer border bg-white/92 border-[#2563EB]/15 shadow-[0_10px_26px_rgba(15,39,91,0.08),inset_0_1px_0_rgba(255,255,255,0.95)] hover:bg-white hover:border-[#2563EB]/30 hover:shadow-[0_14px_32px_rgba(15,39,91,0.11),0_0_0_4px_rgba(37,99,235,0.06)]';

  const renderTileIcon = (accent: 'blue' | 'yellow') => (
    <span
      className={`w-9 h-9 rounded-xl shrink-0 flex items-center justify-center shadow-sm ${
        accent === 'blue'
          ? 'bg-gradient-to-br from-[#2563EB] to-[#1E40AF] text-white'
          : 'bg-gradient-to-br from-[#FBBF24] to-[#F59E0B] text-[#0A1630]'
      }`}
    >
      {accent === 'blue' ? (
        <Shield className="w-4 h-4" />
      ) : (
        <Sparkles className="w-4 h-4" />
      )}
    </span>
  );

  return (
    <>
      {/* ── Colakin-Style Floating Header (96px Desktop / 76px Mobile) ────── */}
      <header
        ref={navRef}
        onMouseLeave={() => setOpenMenu(null)}
        style={{ fontFamily: "'DM Sans', 'Inter Tight', Arial, sans-serif" }}
        className={`sticky top-0 z-50 transition-all duration-200 ${
          scrolled
            ? 'bg-white/85 backdrop-blur-md shadow-[0_8px_30px_rgba(15,39,91,0.06)]'
            : 'bg-transparent'
        }`}
      >
        <div className="max-w-[1440px] mx-auto px-5 lg:px-7 h-[76px] lg:h-[96px] flex items-center justify-between gap-4">
          {/* Left: Official DeX Security Lockup Logo */}
          <a
            href="#top"
            onClick={(e) => {
              e.preventDefault();
              window.scrollTo({ top: 0, behavior: 'smooth' });
              setOpenMenu(null);
            }}
            className="flex items-center shrink-0 group focus-visible:outline-none"
            aria-label="Colakin DeX Security Home"
          >
            <img
              src="/assets/DeX-Security-lockup-light.svg"
              alt="DeX Security"
              className="h-[34px] lg:h-[42px] w-auto object-contain transition-transform group-hover:scale-[1.02]"
            />
          </a>

          {/* Center: 5 Colakin Floating White Nav Pills (Desktop >= 1024px) */}
          <nav
            className="hidden lg:flex items-center gap-3"
            aria-label="DeX Security Primary Navigation"
          >
            <button
              type="button"
              onMouseEnter={() => setOpenMenu('platform')}
              onClick={() => setOpenMenu(openMenu === 'platform' ? null : 'platform')}
              aria-expanded={openMenu === 'platform'}
              className={`${pillBaseClass} ${
                openMenu === 'platform'
                  ? '!bg-white !border-[#2563EB]/35 !shadow-[0_14px_32px_rgba(15,39,91,0.11),0_0_0_4px_rgba(37,99,235,0.06)] text-[#2563EB]'
                  : ''
              }`}
            >
              <span>Platform</span>
              <ChevronDown
                className={`w-3.5 h-3.5 transition-transform duration-200 ${
                  openMenu === 'platform' ? 'rotate-180 text-[#2563EB]' : 'text-[#26364f]/70'
                }`}
              />
            </button>

            <button
              type="button"
              onMouseEnter={() => setOpenMenu('solutions')}
              onClick={() => setOpenMenu(openMenu === 'solutions' ? null : 'solutions')}
              aria-expanded={openMenu === 'solutions'}
              className={`${pillBaseClass} ${
                openMenu === 'solutions'
                  ? '!bg-white !border-[#2563EB]/35 !shadow-[0_14px_32px_rgba(15,39,91,0.11),0_0_0_4px_rgba(37,99,235,0.06)] text-[#2563EB]'
                  : ''
              }`}
            >
              <span>Solutions</span>
              <ChevronDown
                className={`w-3.5 h-3.5 transition-transform duration-200 ${
                  openMenu === 'solutions' ? 'rotate-180 text-[#2563EB]' : 'text-[#26364f]/70'
                }`}
              />
            </button>

            <button
              type="button"
              onMouseEnter={() => setOpenMenu('dex-security')}
              onClick={() =>
                setOpenMenu(openMenu === 'dex-security' ? null : 'dex-security')
              }
              aria-expanded={openMenu === 'dex-security'}
              className={`${pillBaseClass} ${
                openMenu === 'dex-security'
                  ? '!bg-white !border-[#2563EB]/35 !shadow-[0_14px_32px_rgba(15,39,91,0.11),0_0_0_4px_rgba(37,99,235,0.06)] text-[#2563EB]'
                  : ''
              }`}
            >
              <span>DeX Security</span>
              <ChevronDown
                className={`w-3.5 h-3.5 transition-transform duration-200 ${
                  openMenu === 'dex-security'
                    ? 'rotate-180 text-[#2563EB]'
                    : 'text-[#26364f]/70'
                }`}
              />
            </button>

            <button
              type="button"
              onMouseEnter={() => setOpenMenu(null)}
              onClick={() => handleAction('#final-cta')}
              className={pillBaseClass}
            >
              Pricing
            </button>

            <button
              type="button"
              onMouseEnter={() => setOpenMenu(null)}
              onClick={() => handleAction('#use-cases')}
              className={pillBaseClass}
            >
              About Us
            </button>
          </nav>

          {/* Right: Quick Studio/Login + Signature Colakin Hamburger Button */}
          <div className="flex items-center gap-2.5 sm:gap-3 shrink-0">
            {isAuthenticated && onOpenStudio ? (
              <button
                type="button"
                onClick={onOpenStudio}
                className="hidden sm:inline-flex items-center gap-1.5 h-[42px] px-4 rounded-full bg-[#2563EB] hover:bg-[#1E40AF] text-white text-[13.5px] font-semibold shadow-[0_10px_24px_rgba(37,99,235,0.28)] transition-all cursor-pointer"
              >
                <span>Open Studio</span>
                <ArrowUpRight className="w-4 h-4" />
              </button>
            ) : (
              <>
                <button
                  type="button"
                  onClick={onLogin}
                  className="hidden sm:inline-flex items-center gap-1.5 h-[42px] px-4 rounded-full bg-white/92 border border-[#2563EB]/20 text-[#26364f] hover:text-[#2563EB] hover:border-[#2563EB]/40 text-[13.5px] font-semibold shadow-[0_10px_26px_rgba(15,39,91,0.06)] transition-all cursor-pointer"
                >
                  <LogIn className="w-3.5 h-3.5 text-[#2563EB]" />
                  <span>Login</span>
                </button>
                <button
                  type="button"
                  onClick={onStartFree}
                  className="hidden md:inline-flex items-center gap-1.5 h-[42px] px-4 rounded-full bg-[#2563EB] hover:bg-[#1E40AF] text-white text-[13.5px] font-semibold shadow-[0_10px_24px_rgba(37,99,235,0.28)] transition-all cursor-pointer"
                >
                  <span>Start for Free</span>
                </button>
              </>
            )}

            {/* Colakin Signature 42x42 Rounded-Square Blue-Border Hamburger */}
            <button
              type="button"
              onClick={() => {
                setOpenMenu(null);
                setOverlayOpen(true);
              }}
              aria-label="Open full navigation menu"
              className="w-[40px] h-[40px] lg:w-[42px] lg:h-[42px] rounded-xl bg-white border-[1.5px] border-[#2563EB] text-[#2563EB] hover:bg-blue-50 shadow-[0_8px_22px_rgba(37,99,235,0.14)] flex items-center justify-center transition-all cursor-pointer"
            >
              <Menu className="w-5 h-5 stroke-[2.2]" />
            </button>
          </div>
        </div>

        {/* ── Desktop Mega-Menu Dropdowns (Colakin White Rounded Card) ────── */}
        {openMenu && (
          <div className="hidden lg:block absolute left-0 right-0 top-[90px] px-7 z-40 animate-fade-in">
            <div className="max-w-[1340px] mx-auto rounded-[22px] bg-white border border-[#2563EB]/15 shadow-[0_24px_60px_rgba(15,39,91,0.14)] p-7">
              {openMenu === 'platform' && (
                <div className="grid grid-cols-12 gap-6 items-stretch">
                  <div className="col-span-9 grid grid-cols-3 gap-6">
                    {PLATFORM_MEGA_MENU.columns.map((col) => (
                      <div key={col.heading} className="space-y-3">
                        <div className="text-[11px] font-bold uppercase tracking-[0.12em] text-[#2563EB]">
                          {col.heading}
                        </div>
                        <div className="space-y-2">
                          {col.items.map((item) => (
                            <button
                              key={item.label}
                              type="button"
                              onClick={() => handleAction(item.href)}
                              className="w-full text-left p-2.5 rounded-xl hover:bg-[#F1F5F9] transition-colors flex items-start gap-3 group cursor-pointer"
                            >
                              {renderTileIcon(item.accent)}
                              <div className="min-w-0 flex-1">
                                <div className="text-[13.5px] font-bold text-[#0F172A] group-hover:text-[#2563EB] flex items-center justify-between gap-1">
                                  <span>{item.label}</span>
                                  <ArrowRight className="w-3.5 h-3.5 opacity-0 group-hover:opacity-100 transition-opacity text-[#2563EB] shrink-0" />
                                </div>
                                <p className="text-[12px] text-[#64748B] leading-snug mt-0.5 line-clamp-2">
                                  {item.description}
                                </p>
                              </div>
                            </button>
                          ))}
                        </div>
                      </div>
                    ))}
                  </div>

                  {/* Right Solid Blue Featured Card */}
                  <div className="col-span-3 rounded-2xl bg-gradient-to-br from-[#2563EB] to-[#1E40AF] p-6 text-white flex flex-col justify-between shadow-lg">
                    <div className="space-y-4">
                      <div className="w-10 h-10 rounded-xl bg-white flex items-center justify-center shadow-sm">
                        <img
                          src="/assets/DeX-Security-app-icon.svg"
                          alt="DeX Security"
                          className="w-7 h-7 object-contain"
                        />
                      </div>
                      <div className="text-[10.5px] font-bold tracking-[0.14em] text-[#FDE68A]">
                        {PLATFORM_MEGA_MENU.featureCard.eyebrow}
                      </div>
                      <h4
                        className="text-lg font-bold leading-snug"
                        style={{ fontFamily: "'Inter Tight', sans-serif" }}
                      >
                        {PLATFORM_MEGA_MENU.featureCard.title}
                      </h4>
                      <p className="text-xs text-blue-100 leading-relaxed">
                        {PLATFORM_MEGA_MENU.featureCard.description}
                      </p>
                      <ul className="space-y-2 pt-1">
                        {PLATFORM_MEGA_MENU.featureCard.bullets.map((b) => (
                          <li key={b} className="flex items-center gap-2 text-xs font-medium">
                            <Check className="w-3.5 h-3.5 text-[#FBBF24] shrink-0" />
                            <span>{b}</span>
                          </li>
                        ))}
                      </ul>
                    </div>

                    <div className="space-y-2 pt-5">
                      <button
                        type="button"
                        onClick={() => handleAction(PLATFORM_MEGA_MENU.featureCard.primaryHref)}
                        className="w-full py-2.5 px-4 rounded-xl bg-white text-[#1E40AF] hover:bg-blue-50 text-xs font-bold flex items-center justify-between cursor-pointer"
                      >
                        <span>{PLATFORM_MEGA_MENU.featureCard.primaryCta}</span>
                        <ArrowRight className="w-3.5 h-3.5" />
                      </button>
                      <button
                        type="button"
                        onClick={() => handleAction(PLATFORM_MEGA_MENU.featureCard.secondaryHref)}
                        className="w-full py-2.5 px-4 rounded-xl bg-white/15 hover:bg-white/25 text-white text-xs font-bold flex items-center justify-between cursor-pointer"
                      >
                        <span>{PLATFORM_MEGA_MENU.featureCard.secondaryCta}</span>
                        <ArrowRight className="w-3.5 h-3.5" />
                      </button>
                    </div>
                  </div>
                </div>
              )}

              {openMenu === 'solutions' && (
                <div className="grid grid-cols-12 gap-6 items-stretch">
                  {/* Left Blue Feature Card */}
                  <div className="col-span-4 rounded-2xl bg-gradient-to-br from-[#2563EB] to-[#1E40AF] p-6 text-white flex flex-col justify-between shadow-lg">
                    <div className="space-y-4">
                      <div className="text-[10.5px] font-bold uppercase tracking-[0.14em] text-[#FDE68A]">
                        {SOLUTIONS_MEGA_MENU.featureCard.eyebrow}
                      </div>
                      <h4
                        className="text-xl font-bold leading-snug"
                        style={{ fontFamily: "'Inter Tight', sans-serif" }}
                      >
                        {SOLUTIONS_MEGA_MENU.featureCard.title}
                      </h4>
                      <p className="text-xs text-blue-100 leading-relaxed">
                        {SOLUTIONS_MEGA_MENU.featureCard.description}
                      </p>
                      <ul className="space-y-2 pt-1">
                        {SOLUTIONS_MEGA_MENU.featureCard.bullets.map((b) => (
                          <li key={b} className="flex items-center gap-2 text-xs font-medium">
                            <Check className="w-3.5 h-3.5 text-[#FBBF24] shrink-0" />
                            <span>{b}</span>
                          </li>
                        ))}
                      </ul>
                    </div>
                    <button
                      type="button"
                      onClick={() => handleAction(SOLUTIONS_MEGA_MENU.featureCard.href)}
                      className="mt-5 w-full py-2.5 px-4 rounded-xl bg-white text-[#1E40AF] hover:bg-blue-50 text-xs font-bold flex items-center justify-between cursor-pointer"
                    >
                      <span>{SOLUTIONS_MEGA_MENU.featureCard.cta}</span>
                      <ArrowRight className="w-3.5 h-3.5" />
                    </button>
                  </div>

                  {/* 2 White Bordered Industry Cards */}
                  <div className="col-span-8 grid grid-cols-2 gap-5">
                    {SOLUTIONS_MEGA_MENU.cards.map((card) => (
                      <div
                        key={card.title}
                        className="rounded-2xl border border-slate-200 bg-[#F8FAFC] p-6 flex flex-col justify-between hover:border-[#2563EB]/40 transition-colors"
                      >
                        <div className="space-y-4">
                          {renderTileIcon('yellow')}
                          <h4 className="text-base font-extrabold text-[#0F172A]">{card.title}</h4>
                          <ul className="space-y-2.5">
                            {card.bullets.map((bullet) => (
                              <li
                                key={bullet}
                                className="flex items-start gap-2 text-xs text-[#475569] leading-relaxed"
                              >
                                <Check className="w-3.5 h-3.5 text-[#2563EB] mt-0.5 shrink-0" />
                                <span>{bullet}</span>
                              </li>
                            ))}
                          </ul>
                        </div>
                        <button
                          type="button"
                          onClick={() => handleAction(card.href)}
                          className="mt-5 inline-flex items-center gap-1.5 text-xs font-bold text-[#2563EB] hover:text-[#1E40AF] cursor-pointer"
                        >
                          <span>{card.cta}</span>
                          <ArrowRight className="w-3.5 h-3.5" />
                        </button>
                      </div>
                    ))}
                  </div>
                </div>
              )}

              {openMenu === 'dex-security' && (
                <div className="grid grid-cols-12 gap-6 items-stretch">
                  {/* Left Blue Feature Card */}
                  <div className="col-span-4 rounded-2xl bg-gradient-to-br from-[#2563EB] to-[#1E40AF] p-6 text-white flex flex-col justify-between shadow-lg">
                    <div className="space-y-4">
                      <div className="text-[10.5px] font-bold tracking-[0.14em] text-[#FDE68A]">
                        {DEX_SECURITY_MEGA_MENU.featureCard.eyebrow}
                      </div>
                      <h4
                        className="text-xl font-bold leading-snug"
                        style={{ fontFamily: "'Inter Tight', sans-serif" }}
                      >
                        {DEX_SECURITY_MEGA_MENU.featureCard.title}
                      </h4>
                      <p className="text-xs text-blue-100 leading-relaxed">
                        {DEX_SECURITY_MEGA_MENU.featureCard.description}
                      </p>
                      <ul className="space-y-2 pt-1">
                        {DEX_SECURITY_MEGA_MENU.featureCard.bullets.map((b) => (
                          <li key={b} className="flex items-center gap-2 text-xs font-medium">
                            <Check className="w-3.5 h-3.5 text-[#FBBF24] shrink-0" />
                            <span>{b}</span>
                          </li>
                        ))}
                      </ul>
                    </div>
                    <button
                      type="button"
                      onClick={() => handleAction(DEX_SECURITY_MEGA_MENU.featureCard.href)}
                      className="mt-5 w-full py-2.5 px-4 rounded-xl bg-white text-[#1E40AF] hover:bg-blue-50 text-xs font-bold flex items-center justify-between cursor-pointer"
                    >
                      <span>{DEX_SECURITY_MEGA_MENU.featureCard.cta}</span>
                      <ArrowRight className="w-3.5 h-3.5" />
                    </button>
                  </div>

                  {/* Right 2-Column Grid of Alternating Blue/Yellow Rows */}
                  <div className="col-span-8 grid grid-cols-2 gap-3 content-start">
                    {DEX_SECURITY_MEGA_MENU.links.map((item) => (
                      <button
                        key={item.label}
                        type="button"
                        onClick={() => handleAction(item.href)}
                        className="text-left p-3 rounded-xl border border-slate-100 hover:border-[#2563EB]/30 hover:bg-[#F8FAFC] transition-all flex items-start gap-3 group cursor-pointer"
                      >
                        {renderTileIcon(item.accent)}
                        <div className="min-w-0 flex-1">
                          <div className="text-[13.5px] font-bold text-[#0F172A] group-hover:text-[#2563EB] flex items-center justify-between gap-1">
                            <span>{item.label}</span>
                            <ArrowRight className="w-3.5 h-3.5 text-slate-400 group-hover:text-[#2563EB] shrink-0" />
                          </div>
                          <p className="text-[12px] text-[#64748B] leading-snug mt-0.5">
                            {item.description}
                          </p>
                        </div>
                      </button>
                    ))}
                  </div>
                </div>
              )}
            </div>
          </div>
        )}
      </header>

      {/* ── Colakin 50/50 Split-Panel Full-Screen Overlay (Desktop) & Full-Blue (Mobile) ── */}
      {overlayOpen && (
        <div
          className="fixed inset-0 z-[100] flex flex-col lg:grid lg:grid-cols-2 bg-white overflow-y-auto"
          style={{ fontFamily: "'DM Sans', 'Inter Tight', Arial, sans-serif" }}
          role="dialog"
          aria-modal="true"
          aria-label="DeX Security Navigation Overlay"
        >
          {/* Mobile Header Inside Overlay */}
          <div className="lg:hidden bg-gradient-to-br from-[#2563EB] to-[#1E40AF] text-white p-5 flex flex-col min-h-dvh">
            <div className="flex items-center justify-between pb-6">
              <img
                src="/assets/DeX-Security-lockup-dark.svg"
                alt="DeX Security"
                className="h-9 w-auto object-contain"
              />
              <button
                type="button"
                onClick={() => setOverlayOpen(false)}
                aria-label="Close menu"
                className="w-10 h-10 rounded-xl bg-white/15 border border-white/25 text-white flex items-center justify-center cursor-pointer"
              >
                <X className="w-5 h-5" />
              </button>
            </div>

            {/* Mobile 2-Tab Switcher with Yellow #FBBF24 Active Underline */}
            <div className="grid grid-cols-2 border-b border-white/20 mb-5">
              <button
                type="button"
                onClick={() => setMobileTab('what')}
                className={`pb-3 text-sm font-bold text-center border-b-2 transition-colors cursor-pointer ${
                  mobileTab === 'what'
                    ? 'border-[#FBBF24] text-white'
                    : 'border-transparent text-blue-100/75'
                }`}
              >
                What We Secure
              </button>
              <button
                type="button"
                onClick={() => setMobileTab('who')}
                className={`pb-3 text-sm font-bold text-center border-b-2 transition-colors cursor-pointer ${
                  mobileTab === 'who'
                    ? 'border-[#FBBF24] text-white'
                    : 'border-transparent text-blue-100/75'
                }`}
              >
                Who We Are
              </button>
            </div>

            {mobileTab === 'what' ? (
              <div className="space-y-3 flex-1">
                {[
                  {
                    id: 'platform',
                    title: 'Platform',
                    items: PLATFORM_MEGA_MENU.columns.flatMap((c) => c.items.slice(0, 3)),
                  },
                  {
                    id: 'solutions',
                    title: 'Solutions',
                    items: SOLUTIONS_MEGA_MENU.cards.map((c) => ({
                      label: c.title,
                      href: c.href,
                    })),
                  },
                  {
                    id: 'dex-security',
                    title: 'DeX Security Studio',
                    items: DEX_SECURITY_MEGA_MENU.links.slice(0, 5),
                  },
                ].map((group) => {
                  const isOpen = mobileAccordion === group.id;
                  return (
                    <div
                      key={group.id}
                      className="rounded-2xl border border-white/20 bg-white/10 overflow-hidden"
                    >
                      <button
                        type="button"
                        onClick={() => setMobileAccordion(isOpen ? null : group.id)}
                        className="w-full px-4 py-3.5 flex items-center justify-between text-base font-bold cursor-pointer"
                      >
                        <span>{group.title}</span>
                        {isOpen ? (
                          <X className="w-4 h-4 text-[#FBBF24]" />
                        ) : (
                          <Plus className="w-4 h-4 text-[#FBBF24]" />
                        )}
                      </button>
                      {isOpen && (
                        <div className="px-4 pb-3 space-y-2 border-t border-white/15 pt-2.5">
                          {group.items.map((item) => (
                            <button
                              key={item.label}
                              type="button"
                              onClick={() => handleAction(item.href)}
                              className="w-full text-left text-sm text-blue-50 hover:text-[#FBBF24] flex items-center justify-between py-1 cursor-pointer"
                            >
                              <span>{item.label}</span>
                              <ArrowRight className="w-3.5 h-3.5 text-[#FBBF24]" />
                            </button>
                          ))}
                        </div>
                      )}
                    </div>
                  );
                })}

                <button
                  type="button"
                  onClick={() => handleAction('#final-cta')}
                  className="w-full px-4 py-3.5 rounded-2xl border border-white/20 bg-white/10 flex items-center justify-between text-base font-bold cursor-pointer"
                >
                  <span>Pricing</span>
                  <ArrowRight className="w-4 h-4 text-[#FBBF24]" />
                </button>
              </div>
            ) : (
              <div className="space-y-3 flex-1">
                {OVERLAY_WHO_WE_ARE_LINKS.map((link) => (
                  <button
                    key={link.label}
                    type="button"
                    onClick={() => handleAction(link.href)}
                    className="w-full px-4 py-3 rounded-xl border border-white/20 bg-white/10 flex items-center justify-between text-sm font-semibold cursor-pointer"
                  >
                    <span>{link.label}</span>
                    <ArrowRight className="w-4 h-4 text-[#FBBF24]" />
                  </button>
                ))}
              </div>
            )}

            <div className="pt-6 grid grid-cols-2 gap-3">
              <button
                type="button"
                onClick={() => {
                  setOverlayOpen(false);
                  onLogin();
                }}
                className="py-3 rounded-full border border-white/35 text-sm font-bold text-white cursor-pointer"
              >
                Login
              </button>
              <button
                type="button"
                onClick={() => {
                  setOverlayOpen(false);
                  onStartFree();
                }}
                className="py-3 rounded-full bg-[#FBBF24] text-[#0A1630] text-sm font-extrabold cursor-pointer"
              >
                Start for Free
              </button>
            </div>
          </div>

          {/* Desktop Left 50%: Vibrant Royal Blue Gradient */}
          <div className="hidden lg:flex flex-col justify-between bg-gradient-to-br from-[#2563EB] to-[#1E40AF] text-white p-12 xl:p-16">
            <div className="space-y-10">
              <img
                src="/assets/DeX-Security-lockup-dark.svg"
                alt="DeX Security"
                className="h-11 w-auto object-contain"
              />

              <div className="space-y-5 max-w-lg">
                <h2
                  className="text-4xl font-semibold tracking-tight"
                  style={{ fontFamily: "'Inter Tight', sans-serif" }}
                >
                  What We Secure
                </h2>

                <div className="space-y-3">
                  {[
                    { label: 'Platform', href: '#pillars', icon: 'plus' },
                    { label: 'Solutions', href: '#use-cases', icon: 'plus' },
                    { label: 'DeX Security Studio', href: '#sdlc-pipeline', icon: 'plus' },
                    { label: 'Pricing', href: '#final-cta', icon: 'arrow' },
                  ].map((row) => (
                    <button
                      key={row.label}
                      type="button"
                      onClick={() => handleAction(row.href)}
                      className="w-full px-6 py-4 rounded-2xl border border-white/25 bg-white/10 hover:bg-white/18 transition-all flex items-center justify-between text-lg font-medium cursor-pointer"
                    >
                      <span>{row.label}</span>
                      {row.icon === 'plus' ? (
                        <Plus className="w-5 h-5 text-[#FBBF24]" />
                      ) : (
                        <ArrowRight className="w-5 h-5 text-[#FBBF24]" />
                      )}
                    </button>
                  ))}
                </div>
              </div>
            </div>

            <div className="flex items-center gap-3 pt-8">
              <button
                type="button"
                onClick={() => {
                  setOverlayOpen(false);
                  onStartFree();
                }}
                className="px-6 py-3 rounded-full bg-[#FBBF24] hover:bg-[#FDE68A] text-[#0A1630] font-bold text-sm cursor-pointer"
              >
                Start for Free
              </button>
              <button
                type="button"
                onClick={() => {
                  setOverlayOpen(false);
                  onLogin();
                }}
                className="px-6 py-3 rounded-full border border-white/35 hover:bg-white/10 text-white font-semibold text-sm cursor-pointer"
              >
                Login to Studio
              </button>
            </div>
          </div>

          {/* Desktop Right 50%: Crisp White */}
          <div className="hidden lg:flex flex-col justify-between bg-white text-[#0F172A] p-12 xl:p-16">
            <div>
              <div className="flex justify-end pb-6">
                <button
                  type="button"
                  onClick={() => setOverlayOpen(false)}
                  aria-label="Close menu"
                  className="w-11 h-11 rounded-xl border border-[#2563EB]/25 text-[#2563EB] hover:bg-blue-50 flex items-center justify-center cursor-pointer"
                >
                  <X className="w-5 h-5" />
                </button>
              </div>

              <div className="max-w-lg space-y-5">
                <h2
                  className="text-4xl font-semibold text-[#2563EB] tracking-tight"
                  style={{ fontFamily: "'Inter Tight', sans-serif" }}
                >
                  Who We Are
                </h2>

                <button
                  type="button"
                  onClick={() => handleAction('#use-cases')}
                  className="w-full px-5 py-4 rounded-2xl border border-slate-200 hover:border-[#2563EB]/40 hover:bg-[#F8FAFC] flex items-center justify-between text-base font-bold text-[#0F172A] cursor-pointer"
                >
                  <span>About Colakin DeX Security</span>
                  <ArrowRight className="w-4 h-4 text-[#2563EB]" />
                </button>

                <div className="divide-y divide-slate-100">
                  {OVERLAY_WHO_WE_ARE_LINKS.map((item) => (
                    <button
                      key={item.label}
                      type="button"
                      onClick={() => handleAction(item.href)}
                      className="w-full py-3.5 flex items-center justify-between text-[15px] font-medium text-[#334155] hover:text-[#2563EB] transition-colors cursor-pointer"
                    >
                      <span>{item.label}</span>
                      <ArrowRight className="w-4 h-4 text-slate-400" />
                    </button>
                  ))}
                </div>
              </div>
            </div>

            <div className="pt-8 border-t border-slate-200 grid grid-cols-3 gap-5 max-w-2xl">
              {COLAKIN_OFFICES.map((office) => (
                <div key={office.city} className="space-y-1">
                  <div className="text-[11px] font-bold uppercase tracking-wider text-[#2563EB]">
                    {office.city}
                  </div>
                  <p className="text-xs text-[#64748B] leading-relaxed">{office.address}</p>
                </div>
              ))}
            </div>
          </div>
        </div>
      )}
    </>
  );
};
