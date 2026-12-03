import React, { useState, useCallback } from 'react';
import { LandingNavbar } from './LandingNavbar';
import { HeroAndProof } from './HeroAndProof';
import { AgentsAndSdlc } from './AgentsAndSdlc';
import { PillarsSection } from './PillarsSection';
import { TestimonialsAndPersonas } from './TestimonialsAndPersonas';
import { AppSecCoverageSections } from './AppSecCoverageSections';
import { IntegrationsAndFooter } from './IntegrationsAndFooter';
import {
  VideoWalkthroughModal,
  StoryModal,
  BookDemoModal,
} from './InteractiveModals';
import { RawCaptureModal } from './AnimatedDexScreens';
import type { TestimonialItem } from './landingData';

interface LandingPageProps {
  onLogin: () => void;
  onStartFree: () => void;
  isAuthenticated?: boolean;
  onOpenStudio?: () => void;
}

export const LandingPage: React.FC<LandingPageProps> = ({
  onLogin,
  onStartFree,
  isAuthenticated,
  onOpenStudio,
}) => {
  const [videoModal, setVideoModal] = useState<{
    isOpen: boolean;
    title: string;
    poster?: string;
  }>({ isOpen: false, title: '' });
  const [activeStory, setActiveStory] = useState<TestimonialItem | null>(null);
  const [demoModalOpen, setDemoModalOpen] = useState(false);
  const [rawCapture, setRawCapture] = useState<{ src: string | null; title: string }>({
    src: null,
    title: '',
  });

  const handleNavigateAnchor = useCallback((href: string) => {
    if (!href.startsWith('#')) return;
    const id = href.slice(1);
    const el = document.getElementById(id);
    if (el) {
      el.scrollIntoView({ behavior: 'smooth', block: 'start' });
    }
  }, []);

  const handleOpenVideo = useCallback((title: string, poster?: string) => {
    setVideoModal({ isOpen: true, title, poster });
  }, []);

  const handleExpandRaw = useCallback((src: string, title: string) => {
    setRawCapture({ src, title });
  }, []);

  const handlePrimaryAuth = useCallback(() => {
    if (isAuthenticated && onOpenStudio) {
      onOpenStudio();
    } else {
      onStartFree();
    }
  }, [isAuthenticated, onOpenStudio, onStartFree]);

  return (
    <div className="min-h-dvh bg-[#F8FAFC] text-[#0F172A] antialiased selection:bg-[#2563EB] selection:text-white">
      <LandingNavbar
        onLogin={onLogin}
        onStartFree={handlePrimaryAuth}
        onBookDemo={() => setDemoModalOpen(true)}
        onNavigateAnchor={handleNavigateAnchor}
        isAuthenticated={isAuthenticated}
        onOpenStudio={onOpenStudio}
      />

      <main>
        <HeroAndProof
          onStartFree={handlePrimaryAuth}
          onBookDemo={() => setDemoModalOpen(true)}
          onWatchWalkthrough={() =>
            handleOpenVideo(
              'What is Colakin DeX Security? Interactive Walkthrough',
              '/assets/dex-video-preview.png'
            )
          }
          onNavigateAnchor={handleNavigateAnchor}
          onExpandRaw={handleExpandRaw}
        />

        <AgentsAndSdlc onLaunchAgents={handlePrimaryAuth} />

        <PillarsSection
          onStartFree={handlePrimaryAuth}
          onBookDemo={() => setDemoModalOpen(true)}
          onExpandRaw={handleExpandRaw}
        />

        <TestimonialsAndPersonas
          onOpenVideo={handleOpenVideo}
          onOpenStory={(story) => setActiveStory(story)}
          onNavigateAnchor={handleNavigateAnchor}
          onStartFree={handlePrimaryAuth}
        />

        <AppSecCoverageSections
          onStartFree={handlePrimaryAuth}
          onBookDemo={() => setDemoModalOpen(true)}
        />

        <IntegrationsAndFooter
          onStartFree={handlePrimaryAuth}
          onBookDemo={() => setDemoModalOpen(true)}
          onNavigateAnchor={handleNavigateAnchor}
        />
      </main>

      <VideoWalkthroughModal
        isOpen={videoModal.isOpen}
        title={videoModal.title}
        posterImage={videoModal.poster}
        onClose={() => setVideoModal((prev) => ({ ...prev, isOpen: false }))}
        onStartFree={handlePrimaryAuth}
      />

      <StoryModal
        story={activeStory}
        onClose={() => setActiveStory(null)}
        onStartFree={handlePrimaryAuth}
      />

      <BookDemoModal
        isOpen={demoModalOpen}
        onClose={() => setDemoModalOpen(false)}
        onStartFree={handlePrimaryAuth}
      />

      <RawCaptureModal
        src={rawCapture.src}
        title={rawCapture.title}
        onClose={() => setRawCapture({ src: null, title: '' })}
      />
    </div>
  );
};
