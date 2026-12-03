/**
 * Enterprise Scroll Management Utility for DeX QA Studio
 * 
 * Ensures consistent, cross-browser, and cross-platform scroll resets across
 * view transitions, project openings, and session switches.
 */

export interface ScrollResetOptions {
  /** Vertical scroll target in pixels, defaults to 0 */
  top?: number;
  /** Horizontal scroll target in pixels, defaults to 0 */
  left?: number;
  /** Scroll behavior, defaults to 'instant' for screen transitions */
  behavior?: ScrollBehavior;
  /** Whether to immediately execute synchronously before DOM repaint, defaults to true */
  immediate?: boolean;
}

/**
 * Perform a clean, cross-browser scroll reset to (top, left).
 * Covers window, documentElement, document.body, and root layout containers.
 */
function applyScroll(top = 0, left = 0, behavior: ScrollBehavior = 'instant'): void {
  // 1. Standard Window Scroll API
  try {
    if (typeof window !== 'undefined' && typeof window.scrollTo === 'function') {
      window.scrollTo({
        top,
        left,
        behavior,
      });
    }
  } catch {
    // Legacy fallback
    try {
      if (typeof window !== 'undefined') {
        window.scrollTo(left, top);
      }
    } catch {}
  }

  // 2. Document & HTML Elements Fallback (handles quirks mode and CSS overflow containers)
  if (typeof document !== 'undefined') {
    if (document.documentElement) {
      document.documentElement.scrollTop = top;
      document.documentElement.scrollLeft = left;
    }
    if (document.body) {
      document.body.scrollTop = top;
      document.body.scrollLeft = left;
    }

    // 3. Fallback for potential container scroll roots
    const rootEl = document.getElementById('root');
    if (rootEl && rootEl.scrollTop > 0) {
      rootEl.scrollTop = top;
      rootEl.scrollLeft = left;
    }

    const mainEl = document.querySelector('main');
    if (mainEl && mainEl.scrollTop > 0) {
      mainEl.scrollTop = top;
      mainEl.scrollLeft = left;
    }
  }
}

/**
 * Resets the scroll position cleanly to the top of the viewport.
 * Uses immediate synchronous reset and schedules requestAnimationFrame passes
 * to guarantee layout reconciliation does not restore stale scroll state.
 */
export function resetScroll(options: ScrollResetOptions = {}): void {
  const {
    top = 0,
    left = 0,
    behavior = 'instant' as ScrollBehavior,
    immediate = true,
  } = options;

  if (immediate) {
    applyScroll(top, left, behavior);
  }

  // Schedule follow-up resets across browser paint frames
  if (typeof window !== 'undefined' && typeof window.requestAnimationFrame === 'function') {
    window.requestAnimationFrame(() => {
      applyScroll(top, left, behavior);

      // Double-tick for React reconciliation and layout calculation
      window.requestAnimationFrame(() => {
        applyScroll(top, left, behavior);
      });
    });
  }
}

/**
 * Smoothly scrolls to the top of the viewport (ideal for in-page subtab changes).
 */
export function scrollToTopSmooth(top = 0): void {
  resetScroll({
    top,
    left: 0,
    behavior: 'smooth',
    immediate: false,
  });
}
