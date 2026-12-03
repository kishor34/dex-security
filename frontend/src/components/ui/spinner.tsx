import * as React from 'react';
import { cn } from '@/lib/utils';

export interface SpinnerProps extends React.ProgressHTMLAttributes<HTMLProgressElement> {
  /** Diameter in pixels. */
  size?: number;
  /** Ring stroke thickness in pixels. */
  thickness?: number;
  /** Visual color tone tailored to dark/colored vs light surfaces. */
  tone?: 'primary' | 'light';
  /** Hide from assistive technology when paired with an explicit button label + aria-busy. */
  decorative?: boolean;
}

/**
 * Indeterminate activity spinner built on a native `<progress>` element.
 */
const Spinner = React.forwardRef<HTMLProgressElement, SpinnerProps>(
  ({ className, size = 16, thickness = 2, tone = 'primary', decorative = false, style, ...props }, ref) => {
    const spinnerStyle = {
      '--size': `${size}px`,
      '--thickness': `${thickness}px`,
      ...(tone === 'light'
        ? {
            '--spinner-color': '#ffffff',
            '--track-color': 'rgba(255, 255, 255, 0.28)',
          }
        : {}),
      ...style,
    } as React.CSSProperties;

    return (
      <progress
        ref={ref}
        aria-hidden={decorative ? true : undefined}
        aria-label={decorative ? undefined : props['aria-label'] ?? 'Loading'}
        className={cn('loading-spinner', className)}
        style={spinnerStyle}
        {...props}
      />
    );
  }
);
Spinner.displayName = 'Spinner';

export { Spinner };
