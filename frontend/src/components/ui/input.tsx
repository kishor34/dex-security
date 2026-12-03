import * as React from 'react';
import { cn } from '@/lib/utils';

export interface InputProps
  extends React.InputHTMLAttributes<HTMLInputElement> {
  icon?: React.ReactNode;
  rightIcon?: React.ReactNode;
  pill?: boolean;
}

const Input = React.forwardRef<HTMLInputElement, InputProps>(
  ({ className, type, icon, rightIcon, pill = false, ...props }, ref) => {
    const radiusClass = pill ? 'rounded-full' : 'rounded-2xl';

    if (icon || rightIcon) {
      return (
        <div className="relative flex items-center w-full">
          {icon && (
            <div className="absolute left-4 text-slate-400 pointer-events-none flex items-center justify-center shrink-0 z-10">
              {icon}
            </div>
          )}
          <input
            type={type}
            className={cn(
              'flex h-11 w-full border border-slate-200/90 bg-white/95 py-2.5 text-sm text-slate-900 shadow-2xs transition-all duration-200 placeholder:text-slate-400 focus-visible:outline-none focus-visible:border-dex-blue focus-visible:ring-4 focus-visible:ring-dex-blue/15 disabled:cursor-not-allowed disabled:opacity-50 disabled:bg-slate-50',
              radiusClass,
              className,
              icon && '!pl-12',
              rightIcon && '!pr-12'
            )}
            ref={ref}
            {...props}
          />
          {rightIcon && (
            <div className="absolute right-4 text-slate-400 flex items-center justify-center shrink-0 z-10">
              {rightIcon}
            </div>
          )}
        </div>
      );
    }

    return (
      <input
        type={type}
        className={cn(
          'flex h-11 w-full border border-slate-200/90 bg-white/95 px-4 py-2 text-sm text-slate-900 shadow-2xs transition-all duration-200 placeholder:text-slate-400 focus-visible:outline-none focus-visible:border-dex-blue focus-visible:ring-4 focus-visible:ring-dex-blue/15 disabled:cursor-not-allowed disabled:opacity-50 disabled:bg-slate-50',
          radiusClass,
          className
        )}
        ref={ref}
        {...props}
      />
    );
  }
);
Input.displayName = 'Input';

export { Input };
