import * as React from 'react';
import { Slot } from '@radix-ui/react-slot';
import { cva, type VariantProps } from 'class-variance-authority';
import { Loader2 } from 'lucide-react';
import { cn } from '@/lib/utils';

const buttonVariants = cva(
  'inline-flex items-center justify-center whitespace-nowrap text-sm font-semibold transition-all duration-200 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-dex-blue/40 focus-visible:ring-offset-2 disabled:pointer-events-none disabled:opacity-50 select-none cursor-pointer',
  {
    variants: {
      variant: {
        default:
          'bg-dex-blue text-white shadow-sm shadow-blue-500/20 hover:bg-dex-blue-hover active:scale-[0.98]',
        destructive:
          'bg-rose-600 text-white shadow-sm shadow-rose-500/20 hover:bg-rose-700 active:scale-[0.98]',
        outline:
          'border border-slate-200/90 bg-white/90 shadow-2xs hover:bg-slate-50 hover:text-slate-900 hover:border-slate-300 active:scale-[0.98]',
        secondary:
          'bg-slate-100 text-slate-900 shadow-2xs hover:bg-slate-200/80 active:scale-[0.98]',
        ghost:
          'hover:bg-slate-100/80 hover:text-slate-900 active:scale-[0.98]',
        link:
          'text-dex-blue underline-offset-4 hover:underline',
        gradient:
          'bg-dex-blue hover:bg-dex-blue-hover text-white shadow-md shadow-blue-500/20 active:scale-[0.98]',
        soft:
          'bg-blue-50 text-dex-blue border border-blue-200/60 hover:bg-blue-100/80 active:scale-[0.98]',
      },
      size: {
        default: 'h-10 px-5 py-2 rounded-2xl',
        curved: 'h-10 px-4.5 py-2 rounded-2xl',
        xs: 'h-7 rounded-xl px-3 text-xs',
        sm: 'h-9.5 rounded-xl px-4 py-1.5 text-xs font-semibold',
        lg: 'h-12 rounded-2xl px-7 text-base font-bold shadow-md',
        icon: 'h-9 w-9 rounded-xl',
      },
    },
    defaultVariants: {
      variant: 'default',
      size: 'default',
    },
  }
);

export interface ButtonProps
  extends React.ButtonHTMLAttributes<HTMLButtonElement>,
    VariantProps<typeof buttonVariants> {
  asChild?: boolean;
  loading?: boolean;
}

const Button = React.forwardRef<HTMLButtonElement, ButtonProps>(
  ({ className, variant, size, asChild = false, loading = false, children, disabled, ...props }, ref) => {
    const Comp = asChild ? Slot : 'button';
    return (
      <Comp
        className={cn(buttonVariants({ variant, size, className }))}
        ref={ref}
        disabled={disabled || loading}
        {...props}
      >
        {loading && <Loader2 className="w-4 h-4 mr-2 animate-spin" />}
        {children}
      </Comp>
    );
  }
);
Button.displayName = 'Button';

export { Button, buttonVariants };
