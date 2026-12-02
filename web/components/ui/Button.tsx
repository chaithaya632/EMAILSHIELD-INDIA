// web/components/ui/Button.tsx
import { type ButtonHTMLAttributes, forwardRef } from 'react';

type Variant = 'primary' | 'secondary' | 'ghost' | 'danger' | 'success';
type Size = 'sm' | 'md' | 'lg';

interface ButtonProps extends ButtonHTMLAttributes<HTMLButtonElement> {
  variant?: Variant;
  size?: Size;
  loading?: boolean;
}

const variantClasses: Record<Variant, string> = {
  primary: 'bg-accent hover:bg-accent-hover text-[#06141a] border-transparent shadow-[inset_0_1px_0_rgba(255,255,255,0.16)]',
  secondary: 'bg-soc-surface-2 hover:bg-soc-surface-3 text-slate-100 border-soc-border-light',
  ghost: 'bg-transparent hover:bg-soc-surface-2 text-slate-300 border-transparent',
  danger: 'bg-severity-critical-bg hover:bg-severity-critical text-slate-100 border-severity-critical/40',
  success: 'bg-severity-clean-bg hover:bg-severity-clean text-slate-100 border-severity-clean/40',
};

const sizeClasses: Record<Size, string> = {
  sm: 'text-xs px-3 py-2 gap-2 h-8',
  md: 'text-sm px-4 py-2 gap-2 h-9',
  lg: 'text-sm px-5 py-3 gap-2 h-11',
};

export const Button = forwardRef<HTMLButtonElement, ButtonProps>(
  ({ variant = 'secondary', size = 'md', loading, type = 'button', className, children, disabled, ...props }, ref) => (
    <button
      ref={ref}
      type={type}
      disabled={disabled || loading}
      className={`inline-flex items-center justify-center rounded-lg border font-medium transition-[background-color,color,border-color,transform] duration-150 ease-[cubic-bezier(0.22,1,0.36,1)] active:scale-[0.98] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-accent/50 disabled:opacity-50 disabled:cursor-not-allowed disabled:active:scale-100 ${variantClasses[variant]} ${sizeClasses[size]} ${className ?? ''}`}
      {...props}
    >
      {loading && (
        <span className="h-3.5 w-3.5 border-2 border-current border-t-transparent rounded-full animate-spin" />
      )}
      {children}
    </button>
  )
);

Button.displayName = 'Button';
