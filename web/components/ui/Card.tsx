// web/components/ui/Card.tsx
import { type HTMLAttributes, forwardRef } from 'react';

interface CardProps extends HTMLAttributes<HTMLDivElement> {
  surface?: 1 | 2;
  noPadding?: boolean;
}

export const Card = forwardRef<HTMLDivElement, CardProps>(
  ({ surface = 1, noPadding, className, children, ...props }, ref) => (
    <div
      ref={ref}
      className={`rounded-xl border border-soc-border ${surface === 1 ? 'bg-soc-surface' : 'bg-soc-surface-2'} ${noPadding ? '' : 'p-5'} ${className ?? ''}`}
      {...props}
    >
      {children}
    </div>
  )
);

Card.displayName = 'Card';

interface CardHeaderProps extends HTMLAttributes<HTMLDivElement> {
  title: string;
  subtitle?: string;
  action?: React.ReactNode;
}

export function CardHeader({ title, subtitle, action, className, ...props }: CardHeaderProps) {
  return (
    <div className={`flex items-start justify-between gap-4 mb-4 ${className ?? ''}`} {...props}>
      <div>
        <h3 className="text-sm font-medium text-slate-100">{title}</h3>
        {subtitle && <p className="text-xs text-slate-400 mt-1">{subtitle}</p>}
      </div>
      {action}
    </div>
  );
}
