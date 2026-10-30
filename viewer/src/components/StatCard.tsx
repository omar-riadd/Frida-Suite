import type { FC, ReactNode } from 'react';
import { Badge, type BadgeVariant } from './Badge';
import { formatCount } from '../lib/format';

export interface StatCardProps {
  title: string;
  value: number | string;
  badgeVariant?: BadgeVariant;
  subtitle?: string;
  icon?: ReactNode;
  onClick?: () => void;
  className?: string;
}

export const StatCard: FC<StatCardProps> = ({
  title,
  value,
  badgeVariant,
  subtitle,
  icon,
  onClick,
  className = '',
}) => {
  const isClickable = typeof onClick === 'function';
  const displayValue = typeof value === 'number' ? formatCount(value) : value;

  const content = (
    <div className="flex flex-col gap-2">
      <div className="flex items-center justify-between gap-2">
        <span className="text-xs font-mono uppercase tracking-wider text-[var(--color-text-muted)]">
          {title}
        </span>
        {badgeVariant && (
          <Badge variant={badgeVariant} className="text-[10px] py-0 px-1.5">
            {badgeVariant.toUpperCase()}
          </Badge>
        )}
        {icon && <div className="text-[var(--color-text-muted)]">{icon}</div>}
      </div>

      <div className="text-2xl font-bold font-mono tracking-tight text-[var(--color-text)]">
        {displayValue}
      </div>

      {subtitle && (
        <p className="text-xs text-[var(--color-text-muted)]">{subtitle}</p>
      )}
    </div>
  );

  const containerClasses = `p-4 rounded-[6px] border border-[var(--color-border)] bg-[var(--color-surface)] text-left transition-colors duration-120 ${
    isClickable
      ? 'cursor-pointer hover:border-[var(--color-text-muted)] hover:bg-[var(--color-surface-2)] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[var(--color-accent)]'
      : ''
  } ${className}`;

  if (isClickable) {
    return (
      <button
        type="button"
        onClick={onClick}
        className={containerClasses}
        aria-label={`${title}: ${displayValue}. Click to view in timeline.`}
      >
        {content}
      </button>
    );
  }

  return <div className={containerClasses}>{content}</div>;
};
