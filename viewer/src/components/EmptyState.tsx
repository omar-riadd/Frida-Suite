import type { FC, ReactNode } from 'react'
import { Icon } from './Icon.tsx'

export type EmptyStateVariant = 'no-events' | 'no-results' | 'none-selected'

export interface EmptyStateProps {
  variant?: EmptyStateVariant
  title?: string
  description?: string
  action?: ReactNode
  className?: string
}

const defaultContent: Record<
  EmptyStateVariant,
  { title: string; description: string; icon: 'search' | 'close' | 'warning' }
> = {
  'no-events': {
    title: 'No events found',
    description: 'The loaded session file contains no recorded events.',
    icon: 'warning',
  },
  'no-results': {
    title: 'No matching events',
    description: 'No events match the current filter criteria.',
    icon: 'search',
  },
  'none-selected': {
    title: 'No event selected',
    description: 'Select an event from the timeline to inspect arguments and stack trace.',
    icon: 'search',
  },
}

export const EmptyState: FC<EmptyStateProps> = ({
  variant = 'no-events',
  title,
  description,
  action,
  className = '',
}) => {
  const content = defaultContent[variant]

  return (
    <div
      className={`flex flex-col items-center justify-center p-8 text-center text-[var(--color-text-muted)] ${className}`}
      data-variant={variant}
    >
      <div className="mb-3 p-3 rounded-full bg-[var(--color-surface-2)] text-[var(--color-text-muted)] border border-[var(--color-border)]">
        <Icon name={content.icon} size={20} />
      </div>
      <h3 className="text-base font-semibold text-[var(--color-text)] mb-1">
        {title || content.title}
      </h3>
      <p className="text-sm max-w-sm mb-4 text-[var(--color-text-muted)]">
        {description || content.description}
      </p>
      {action && <div className="mt-2">{action}</div>}
    </div>
  )
}
