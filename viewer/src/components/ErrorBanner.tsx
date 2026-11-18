import type { FC } from 'react'
import { Icon } from './Icon.tsx'
import { Button } from './Button.tsx'

export type ErrorBannerVariant = 'fatal' | 'partial'

export interface ErrorBannerProps {
  variant?: ErrorBannerVariant
  title?: string
  message: string
  lineNumbers?: number[]
  onDismiss?: () => void
  onContinue?: () => void
  className?: string
}

export const ErrorBanner: FC<ErrorBannerProps> = ({
  variant = 'fatal',
  title,
  message,
  lineNumbers = [],
  onDismiss,
  onContinue,
  className = '',
}) => {
  const isFatal = variant === 'fatal'
  const displayLines = lineNumbers.slice(0, 50)
  const hasMore = lineNumbers.length > 50

  const borderColor = isFatal ? 'border-[var(--color-danger)]' : 'border-[var(--color-tamper)]'
  const bgColor = isFatal ? 'bg-[rgba(248,81,73,0.08)]' : 'bg-[rgba(210,153,34,0.08)]'
  const iconColor = isFatal ? 'text-[var(--color-danger)]' : 'text-[var(--color-tamper)]'

  return (
    <div
      role="alert"
      className={`border rounded-[6px] p-4 ${borderColor} ${bgColor} ${className}`}
      data-variant={variant}
    >
      <div className="flex items-start justify-between gap-3">
        <div className="flex items-start gap-3">
          <div className={`mt-0.5 ${iconColor}`}>
            <Icon name="warning" size={18} />
          </div>
          <div>
            <h4 className="text-sm font-semibold text-[var(--color-text)] mb-1">
              {title || (isFatal ? 'Fatal parsing error' : 'Malformed lines detected')}
            </h4>
            <p className="text-sm text-[var(--color-text-muted)] leading-relaxed">
              {message}
            </p>

            {lineNumbers.length > 0 && (
              <div
                role="region"
                aria-label="Bad line numbers"
                tabIndex={0}
                className="mt-2 text-xs font-mono text-[var(--color-text-muted)] bg-[var(--color-surface)] p-2 rounded-[4px] border border-[var(--color-border)] max-h-24 overflow-y-auto focus:outline-none focus-visible:ring-1 focus-visible:ring-[var(--color-focus)]"
              >
                <span className="font-semibold text-[var(--color-text)]">
                  Bad line numbers ({lineNumbers.length}):{' '}
                </span>
                {displayLines.join(', ')}
                {hasMore && ` ... and ${lineNumbers.length - 50} more`}
              </div>
            )}

            {onContinue && !isFatal && (
              <div className="mt-3">
                <Button variant="ghost" onClick={onContinue}>
                  Continue with valid events
                </Button>
              </div>
            )}
          </div>
        </div>

        {onDismiss && (
          <Button
            variant="icon-only"
            aria-label="Dismiss error"
            onClick={onDismiss}
            className="text-[var(--color-text-muted)] hover:text-[var(--color-text)]"
          >
            <Icon name="close" size={14} />
          </Button>
        )}
      </div>
    </div>
  )
}
