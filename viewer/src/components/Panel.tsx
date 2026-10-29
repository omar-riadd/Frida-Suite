import type { FC, HTMLAttributes, ReactNode } from 'react'

export type PanelVariant = 'default' | 'warning'

export interface PanelProps extends HTMLAttributes<HTMLDivElement> {
  variant?: PanelVariant
  children: ReactNode
  className?: string
}

export const Panel: FC<PanelProps> = ({
  variant = 'default',
  children,
  className = '',
  ...rest
}) => {
  const baseClasses =
    'bg-[var(--color-surface)] border border-[var(--color-border)] rounded-[6px] p-4 text-[var(--color-text)]'
  const variantClasses =
    variant === 'warning'
      ? 'border-l-4 border-l-[var(--color-tamper)] bg-[rgba(210,153,34,0.04)]'
      : ''

  return (
    <div
      className={`${baseClasses} ${variantClasses} ${className}`}
      data-variant={variant}
      {...rest}
    >
      {children}
    </div>
  )
}
