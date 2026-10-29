import type { FC, ReactNode } from 'react'

export type BadgeVariant =
  | 'crypto'
  | 'tamper'
  | 'session'
  | 'other'
  | 'warning'
  | 'danger'

export interface BadgeProps {
  variant?: BadgeVariant
  children: ReactNode
  className?: string
}

const variantStyles: Record<BadgeVariant, string> = {
  crypto: 'text-[var(--color-crypto)] bg-[rgba(57,197,207,0.12)] border-[rgba(57,197,207,0.35)]',
  tamper: 'text-[var(--color-tamper)] bg-[rgba(210,153,34,0.12)] border-[rgba(210,153,34,0.35)]',
  session: 'text-[var(--color-session)] bg-[rgba(165,180,252,0.12)] border-[rgba(165,180,252,0.35)]',
  other: 'text-[var(--color-text-muted)] bg-[rgba(154,167,180,0.12)] border-[rgba(154,167,180,0.35)]',
  warning: 'text-[var(--color-tamper)] bg-[rgba(210,153,34,0.16)] border-[rgba(210,153,34,0.45)]',
  danger: 'text-[var(--color-danger)] bg-[rgba(248,81,73,0.16)] border-[rgba(248,81,73,0.45)]',
}

export const Badge: FC<BadgeProps> = ({
  variant = 'other',
  children,
  className = '',
}) => {
  return (
    <span
      className={`inline-flex items-center px-1.5 py-0.5 text-xs font-mono font-medium rounded-[4px] border ${variantStyles[variant]} ${className}`}
      data-variant={variant}
    >
      {children}
    </span>
  )
}
