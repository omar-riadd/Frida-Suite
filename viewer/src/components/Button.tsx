import type { ButtonHTMLAttributes, FC, ReactNode } from 'react'

type BaseButtonProps = ButtonHTMLAttributes<HTMLButtonElement> & {
  children?: ReactNode
  className?: string
}

interface StandardButtonProps extends BaseButtonProps {
  variant?: 'primary' | 'ghost'
  'aria-label'?: string
}

interface IconOnlyButtonProps extends BaseButtonProps {
  variant: 'icon-only'
  'aria-label': string
}

export type ButtonProps = StandardButtonProps | IconOnlyButtonProps

export const Button: FC<ButtonProps> = ({
  variant = 'primary',
  children,
  className = '',
  disabled = false,
  ...rest
}) => {
  const baseClasses =
    'inline-flex items-center justify-center font-medium rounded-[4px] cursor-pointer transition-colors duration-120 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[var(--color-accent)] disabled:cursor-not-allowed disabled:opacity-50 min-h-[32px]'

  let variantClasses = ''
  if (variant === 'primary') {
    variantClasses =
      'px-3.5 py-1.5 bg-[var(--color-accent)] text-[#0b0f14] font-semibold hover:opacity-90 active:opacity-100 disabled:hover:opacity-50'
  } else if (variant === 'ghost') {
    variantClasses =
      'px-3 py-1.5 bg-transparent text-[var(--color-text)] border border-[var(--color-border)] hover:bg-[var(--color-surface-2)] hover:border-[var(--color-text-muted)] disabled:hover:bg-transparent'
  } else if (variant === 'icon-only') {
    variantClasses =
      'p-1.5 min-w-[32px] bg-transparent text-[var(--color-text-muted)] hover:text-[var(--color-text)] hover:bg-[var(--color-surface-2)] rounded-[4px] border border-transparent hover:border-[var(--color-border)]'
  }

  return (
    <button
      type="button"
      className={`${baseClasses} ${variantClasses} ${className}`}
      disabled={disabled}
      {...rest}
    >
      {children}
    </button>
  )
}
