import type { FC } from 'react'

export interface ProgressBarProps {
  progress: number // 0 to 100
  label?: string
  className?: string
}

export const ProgressBar: FC<ProgressBarProps> = ({
  progress,
  label = 'Loading progress',
  className = '',
}) => {
  const clamped = Math.min(100, Math.max(0, Math.round(progress)))

  return (
    <div className={`w-full ${className}`}>
      <div className="flex justify-between items-center mb-1 text-xs text-[var(--color-text-muted)] font-mono">
        <span>{label}</span>
        <span>{clamped}%</span>
      </div>
      <div
        className="w-full h-1.5 bg-[var(--color-surface-2)] rounded-[4px] overflow-hidden border border-[var(--color-border)]"
        role="progressbar"
        aria-valuenow={clamped}
        aria-valuemin={0}
        aria-valuemax={100}
        aria-label={label}
      >
        <div
          className="h-full bg-[var(--color-accent)] transition-all duration-150 ease-out"
          style={{ width: `${clamped}%` }}
        />
      </div>
    </div>
  )
}
