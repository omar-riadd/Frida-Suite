import type { FC, SVGProps } from 'react'

export type IconName =
  | 'upload'
  | 'close'
  | 'copy'
  | 'check'
  | 'warning'
  | 'chevron'
  | 'search'
  | 'lock'
  | 'download'

export interface IconProps extends SVGProps<SVGSVGElement> {
  name: IconName
  className?: string
  size?: number
}

export const Icon: FC<IconProps> = ({
  name,
  className = '',
  size = 16,
  'aria-hidden': ariaHidden = true,
  ...rest
}) => {
  const commonProps = {
    width: size,
    height: size,
    viewBox: '0 0 24 24',
    fill: 'none',
    stroke: 'currentColor',
    strokeWidth: 2,
    strokeLinecap: 'round' as const,
    strokeLinejoin: 'round' as const,
    className,
    'aria-hidden': ariaHidden,
    ...rest,
  }

  switch (name) {
    case 'upload':
      return (
        <svg {...commonProps} data-testid="icon-upload">
          <path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4" />
          <polyline points="17 8 12 3 7 8" />
          <line x1="12" y1="3" x2="12" y2="15" />
        </svg>
      )
    case 'close':
      return (
        <svg {...commonProps} data-testid="icon-close">
          <line x1="18" y1="6" x2="6" y2="18" />
          <line x1="6" y1="6" x2="18" y2="18" />
        </svg>
      )
    case 'copy':
      return (
        <svg {...commonProps} data-testid="icon-copy">
          <rect x="9" y="9" width="13" height="13" rx="2" ry="2" />
          <path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1" />
        </svg>
      )
    case 'check':
      return (
        <svg {...commonProps} data-testid="icon-check">
          <polyline points="20 6 9 17 4 12" />
        </svg>
      )
    case 'warning':
      return (
        <svg {...commonProps} data-testid="icon-warning">
          <path d="M10.29 3.86L1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z" />
          <line x1="12" y1="9" x2="12" y2="13" />
          <line x1="12" y1="17" x2="12.01" y2="17" />
        </svg>
      )
    case 'chevron':
      return (
        <svg {...commonProps} data-testid="icon-chevron">
          <polyline points="6 9 12 15 18 9" />
        </svg>
      )
    case 'search':
      return (
        <svg {...commonProps} data-testid="icon-search">
          <circle cx="11" cy="11" r="8" />
          <line x1="21" y1="21" x2="16.65" y2="16.65" />
        </svg>
      )
    case 'lock':
      return (
        <svg {...commonProps} data-testid="icon-lock">
          <rect x="3" y="11" width="18" height="11" rx="2" ry="2" />
          <path d="M7 11V7a5 5 0 0 1 10 0v4" />
        </svg>
      )
    case 'download':
      return (
        <svg {...commonProps} data-testid="icon-download">
          <path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4" />
          <polyline points="7 10 12 15 17 10" />
          <line x1="12" y1="15" x2="12" y2="3" />
        </svg>
      )
  }
}
