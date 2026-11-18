import React from 'react'
import { describe, it, expect, vi } from 'vitest'
import { render, screen, fireEvent } from '@testing-library/react'
import { Icon, type IconName } from '../../src/components/Icon.tsx'
import { Button } from '../../src/components/Button.tsx'
import { Badge, type BadgeVariant } from '../../src/components/Badge.tsx'
import { Panel } from '../../src/components/Panel.tsx'
import { EmptyState, type EmptyStateVariant } from '../../src/components/EmptyState.tsx'
import { ProgressBar } from '../../src/components/ProgressBar.tsx'
import { ErrorBanner } from '../../src/components/ErrorBanner.tsx'

describe('Icon component', () => {
  const iconNames: IconName[] = [
    'upload',
    'close',
    'copy',
    'check',
    'warning',
    'chevron',
    'search',
    'lock',
  ]

  it.each(iconNames)('renders icon: %s', (name) => {
    const { container } = render(<Icon name={name} />)
    const svg = container.querySelector('svg')
    expect(svg).toBeTruthy()
    expect(svg?.getAttribute('data-testid')).toBe(`icon-${name}`)
  })
})

describe('Button component', () => {
  it('renders primary variant by default', () => {
    render(<Button>Click me</Button>)
    const button = screen.getByRole('button', { name: /click me/i })
    expect(button).toBeTruthy()
    expect(button.className).toContain('bg-[var(--color-accent)]')
  })

  it('renders ghost variant', () => {
    render(<Button variant="ghost">Cancel</Button>)
    const button = screen.getByRole('button', { name: /cancel/i })
    expect(button.className).toContain('bg-transparent')
  })

  it('renders icon-only variant with mandatory aria-label', () => {
    render(
      <Button variant="icon-only" aria-label="Copy key">
        <Icon name="copy" />
      </Button>,
    )
    const button = screen.getByRole('button', { name: /copy key/i })
    expect(button).toBeTruthy()
  })

  it('handles click events when enabled', () => {
    const handleClick = vi.fn()
    render(<Button onClick={handleClick}>Click</Button>)
    fireEvent.click(screen.getByRole('button', { name: /click/i }))
    expect(handleClick).toHaveBeenCalledTimes(1)
  })

  it('does not fire click when disabled', () => {
    const handleClick = vi.fn()
    render(
      <Button disabled onClick={handleClick}>
        Disabled
      </Button>,
    )
    const button = screen.getByRole('button', { name: /disabled/i }) as HTMLButtonElement
    expect(button.disabled).toBe(true)
    fireEvent.click(button)
    expect(handleClick).not.toHaveBeenCalled()
  })
})

describe('Badge component', () => {
  const variants: BadgeVariant[] = [
    'crypto',
    'tamper',
    'session',
    'other',
    'warning',
    'danger',
  ]

  it.each(variants)('renders %s badge variant', (variant) => {
    render(<Badge variant={variant}>{variant.toUpperCase()}</Badge>)
    const badge = screen.getByText(variant.toUpperCase())
    expect(badge).toBeTruthy()
    expect(badge.getAttribute('data-variant')).toBe(variant)
  })
})

describe('Panel component', () => {
  it('renders default panel', () => {
    render(<Panel>Default content</Panel>)
    const panel = screen.getByText('Default content')
    expect(panel.getAttribute('data-variant')).toBe('default')
    expect(panel.className).toContain('bg-[var(--color-surface)]')
  })

  it('renders warning panel with amber highlight border', () => {
    render(<Panel variant="warning">Warning notice</Panel>)
    const panel = screen.getByText('Warning notice')
    expect(panel.getAttribute('data-variant')).toBe('warning')
    expect(panel.className).toContain('border-l-4')
    expect(panel.className).toContain('border-l-[var(--color-tamper)]')
  })
})

describe('EmptyState component', () => {
  const variants: EmptyStateVariant[] = ['no-events', 'no-results', 'none-selected']

  it.each(variants)('renders empty state variant %s', (variant) => {
    const { container } = render(<EmptyState variant={variant} />)
    const el = container.querySelector('[data-variant]')
    expect(el?.getAttribute('data-variant')).toBe(variant)
  })

  it('renders custom title, description, and action button', () => {
    render(
      <EmptyState
        title="Custom empty title"
        description="Custom description text"
        action={<Button variant="ghost">Retry</Button>}
      />,
    )
    expect(screen.getByText('Custom empty title')).toBeTruthy()
    expect(screen.getByText('Custom description text')).toBeTruthy()
    expect(screen.getByRole('button', { name: /retry/i })).toBeTruthy()
  })
})

describe('ProgressBar component', () => {
  it('renders progressbar with correct accessibility attributes and clamped percentage', () => {
    render(<ProgressBar progress={42.7} label="Parsing session" />)
    const bar = screen.getByRole('progressbar', { name: /parsing session/i })
    expect(bar).toBeTruthy()
    expect(bar.getAttribute('aria-valuenow')).toBe('43')
    expect(bar.getAttribute('aria-valuemin')).toBe('0')
    expect(bar.getAttribute('aria-valuemax')).toBe('100')
    expect(screen.getByText('43%')).toBeTruthy()
  })

  it('clamps values below 0 and above 100', () => {
    const { rerender } = render(<ProgressBar progress={-10} />)
    let bar = screen.getByRole('progressbar')
    expect(bar.getAttribute('aria-valuenow')).toBe('0')

    rerender(<ProgressBar progress={150} />)
    bar = screen.getByRole('progressbar')
    expect(bar.getAttribute('aria-valuenow')).toBe('100')
  })
})

describe('ErrorBanner component', () => {
  it('renders fatal error banner', () => {
    render(
      <ErrorBanner
        variant="fatal"
        title="Failed to parse file"
        message="The file contains invalid JSON Lines data."
      />,
    )
    const alert = screen.getByRole('alert')
    expect(alert.getAttribute('data-variant')).toBe('fatal')
    expect(screen.getByText('Failed to parse file')).toBeTruthy()
    expect(screen.getByText('The file contains invalid JSON Lines data.')).toBeTruthy()
  })

  it('renders partial error banner with line numbers and continue button', () => {
    const handleContinue = vi.fn()
    const badLines = [4, 12, 19]

    render(
      <ErrorBanner
        variant="partial"
        message="Some lines could not be parsed."
        lineNumbers={badLines}
        onContinue={handleContinue}
      />,
    )

    expect(screen.getByText(/bad line numbers \(3\):/i)).toBeTruthy()
    expect(screen.getByText(/4, 12, 19/i)).toBeTruthy()
    // The scrollable list is a named, keyboard-focusable region
    expect(
      screen.getByRole('region', { name: /bad line numbers/i }).getAttribute('tabindex'),
    ).toBe('0')

    const continueBtn = screen.getByRole('button', {
      name: /continue with valid events/i,
    })
    fireEvent.click(continueBtn)
    expect(handleContinue).toHaveBeenCalledTimes(1)
  })

  it('handles dismiss action', () => {
    const handleDismiss = vi.fn()
    render(
      <ErrorBanner
        message="Notice error"
        onDismiss={handleDismiss}
      />,
    )

    const dismissBtn = screen.getByRole('button', { name: /dismiss error/i })
    fireEvent.click(dismissBtn)
    expect(handleDismiss).toHaveBeenCalledTimes(1)
  })
})
