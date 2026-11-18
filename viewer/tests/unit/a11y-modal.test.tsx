import React, { useRef, useState } from 'react';
import fs from 'node:fs';
import path from 'node:path';
import { afterAll, afterEach, beforeAll, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, within } from '@testing-library/react';
import { ModalDialog } from '../../src/components/ModalDialog';
import { Timeline } from '../../src/features/timeline/Timeline';
import { parseLines } from '../../src/lib/parse';
import { deriveStats, extractSessionMeta } from '../../src/lib/stats';
import { SessionProvider } from '../../src/state/session-store';
import { DEFAULT_FILTERS, type SessionStoreState } from '../../src/state/session-reducer';

const fixturesDir = path.resolve(__dirname, '../../fixtures');

function stateFor(name: string, tab: 'overview' | 'timeline'): SessionStoreState {
  const content = fs.readFileSync(path.join(fixturesDir, name), 'utf8');
  const { events } = parseLines(content.split('\n'));
  return {
    session: {
      fileName: name,
      events,
      errors: [],
      meta: extractSessionMeta(name, events),
      stats: deriveStats(events),
    },
    tab,
    filters: DEFAULT_FILTERS,
    selectedEventId: null,
  };
}

describe('ModalDialog', () => {
  const Harness: React.FC<{ onClose?: () => void }> = ({ onClose }) => {
    const [open, setOpen] = useState(false);
    const openerRef = useRef<HTMLButtonElement>(null);
    const close = () => {
      onClose?.();
      setOpen(false);
    };
    return (
      <>
        <button ref={openerRef} onClick={() => setOpen(true)}>
          open
        </button>
        {open && (
          <ModalDialog label="Test dialog" onClose={close} returnFocusRef={openerRef}>
            <button>first</button>
            <input aria-label="middle" />
            <button>last</button>
          </ModalDialog>
        )}
      </>
    );
  };

  it('moves focus inside on open and traps Tab / Shift+Tab', () => {
    render(<Harness />);
    const opener = screen.getByRole('button', { name: 'open' });
    opener.focus();
    fireEvent.click(opener);

    const dialog = screen.getByRole('dialog', { name: 'Test dialog' });
    const first = within(dialog).getByRole('button', { name: 'first' });
    const last = within(dialog).getByRole('button', { name: 'last' });
    expect(document.activeElement).toBe(first);

    // Shift+Tab on the first element wraps to the last
    fireEvent.keyDown(first, { key: 'Tab', shiftKey: true });
    expect(document.activeElement).toBe(last);

    // Tab on the last element wraps to the first
    fireEvent.keyDown(last, { key: 'Tab' });
    expect(document.activeElement).toBe(first);
  });

  it('closes on Escape and returns focus to the opener', () => {
    const onClose = vi.fn();
    render(<Harness onClose={onClose} />);
    const opener = screen.getByRole('button', { name: 'open' });
    opener.focus();
    fireEvent.click(opener);

    fireEvent.keyDown(document.activeElement!, { key: 'Escape' });
    expect(onClose).toHaveBeenCalledTimes(1);
    expect(screen.queryByRole('dialog')).toBeNull();
    expect(document.activeElement).toBe(opener);
  });

  it('closes on backdrop click but not on clicks inside the panel', () => {
    const onClose = vi.fn();
    render(<Harness onClose={onClose} />);
    fireEvent.click(screen.getByRole('button', { name: 'open' }));

    const dialog = screen.getByRole('dialog');
    fireEvent.click(within(dialog).getByRole('button', { name: 'first' }));
    expect(onClose).not.toHaveBeenCalled();

    fireEvent.click(dialog);
    expect(onClose).toHaveBeenCalledTimes(1);
  });
});

describe('Timeline detail modal (< lg viewport)', () => {
  const originalMatchMedia = window.matchMedia;

  beforeAll(() => {
    vi.spyOn(HTMLElement.prototype, 'clientHeight', 'get').mockReturnValue(600);
    vi.spyOn(HTMLElement.prototype, 'clientWidth', 'get').mockReturnValue(800);
  });

  afterEach(() => {
    window.matchMedia = originalMatchMedia;
  });

  afterAll(() => {
    vi.restoreAllMocks();
  });

  function mockViewport(isDesktop: boolean) {
    window.matchMedia = ((query: string) => ({
      matches: isDesktop,
      media: query,
      onchange: null,
      addEventListener: () => {},
      removeEventListener: () => {},
      addListener: () => {},
      removeListener: () => {},
      dispatchEvent: () => false,
    })) as unknown as typeof window.matchMedia;
  }

  it('opens a focus-trapped modal on mobile and returns focus to the list on Escape', () => {
    mockViewport(false);
    render(
      <SessionProvider initialValue={stateFor('small.jsonl', 'timeline')}>
        <Timeline />
      </SessionProvider>,
    );

    const listbox = screen.getByRole('listbox', { name: /events timeline/i });
    listbox.focus();
    fireEvent.keyDown(listbox, { key: 'ArrowDown' });

    const dialog = screen.getByRole('dialog', { name: /event detail overlay/i });
    expect(dialog.getAttribute('aria-modal')).toBe('true');
    expect(dialog.contains(document.activeElement)).toBe(true);
    // Only one detail view is rendered (no hidden duplicate side pane)
    expect(screen.getAllByRole('region', { name: /event details/i })).toHaveLength(1);

    fireEvent.keyDown(document.activeElement!, { key: 'Escape' });
    expect(screen.queryByRole('dialog')).toBeNull();
    expect(document.activeElement).toBe(listbox);
  });

  it('renders the side pane and no dialog on desktop', () => {
    mockViewport(true);
    render(
      <SessionProvider initialValue={stateFor('small.jsonl', 'timeline')}>
        <Timeline />
      </SessionProvider>,
    );
    const listbox = screen.getByRole('listbox', { name: /events timeline/i });
    fireEvent.keyDown(listbox, { key: 'ArrowDown' });

    expect(screen.queryByRole('dialog')).toBeNull();
    expect(screen.getAllByRole('region', { name: /event details/i })).toHaveLength(1);
  });
});
