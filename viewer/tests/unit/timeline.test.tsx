import React from 'react';
import { describe, it, expect, vi, beforeAll, afterAll } from 'vitest';
import { render, screen, fireEvent, within } from '@testing-library/react';
import fs from 'node:fs';
import path from 'node:path';
import {
  formatTimestampLocal,
  formatTimestampUtc,
  shortHookName,
  formatCount,
} from '../../src/lib/format';
import { EventRow } from '../../src/features/timeline/EventRow';
import { Timeline } from '../../src/features/timeline/Timeline';
import { SessionProvider } from '../../src/state/session-store';
import { useSessionStore } from '../../src/state/session-context';
import { parseLines, type ParsedEvent, type ParseError } from '../../src/lib/parse';
import { extractSessionMeta, deriveStats } from '../../src/lib/stats';
import { DEFAULT_FILTERS, type SessionStoreState } from '../../src/state/session-reducer';

const fixturesDir = path.resolve(__dirname, '../../fixtures');

function loadFixture(name: string) {
  const filePath = path.join(fixturesDir, name);
  const content = fs.readFileSync(filePath, 'utf-8');
  const lines = content.split('\n');
  const { events, errors } = parseLines(lines);
  return { fileName: name, events, errors };
}

function createInitialState(
  fileName: string,
  events: ParsedEvent[],
  errors: ParseError[] = [],
  tab: 'overview' | 'timeline' = 'timeline',
): SessionStoreState {
  const meta = extractSessionMeta(fileName, events);
  const stats = deriveStats(events);
  return {
    session: {
      fileName,
      events,
      errors,
      meta,
      stats,
    },
    tab,
    filters: DEFAULT_FILTERS,
    selectedEventId: null,
  };
}

describe('Format utilities', () => {
  it('formatTimestampLocal formats valid ISO string to local HH:mm:ss.SSS', () => {
    const formatted = formatTimestampLocal('2026-10-30T10:15:03.123Z');
    // Checks that it produced HH:MM:SS.mmm format
    expect(formatted).toMatch(/^\d{2}:\d{2}:\d{2}\.\d{3}$/);
  });

  it('formatTimestampLocal falls back to raw string on invalid date', () => {
    expect(formatTimestampLocal('invalid-date')).toBe('invalid-date');
  });

  it('formatTimestampUtc produces UTC tooltip string', () => {
    const formatted = formatTimestampUtc('2026-10-30T10:15:03.123Z');
    expect(formatted).toBe('UTC: 2026-10-30T10:15:03.123Z');
  });

  it('shortHookName strips category prefix', () => {
    expect(shortHookName('crypto.cipher_init')).toBe('cipher_init');
    expect(shortHookName('tamper.root_check')).toBe('root_check');
    expect(shortHookName('standalone_hook')).toBe('standalone_hook');
  });

  it('formatCount adds thousands separators', () => {
    expect(formatCount(0)).toBe('0');
    expect(formatCount(1204)).toBe('1,204');
    expect(formatCount(50000)).toBe('50,000');
  });
});

describe('EventRow component', () => {
  const mockEvent: ParsedEvent = {
    id: 42,
    timestamp: '2026-10-30T10:15:03.123Z',
    hook: 'crypto.cipher_init',
    class: 'javax.crypto.Cipher',
    method: 'init',
    args: { opmode: 'ENCRYPT' },
  };

  it('renders timestamp with UTC tooltip, category badge, and short hook name', () => {
    const onSelect = vi.fn();
    render(
      <EventRow
        event={mockEvent}
        index={5}
        totalCount={100}
        isSelected={false}
        onSelect={onSelect}
      />,
    );

    const row = screen.getByRole('option');
    expect(row).toBeTruthy();
    expect(row.getAttribute('id')).toBe('event-row-42');
    expect(row.getAttribute('aria-selected')).toBe('false');
    expect(row.getAttribute('aria-posinset')).toBe('6');
    expect(row.getAttribute('aria-setsize')).toBe('100');

    // Tooltip with UTC time
    const timeEl = screen.getByTitle(/^UTC: 2026-10-30/);
    expect(timeEl).toBeTruthy();

    // Category badge
    expect(screen.getByText('crypto')).toBeTruthy();

    // Short hook name
    expect(screen.getByText('cipher_init')).toBeTruthy();

    // Target summary
    expect(screen.getByText('javax.crypto.Cipher.init')).toBeTruthy();

    // Clicking fires onSelect with event ID
    fireEvent.click(row);
    expect(onSelect).toHaveBeenCalledWith(42);
  });

  it('positions itself from numeric virtualizer props', () => {
    render(
      <EventRow
        event={mockEvent}
        index={3}
        totalCount={10}
        isSelected={false}
        onSelect={vi.fn()}
        virtualStart={84}
        virtualSize={28}
      />,
    );
    const row = screen.getByRole('option');
    expect(row.style.position).toBe('absolute');
    expect(row.style.height).toBe('28px');
    expect(row.style.transform).toBe('translateY(84px)');
  });

  it('renders selected visual state and aria-selected="true"', () => {
    const onSelect = vi.fn();
    render(
      <EventRow
        event={mockEvent}
        index={0}
        totalCount={1}
        isSelected={true}
        onSelect={onSelect}
      />,
    );

    const row = screen.getByRole('option');
    expect(row.getAttribute('aria-selected')).toBe('true');
    expect(row.className).toContain('border-l-accent');
    expect(row.className).toContain('bg-surface-2');
  });
});

describe('Timeline component', () => {
  beforeAll(() => {
    vi.spyOn(HTMLElement.prototype, 'clientHeight', 'get').mockReturnValue(600);
    vi.spyOn(HTMLElement.prototype, 'clientWidth', 'get').mockReturnValue(800);
  });

  afterAll(() => {
    vi.restoreAllMocks();
  });

  it('renders empty state when session has 0 events', () => {
    const initialValue = createInitialState('empty.jsonl', []);
    render(
      <SessionProvider initialValue={initialValue}>
        <Timeline />
      </SessionProvider>,
    );

    expect(screen.getByText(/No events recorded/i)).toBeTruthy();
  });

  it('renders virtualized events list and live count for small.jsonl', () => {
    const { fileName, events } = loadFixture('small.jsonl');
    const initialValue = createInitialState(fileName, events);

    render(
      <SessionProvider initialValue={initialValue}>
        <Timeline />
      </SessionProvider>,
    );

    // Live announcer with total count
    expect(screen.getByRole('status').textContent).toContain(`${events.length} events`);

    // Listbox container exists with accessible attributes
    const listbox = screen.getByRole('listbox', { name: /events timeline/i });
    expect(listbox).toBeTruthy();
    expect(listbox.getAttribute('tabIndex')).toBe('0');

    // Virtual items rendered inside events timeline listbox
    const rows = within(listbox).getAllByRole('option');
    expect(rows.length).toBeGreaterThan(0);

    // Clicking an item selects it
    fireEvent.click(rows[0]);
    expect(rows[0].getAttribute('aria-selected')).toBe('true');
    expect(listbox.getAttribute('aria-activedescendant')).toBe(rows[0].getAttribute('id'));
  });

  it('supports keyboard navigation via ArrowDown, ArrowUp, Home, End, j, k', () => {
    const { fileName, events } = loadFixture('small.jsonl');
    const initialValue = createInitialState(fileName, events);

    render(
      <SessionProvider initialValue={initialValue}>
        <Timeline />
      </SessionProvider>,
    );

    const listbox = screen.getByRole('listbox', { name: /events timeline/i });

    // Press ArrowDown to select first item
    fireEvent.keyDown(listbox, { key: 'ArrowDown' });
    let options = within(listbox).getAllByRole('option');
    expect(options[0].getAttribute('aria-selected')).toBe('true');

    // Press 'j' to select second item
    fireEvent.keyDown(listbox, { key: 'j' });
    options = within(listbox).getAllByRole('option');
    expect(options[1].getAttribute('aria-selected')).toBe('true');

    // Press 'k' to move back to first item
    fireEvent.keyDown(listbox, { key: 'k' });
    options = within(listbox).getAllByRole('option');
    expect(options[0].getAttribute('aria-selected')).toBe('true');

    // Press End to move to last item
    fireEvent.keyDown(listbox, { key: 'End' });
    expect(listbox.getAttribute('aria-activedescendant')).toBe(
      `event-row-${events[events.length - 1].id}`,
    );

    // Press Home to move to first item
    fireEvent.keyDown(listbox, { key: 'Home' });
    expect(listbox.getAttribute('aria-activedescendant')).toBe(`event-row-${events[0].id}`);
  });

  it('renders no-results empty state with Clear filters action when filtering matches nothing', () => {
    const { fileName, events } = loadFixture('small.jsonl');
    const initialValue = createInitialState(fileName, events);

    // Component to inject a non-matching filter
    const FilterInjector: React.FC = () => {
      const { setFilter } = useSessionStore();
      return (
        <button
          data-testid="filter-button"
          onClick={() => setFilter({ text: 'this-string-definitely-does-not-exist-in-fixture' })}
        >
          Apply Non-Matching Filter
        </button>
      );
    };

    render(
      <SessionProvider initialValue={initialValue}>
        <FilterInjector />
        <Timeline />
      </SessionProvider>,
    );

    // Apply filter
    fireEvent.click(screen.getByTestId('filter-button'));

    // Should now show no-results empty state
    expect(screen.getByText(/No matching events/i)).toBeTruthy();
    expect(screen.getByRole('status').textContent).toContain(`Showing 0 of ${events.length} events`);

    // Click "Clear filters" button in empty state or filter bar
    const clearButton = screen.getAllByRole('button', { name: /clear filters/i })[0];
    fireEvent.click(clearButton);

    // Events list restored
    expect(screen.getByRole('listbox', { name: /events timeline/i })).toBeTruthy();
    expect(screen.getByRole('status').textContent).toContain(`${events.length} events`);
  });

  it('drops a selection that the new filter hides (no phantom detail / activedescendant)', () => {
    const { fileName, events } = loadFixture('small.jsonl');
    const initialValue = createInitialState(fileName, events);

    const TamperOnly: React.FC = () => {
      const { setFilter } = useSessionStore();
      return (
        <button data-testid="tamper-only" onClick={() => setFilter({ categories: ['tamper'] })}>
          tamper only
        </button>
      );
    };

    render(
      <SessionProvider initialValue={initialValue}>
        <TamperOnly />
        <Timeline />
      </SessionProvider>,
    );

    const listbox = screen.getByRole('listbox', { name: /events timeline/i });
    // First event is session.start (category "session"), which the tamper filter hides
    fireEvent.keyDown(listbox, { key: 'Home' });
    expect(listbox.getAttribute('aria-activedescendant')).toBe(`event-row-${events[0].id}`);

    fireEvent.click(screen.getByTestId('tamper-only'));

    const filteredListbox = screen.getByRole('listbox', { name: /events timeline/i });
    expect(filteredListbox.getAttribute('aria-activedescendant')).toBeNull();
    expect(screen.queryByRole('region', { name: /event details/i })).toBeNull();

    // Keyboard navigation now starts from the first visible (filtered) event
    fireEvent.keyDown(filteredListbox, { key: 'ArrowDown' });
    const firstTamper = events.find((e) => e.hook.startsWith('tamper.'))!;
    expect(filteredListbox.getAttribute('aria-activedescendant')).toBe(
      `event-row-${firstTamper.id}`,
    );
  });

  it('Escape in the search box clears the search without closing the detail pane', () => {
    const { fileName, events } = loadFixture('small.jsonl');
    const aesEvent = events.find((e) => e.hook === 'crypto.cipher_getinstance')!;
    const initialValue: SessionStoreState = {
      ...createInitialState(fileName, events),
      filters: { ...DEFAULT_FILTERS, text: 'AES' },
      selectedEventId: aesEvent.id,
    };

    render(
      <SessionProvider initialValue={initialValue}>
        <Timeline />
      </SessionProvider>,
    );

    expect(screen.getByRole('region', { name: /event details/i })).toBeTruthy();
    const input = screen.getByRole('textbox', { name: /search/i }) as HTMLInputElement;
    input.focus();
    fireEvent.keyDown(input, { key: 'Escape' });

    expect(input.value).toBe('');
    // Selection survives: the detail pane is still open on the same event
    expect(screen.getByRole('region', { name: /event details/i })).toBeTruthy();
    expect(
      screen.getByRole('listbox', { name: /events timeline/i }).getAttribute('aria-activedescendant'),
    ).toBe(`event-row-${aesEvent.id}`);

    // Escape outside the search box still closes the pane
    fireEvent.keyDown(document.body, { key: 'Escape' });
    expect(screen.queryByRole('region', { name: /event details/i })).toBeNull();
  });

  it('renders fewer than 50 DOM rows for a 10,000-event session (virtualization budget)', () => {
    const syntheticEvents: ParsedEvent[] = Array.from({ length: 10000 }, (_, i) => ({
      id: i + 1,
      timestamp: new Date(1700000000000 + i * 1000).toISOString(),
      hook: 'crypto.cipher_init',
      class: 'javax.crypto.Cipher',
      method: 'init',
      args: { opmode: 'ENCRYPT' },
    }));

    const initialValue = createInitialState('virtual.jsonl', syntheticEvents);

    render(
      <SessionProvider initialValue={initialValue}>
        <Timeline />
      </SessionProvider>,
    );

    // Listbox displays 10,000 events
    expect(screen.getByRole('status').textContent).toContain('10,000 events');

    // DOM row count is capped by virtualizer (< 50 rows)
    const listbox = screen.getByRole('listbox', { name: /events timeline/i });
    const domRows = within(listbox).getAllByRole('option');
    expect(domRows.length).toBeLessThan(50);
    expect(domRows.length).toBeGreaterThanOrEqual(20);

    // Selecting a row updates state
    fireEvent.click(domRows[2]);
    expect(domRows[2].getAttribute('aria-selected')).toBe('true');
  });
});
