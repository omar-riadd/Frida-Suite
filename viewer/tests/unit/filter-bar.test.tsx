import React from 'react';
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { render, screen, fireEvent, act } from '@testing-library/react';
import fs from 'node:fs';
import path from 'node:path';
import { FilterBar } from '../../src/features/timeline/FilterBar';
import { SessionProvider } from '../../src/state/session-store';
import { useSessionStore } from '../../src/state/session-context';
import { parseLines, type ParsedEvent } from '../../src/lib/parse';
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
  initialFilters = DEFAULT_FILTERS,
): SessionStoreState {
  const meta = extractSessionMeta(fileName, events);
  const stats = deriveStats(events);
  return {
    session: {
      fileName,
      events,
      errors: [],
      meta,
      stats,
    },
    tab: 'timeline',
    filters: initialFilters,
    selectedEventId: null,
  };
}

describe('FilterBar component', () => {
  beforeEach(() => {
    vi.useFakeTimers();
  });

  afterEach(() => {
    vi.useRealTimers();
  });

  it('debounces text search by 150ms before updating store filters', () => {
    const { fileName, events } = loadFixture('small.jsonl');
    const initialValue = createInitialState(fileName, events);

    // Spy component to monitor store filter text
    const StoreObserver: React.FC = () => {
      const { state } = useSessionStore();
      return <div data-testid="active-filter-text">{state.filters.text}</div>;
    };

    render(
      <SessionProvider initialValue={initialValue}>
        <FilterBar />
        <StoreObserver />
      </SessionProvider>,
    );

    const input = screen.getByRole('textbox', { name: /search/i }) as HTMLInputElement;
    expect(input.value).toBe('');

    // Type query
    fireEvent.change(input, { target: { value: 'Cipher' } });
    expect(input.value).toBe('Cipher');

    // Immediately, store filter should not have changed yet (debounce pending)
    expect(screen.getByTestId('active-filter-text').textContent).toBe('');

    // Advance 100ms (still pending)
    act(() => {
      vi.advanceTimersByTime(100);
    });
    expect(screen.getByTestId('active-filter-text').textContent).toBe('');

    // Advance remaining 60ms (crosses 150ms threshold)
    act(() => {
      vi.advanceTimersByTime(60);
    });
    expect(screen.getByTestId('active-filter-text').textContent).toBe('Cipher');
  });

  it('clears text search and updates filter on Escape key in input', () => {
    const { fileName, events } = loadFixture('small.jsonl');
    const initialValue = createInitialState(fileName, events, {
      ...DEFAULT_FILTERS,
      text: 'initial-query',
    });

    const StoreObserver: React.FC = () => {
      const { state } = useSessionStore();
      return <div data-testid="active-filter-text">{state.filters.text}</div>;
    };

    render(
      <SessionProvider initialValue={initialValue}>
        <FilterBar />
        <StoreObserver />
      </SessionProvider>,
    );

    const input = screen.getByRole('textbox', { name: /search/i }) as HTMLInputElement;
    expect(input.value).toBe('initial-query');

    // Press Escape
    fireEvent.keyDown(input, { key: 'Escape' });

    expect(input.value).toBe('');
    expect(screen.getByTestId('active-filter-text').textContent).toBe('');
  });

  it('clears text search when clicking the clear icon button', () => {
    const { fileName, events } = loadFixture('small.jsonl');
    const initialValue = createInitialState(fileName, events, {
      ...DEFAULT_FILTERS,
      text: 'test',
    });

    render(
      <SessionProvider initialValue={initialValue}>
        <FilterBar />
      </SessionProvider>,
    );

    const clearBtn = screen.getByRole('button', { name: /clear search text/i });
    expect(clearBtn).toBeTruthy();

    fireEvent.click(clearBtn);

    const input = screen.getByRole('textbox', { name: /search/i }) as HTMLInputElement;
    expect(input.value).toBe('');
  });

  it('focuses search input when global "/" is pressed outside input elements', () => {
    const { fileName, events } = loadFixture('small.jsonl');
    const initialValue = createInitialState(fileName, events);

    render(
      <SessionProvider initialValue={initialValue}>
        <FilterBar />
      </SessionProvider>,
    );

    const input = screen.getByRole('textbox', { name: /search/i });

    // Global '/' key event on window
    fireEvent.keyDown(window, { key: '/' });

    expect(document.activeElement).toBe(input);
  });

  it('ignores "/" while focus is inside an open modal dialog', () => {
    const { fileName, events } = loadFixture('small.jsonl');
    const initialValue = createInitialState(fileName, events);

    render(
      <SessionProvider initialValue={initialValue}>
        <FilterBar />
        <div role="dialog" aria-modal="true" aria-label="overlay">
          <button>inside</button>
        </div>
      </SessionProvider>,
    );

    const inside = screen.getByRole('button', { name: 'inside' });
    inside.focus();
    fireEvent.keyDown(inside, { key: '/' });

    expect(document.activeElement).toBe(inside);
  });

  it('toggles category filters with aria-pressed state', () => {
    const { fileName, events } = loadFixture('small.jsonl');
    const initialValue = createInitialState(fileName, events);

    const StoreObserver: React.FC = () => {
      const { state } = useSessionStore();
      return <div data-testid="active-cats">{state.filters.categories.join(',')}</div>;
    };

    render(
      <SessionProvider initialValue={initialValue}>
        <FilterBar />
        <StoreObserver />
      </SessionProvider>,
    );

    const cryptoBtn = screen.getByRole('button', { name: /^crypto$/i });
    const tamperBtn = screen.getByRole('button', { name: /^tamper$/i });

    expect(cryptoBtn.getAttribute('aria-pressed')).toBe('false');
    expect(tamperBtn.getAttribute('aria-pressed')).toBe('false');

    // Click crypto
    fireEvent.click(cryptoBtn);
    expect(cryptoBtn.getAttribute('aria-pressed')).toBe('true');
    expect(screen.getByTestId('active-cats').textContent).toBe('crypto');

    // Click tamper
    fireEvent.click(tamperBtn);
    expect(tamperBtn.getAttribute('aria-pressed')).toBe('true');
    expect(screen.getByTestId('active-cats').textContent).toBe('crypto,tamper');

    // Toggle crypto off
    fireEvent.click(cryptoBtn);
    expect(cryptoBtn.getAttribute('aria-pressed')).toBe('false');
    expect(screen.getByTestId('active-cats').textContent).toBe('tamper');
  });

  it('populates native hook multi-select and updates filter selection', () => {
    const { fileName, events } = loadFixture('small.jsonl');
    const initialValue = createInitialState(fileName, events);

    const StoreObserver: React.FC = () => {
      const { state } = useSessionStore();
      return <div data-testid="active-hooks">{state.filters.hooks.join(',')}</div>;
    };

    render(
      <SessionProvider initialValue={initialValue}>
        <FilterBar />
        <StoreObserver />
      </SessionProvider>,
    );

    const select = screen.getByRole('listbox', { name: /filter by hooks/i }) as HTMLSelectElement;
    expect(select).toBeTruthy();
    expect(select.multiple).toBe(true);

    // Options exist and include hooks from small.jsonl
    const optionElements = Array.from(select.options);
    expect(optionElements.length).toBeGreaterThan(0);
    const hasCipherInit = optionElements.some((opt) => opt.value === 'crypto.cipher_init');
    expect(hasCipherInit).toBe(true);

    // Select options
    optionElements.forEach((opt) => {
      opt.selected = opt.value === 'crypto.cipher_init';
    });
    fireEvent.change(select);

    expect(screen.getByTestId('active-hooks').textContent).toBe('crypto.cipher_init');
  });

  it('renders Clear filters button when filters are active and clears all filters on click', () => {
    const { fileName, events } = loadFixture('small.jsonl');
    const initialValue = createInitialState(fileName, events, {
      text: 'active-search',
      categories: ['crypto'],
      hooks: ['crypto.cipher_init'],
    });

    const StoreObserver: React.FC = () => {
      const { state } = useSessionStore();
      return (
        <div>
          <div data-testid="text">{state.filters.text}</div>
          <div data-testid="cats">{state.filters.categories.join(',')}</div>
          <div data-testid="hooks">{state.filters.hooks.join(',')}</div>
        </div>
      );
    };

    render(
      <SessionProvider initialValue={initialValue}>
        <FilterBar />
        <StoreObserver />
      </SessionProvider>,
    );

    const clearButton = screen.getByRole('button', { name: /^clear filters$/i });
    expect(clearButton).toBeTruthy();

    fireEvent.click(clearButton);

    expect(screen.getByTestId('text').textContent).toBe('');
    expect(screen.getByTestId('cats').textContent).toBe('');
    expect(screen.getByTestId('hooks').textContent).toBe('');

    // Clear filters button should now disappear
    expect(screen.queryByRole('button', { name: /^clear filters$/i })).toBeNull();
  });
});
