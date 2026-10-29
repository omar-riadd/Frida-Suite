import React from 'react';
import fs from 'node:fs';
import path from 'node:path';
import { fireEvent, render, screen } from '@testing-library/react';
import { describe, expect, it } from 'vitest';
import { StatCard } from '../../src/components/StatCard';
import { Tabs } from '../../src/components/Tabs';
import { Overview } from '../../src/features/overview/Overview';
import { parseLines, type ParsedEvent } from '../../src/lib/parse';
import { extractSessionMeta, deriveStats } from '../../src/lib/stats';
import { SessionProvider } from '../../src/state/session-store';
import { useSessionStore } from '../../src/state/session-context';
import { DEFAULT_FILTERS, type SessionStoreState } from '../../src/state/session-reducer';

describe('Tabs Component', () => {
  it('renders tab buttons with accessible attributes and count badges', () => {
    const tabs = [
      { id: 'overview', label: 'Overview' },
      { id: 'timeline', label: 'Timeline', count: 42 },
    ];
    let selected = 'overview';
    const handleChange = (id: string) => {
      selected = id;
    };

    const { rerender } = render(
      <Tabs tabs={tabs} activeTab={selected} onChange={handleChange} />,
    );

    const overviewTab = screen.getByRole('tab', { name: /overview/i });
    const timelineTab = screen.getByRole('tab', { name: /timeline/i });

    expect(overviewTab.getAttribute('aria-selected')).toBe('true');
    expect(timelineTab.getAttribute('aria-selected')).toBe('false');
    expect(screen.getByText('42')).toBeTruthy();

    fireEvent.click(timelineTab);
    expect(selected).toBe('timeline');

    rerender(<Tabs tabs={tabs} activeTab="timeline" onChange={handleChange} />);
    expect(timelineTab.getAttribute('aria-selected')).toBe('true');
  });

  it('navigates tabs using ArrowLeft and ArrowRight keyboard keys', () => {
    const tabs = [
      { id: 'tab1', label: 'First' },
      { id: 'tab2', label: 'Second' },
      { id: 'tab3', label: 'Third' },
    ];
    let active = 'tab1';
    render(
      <Tabs
        tabs={tabs}
        activeTab={active}
        onChange={(id) => {
          active = id;
        }}
      />,
    );

    const firstTab = screen.getByRole('tab', { name: /first/i });
    fireEvent.keyDown(firstTab, { key: 'ArrowRight' });
    expect(active).toBe('tab2');

    fireEvent.keyDown(firstTab, { key: 'ArrowLeft' });
    expect(active).toBe('tab3');
  });
});

describe('StatCard Component', () => {
  it('renders title, value, badge, and triggers onClick', () => {
    let clicked = false;
    render(
      <StatCard
        title="Crypto Calls"
        value={128}
        badgeVariant="crypto"
        subtitle="Ciphers & MACs"
        onClick={() => {
          clicked = true;
        }}
      />,
    );

    expect(screen.getByText(/crypto calls/i)).toBeTruthy();
    expect(screen.getByText('128')).toBeTruthy();
    expect(screen.getByText('CRYPTO')).toBeTruthy();
    expect(screen.getByText(/ciphers & macs/i)).toBeTruthy();

    const button = screen.getByRole('button');
    fireEvent.click(button);
    expect(clicked).toBe(true);
  });
});

describe('Overview Feature Component', () => {
  const fixturesDir = path.resolve(__dirname, '../../fixtures');

  function loadFixture(filename: string): { fileName: string; events: ParsedEvent[] } {
    const filePath = path.join(fixturesDir, filename);
    const content = fs.readFileSync(filePath, 'utf8');
    const { events } = parseLines(content.split('\n'), 1);
    return { fileName: filename, events };
  }

  function createInitialState(fileName: string, events: ParsedEvent[]): SessionStoreState {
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
      tab: 'overview',
      filters: DEFAULT_FILTERS,
      selectedEventId: null,
    };
  }

  it('renders flutter.jsonl with framework warning, note, and empty state', () => {
    const { fileName, events } = loadFixture('flutter.jsonl');
    const initialValue = createInitialState(fileName, events);

    render(
      <SessionProvider initialValue={initialValue}>
        <Overview />
      </SessionProvider>,
    );

    // Framework warning
    expect(screen.getByText(/Non-Dalvik Runtime Framework/i)).toBeTruthy();
    expect(screen.getAllByText(/flutter/i).length).toBeGreaterThanOrEqual(1);

    // Tool notice
    expect(screen.getByText(/non_dalvik_framework/i)).toBeTruthy();

    // Empty state because flutter fixture has 0 hook events
    expect(screen.getByText(/No events recorded/i)).toBeTruthy();
  });

  it('renders small.jsonl with tables, capped hook badge, notes, and interactive filtering', () => {
    const { fileName, events } = loadFixture('small.jsonl');
    const initialValue = createInitialState(fileName, events);

    // Spy component to verify tab & filter state updates on clicks
    const StateObserver: React.FC = () => {
      const { state } = useSessionStore();
      return (
        <div data-testid="state-observer">
          <span data-testid="active-tab">{state.tab}</span>
          <span data-testid="filter-text">{state.filters.text}</span>
          <span data-testid="filter-cats">{state.filters.categories.join(',')}</span>
          <span data-testid="filter-hooks">{state.filters.hooks.join(',')}</span>
        </div>
      );
    };

    render(
      <SessionProvider initialValue={initialValue}>
        <StateObserver />
        <Overview />
      </SessionProvider>,
    );

    // Stat cards rendered
    expect(screen.getByText(/Crypto Calls/i)).toBeTruthy();
    expect(screen.getByText(/Tamper Checks/i)).toBeTruthy();
    expect(screen.getByText(/Total Events/i)).toBeTruthy();

    // Algorithms table
    expect(screen.getByText('AES/CBC/PKCS5Padding')).toBeTruthy();
    expect(screen.getByText('HmacSHA256')).toBeTruthy();

    // Tamper checks table
    expect(screen.getAllByText('root_check').length).toBeGreaterThan(0);
    expect(screen.getAllByText('debugger_check').length).toBeGreaterThan(0);

    // Capped hook notice with limit
    expect(screen.getByText(/Capped Hooks \(Limit Reached\)/i)).toBeTruthy();
    expect(screen.getByText('500+')).toBeTruthy();

    // Tool notes
    expect(screen.getByText('native_crypto_absent')).toBeTruthy();

    // Click algorithm "AES/CBC/PKCS5Padding"
    const algoRow = screen.getByTitle(/Filter timeline for AES\/CBC\/PKCS5Padding/i);
    fireEvent.click(algoRow);

    expect(screen.getByTestId('active-tab').textContent).toBe('timeline');
    expect(screen.getByTestId('filter-text').textContent).toBe('AES/CBC/PKCS5Padding');
    expect(screen.getByTestId('filter-cats').textContent).toBe('crypto');
  });

  it('renders old-format.jsonl without false warnings', () => {
    const { events } = loadFixture('old-format.jsonl');
    const initialValue = createInitialState('com.legacy.app_20261102-120000.jsonl', events);

    render(
      <SessionProvider initialValue={initialValue}>
        <Overview />
      </SessionProvider>,
    );

    // Package from filename pattern
    expect(screen.getByText('com.legacy.app')).toBeTruthy();

    // No false positive warnings
    expect(screen.queryByText(/Non-Dalvik Runtime Framework/i)).toBeNull();
    expect(screen.queryByText(/Interrupted Session/i)).toBeNull();
    expect(screen.queryByText(/Damaged Log Integrity/i)).toBeNull();
  });
});
