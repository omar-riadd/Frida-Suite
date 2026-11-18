import React from 'react';
import fs from 'node:fs';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import { fireEvent, render, screen } from '@testing-library/react';
import { Overview } from '../../src/features/overview/Overview';
import { parseLines } from '../../src/lib/parse';
import { deriveStats, extractSessionMeta } from '../../src/lib/stats';
import { SessionProvider } from '../../src/state/session-store';
import { useSessionStore } from '../../src/state/session-context';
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

describe('Overview tables keep table semantics', () => {
  const Observer: React.FC = () => {
    const { state } = useSessionStore();
    return (
      <span data-testid="obs">
        {`${state.tab}|${state.filters.text}|${state.filters.hooks.join(',')}`}
      </span>
    );
  };

  it('has no <tr role="button">; each row exposes a real button in its first cell', () => {
    const { container } = render(
      <SessionProvider initialValue={stateFor('small.jsonl', 'overview')}>
        <Overview />
        <Observer />
      </SessionProvider>,
    );

    expect(container.querySelectorAll('tr[role="button"]')).toHaveLength(0);
    expect(container.querySelectorAll('tr[tabindex]')).toHaveLength(0);
    // Rows remain rows with cells
    expect(screen.getAllByRole('row').length).toBeGreaterThan(2);

    const algoButton = screen.getByRole('button', {
      name: /filter timeline by algorithm AES\/CBC\/PKCS5Padding/i,
    });
    expect(algoButton.closest('td')).not.toBeNull();
    fireEvent.click(algoButton);
    expect(screen.getByTestId('obs').textContent).toBe('timeline|AES/CBC/PKCS5Padding|');
  });

  it('tamper check buttons filter by hook', () => {
    render(
      <SessionProvider initialValue={stateFor('small.jsonl', 'overview')}>
        <Overview />
        <Observer />
      </SessionProvider>,
    );
    const buttons = screen.getAllByRole('button', {
      name: /filter timeline by check debugger_check/i,
    });
    expect(buttons.length).toBeGreaterThan(0);
    fireEvent.click(buttons[0]);
    expect(screen.getByTestId('obs').textContent).toBe('timeline||tamper.debugger_check');
  });
});
