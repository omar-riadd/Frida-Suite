import React from 'react';
import { act, fireEvent, render, screen } from '@testing-library/react';
import { describe, expect, it } from 'vitest';
import { SessionProvider } from '../../src/state/session-store';
import { useSessionStore, type SessionContextValue } from '../../src/state/session-context';
import { initialState, sessionReducer } from '../../src/state/session-reducer';
import type { ParsedEvent } from '../../src/lib/parse';

const events: ParsedEvent[] = [1, 2, 3].map((id) => ({
  id,
  timestamp: '2026-11-02T10:15:00.000+00:00',
  session_id: 's-1',
  hook: 'crypto.cipher_init',
  args: {},
}));

const loaded = sessionReducer(initialState, {
  type: 'LOAD_SESSION',
  payload: { fileName: 'x.jsonl', events, errors: [] },
});

describe('SessionProvider action identity', () => {
  it('keeps action callbacks stable across state changes', () => {
    const seen: SessionContextValue[] = [];
    const Probe: React.FC = () => {
      const ctx = useSessionStore();
      seen.push(ctx);
      return <button onClick={() => ctx.selectEvent(2)}>select</button>;
    };

    render(
      <SessionProvider initialValue={loaded}>
        <Probe />
      </SessionProvider>,
    );
    act(() => {
      fireEvent.click(screen.getByText('select'));
    });

    const first = seen[0];
    const last = seen[seen.length - 1];
    expect(last.state.selectedEventId).toBe(2);
    expect(last.selectEvent).toBe(first.selectEvent);
    expect(last.setFilter).toBe(first.setFilter);
    expect(last.clearFilters).toBe(first.clearFilters);
    expect(last.setTab).toBe(first.setTab);
  });
});
