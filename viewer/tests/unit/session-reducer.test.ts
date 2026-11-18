import { describe, expect, it } from 'vitest';
import {
  DEFAULT_FILTERS,
  initialState,
  sessionReducer,
  type SessionStoreState,
} from '../../src/state/session-reducer';
import type { ParsedEvent } from '../../src/lib/parse';

const events: ParsedEvent[] = [
  {
    id: 3,
    timestamp: '2026-11-02T10:15:00.000+00:00',
    session_id: 's-1',
    hook: 'crypto.cipher_init',
    args: { transformation: 'AES/CBC/PKCS5Padding' },
  },
  {
    id: 7,
    timestamp: '2026-11-02T10:15:01.000+00:00',
    session_id: 's-1',
    hook: 'tamper.root_check',
    args: { path: '/system/xbin/su' },
  },
];

function loaded(selectedEventId: number | null): SessionStoreState {
  const state = sessionReducer(initialState, {
    type: 'LOAD_SESSION',
    payload: { fileName: 'x.jsonl', events, errors: [] },
  });
  return { ...state, tab: 'timeline', selectedEventId };
}

describe('sessionReducer selection vs filters', () => {
  it('clears the selection when a filter hides the selected event', () => {
    const next = sessionReducer(loaded(7), {
      type: 'SET_FILTER',
      payload: { categories: ['crypto'] },
    });
    expect(next.filters.categories).toEqual(['crypto']);
    expect(next.selectedEventId).toBeNull();
  });

  it('keeps the selection when the selected event still matches', () => {
    const next = sessionReducer(loaded(3), {
      type: 'SET_FILTER',
      payload: { text: 'pkcs5' },
    });
    expect(next.selectedEventId).toBe(3);
  });

  it('clears the selection when the filter matches zero events', () => {
    const next = sessionReducer(loaded(3), {
      type: 'SET_FILTER',
      payload: { text: 'nothing-matches-this' },
    });
    expect(next.selectedEventId).toBeNull();
  });

  it('leaves an empty selection empty and CLEAR_FILTERS keeps the selection', () => {
    expect(
      sessionReducer(loaded(null), { type: 'SET_FILTER', payload: { text: 'aes' } })
        .selectedEventId,
    ).toBeNull();

    const filtered = { ...loaded(3), filters: { ...DEFAULT_FILTERS, text: 'aes' } };
    expect(sessionReducer(filtered, { type: 'CLEAR_FILTERS' }).selectedEventId).toBe(3);
  });
});
