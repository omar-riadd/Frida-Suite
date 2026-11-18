import { describe, expect, it } from 'vitest';
import { findEventById, getEventIndex, indexOfEvent } from '../../src/lib/event-index';
import type { ParsedEvent } from '../../src/lib/parse';

function makeEvents(n: number, idOffset = 1): ParsedEvent[] {
  return Array.from({ length: n }, (_, i) => ({
    id: i * 2 + idOffset, // ids are line numbers: sparse, not array positions
    timestamp: '2026-11-02T10:15:00.000+00:00',
    session_id: 's-1',
    hook: 'crypto.cipher_init',
    args: {},
  }));
}

describe('event-index', () => {
  it('maps sparse event ids to array positions', () => {
    const events = makeEvents(5);
    expect(indexOfEvent(events, 1)).toBe(0);
    expect(indexOfEvent(events, 9)).toBe(4);
    expect(findEventById(events, 5)).toBe(events[2]);
  });

  it('returns -1 / null for missing or null ids', () => {
    const events = makeEvents(3);
    expect(indexOfEvent(events, 2)).toBe(-1);
    expect(indexOfEvent(events, null)).toBe(-1);
    expect(findEventById(events, 999)).toBeNull();
    expect(findEventById([], 1)).toBeNull();
  });

  it('caches the index per array identity', () => {
    const events = makeEvents(10);
    expect(getEventIndex(events)).toBe(getEventIndex(events));
    expect(getEventIndex(events.slice())).not.toBe(getEventIndex(events));
  });

  it('answers 50,000 lookups on a 50,000-event array quickly after one build', () => {
    const events = makeEvents(50000);
    getEventIndex(events); // build once

    const t0 = performance.now();
    let hits = 0;
    for (let i = 0; i < 50000; i++) {
      if (indexOfEvent(events, i * 2 + 1) === i) hits++;
    }
    const elapsed = performance.now() - t0;

    expect(hits).toBe(50000);
    // A linear scan per lookup would be ~1.25e9 comparisons; the Map is far below this budget.
    expect(elapsed).toBeLessThan(200);
  });
});
