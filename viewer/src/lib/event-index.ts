import type { ParsedEvent } from './parse';

/**
 * Event id -> array position lookup.
 *
 * Event ids are source line numbers, not array positions, so a naive lookup is a
 * linear scan. With 50k events that scan used to run on every selection and every
 * arrow-key press. The index is built once per array (O(N)) and cached by array
 * identity, so every subsequent lookup is O(1). Arrays are treated as immutable
 * (the session store never mutates them in place), which keeps the cache valid.
 */
const indexCache = new WeakMap<readonly ParsedEvent[], Map<number, number>>();

export function getEventIndex(events: readonly ParsedEvent[]): Map<number, number> {
  let index = indexCache.get(events);
  if (!index) {
    index = new Map<number, number>();
    for (let i = 0; i < events.length; i++) {
      index.set(events[i].id, i);
    }
    indexCache.set(events, index);
  }
  return index;
}

/** Position of the event with `id` in `events`, or -1 when absent. */
export function indexOfEvent(events: readonly ParsedEvent[], id: number | null): number {
  if (id === null) return -1;
  return getEventIndex(events).get(id) ?? -1;
}

/** The event with `id` in `events`, or null when absent. */
export function findEventById(
  events: readonly ParsedEvent[],
  id: number | null,
): ParsedEvent | null {
  const i = indexOfEvent(events, id);
  return i === -1 ? null : events[i];
}
