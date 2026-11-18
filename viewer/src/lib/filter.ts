import { category } from './schema';
import type { ParsedEvent } from './parse';

export interface EventFilters {
  text: string;
  categories: string[];
  hooks: string[];
}

export const DEFAULT_FILTERS: EventFilters = {
  text: '',
  categories: [],
  hooks: [],
};

/**
 * Pure function filtering events by text search, category list, and hook list.
 * Text search matches case-insensitively on hook, class, method, result_summary, string/number
 * args, and stack_trace frames.
 */
export function filterEvents(
  events: ParsedEvent[],
  filters?: Partial<EventFilters>,
): ParsedEvent[] {
  const text = filters?.text ?? '';
  const categories = filters?.categories ?? [];
  const hooks = filters?.hooks ?? [];

  const query = text.trim().toLowerCase();
  const hasTextFilter = query.length > 0;
  const hasCategoryFilter = categories.length > 0;
  const hasHookFilter = hooks.length > 0;

  if (!hasTextFilter && !hasCategoryFilter && !hasHookFilter) {
    return events;
  }

  return events.filter((event) => {
    // Category filter
    if (hasCategoryFilter) {
      const cat = category(event.hook);
      if (!categories.includes(cat)) {
        return false;
      }
    }

    // Hook filter
    if (hasHookFilter) {
      if (!hooks.includes(event.hook)) {
        return false;
      }
    }

    // Text query search
    if (hasTextFilter) {
      if (event.hook.toLowerCase().includes(query)) {
        return true;
      }
      if (event.class && event.class.toLowerCase().includes(query)) {
        return true;
      }
      if (event.method && event.method.toLowerCase().includes(query)) {
        return true;
      }
      if (event.result_summary && event.result_summary.toLowerCase().includes(query)) {
        return true;
      }

      // Check values in args
      if (event.args && typeof event.args === 'object') {
        for (const val of Object.values(event.args)) {
          if (typeof val === 'string' && val.toLowerCase().includes(query)) {
            return true;
          }
          if (typeof val === 'number' && String(val).includes(query)) {
            return true;
          }
        }
      }

      // Check stack trace frames (e.g. find every event called from a given app method)
      if (Array.isArray(event.stack_trace)) {
        for (const frame of event.stack_trace) {
          if (typeof frame === 'string' && frame.toLowerCase().includes(query)) {
            return true;
          }
        }
      }

      return false;
    }

    return true;
  });
}

/** True when a single event passes the given filters (same rules as filterEvents). */
export function eventMatchesFilters(
  event: ParsedEvent,
  filters?: Partial<EventFilters>,
): boolean {
  return filterEvents([event], filters).length === 1;
}
