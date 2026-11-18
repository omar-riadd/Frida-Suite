export { DEFAULT_FILTERS, type EventFilters } from '../lib/filter';
import { DEFAULT_FILTERS, eventMatchesFilters, type EventFilters } from '../lib/filter';
import { findEventById } from '../lib/event-index';
import type { ParsedEvent, ParseError } from '../lib/parse';
import {
  deriveStats,
  extractSessionMeta,
  type SessionMeta,
  type SessionStats,
} from '../lib/stats';

export interface SessionData {
  fileName: string;
  events: ParsedEvent[];
  errors: ParseError[];
  meta: SessionMeta;
  stats: SessionStats;
}

export type TabType = 'overview' | 'timeline';

export interface SessionStoreState {
  session: SessionData | null;
  tab: TabType;
  filters: EventFilters;
  selectedEventId: number | null;
}

export type SessionAction =
  | {
      type: 'LOAD_SESSION';
      payload: { fileName: string; events: ParsedEvent[]; errors: ParseError[] };
    }
  | { type: 'CLOSE_SESSION' }
  | { type: 'SET_TAB'; payload: TabType }
  | { type: 'SET_FILTER'; payload: Partial<EventFilters> }
  | { type: 'CLEAR_FILTERS' }
  | { type: 'SELECT_EVENT'; payload: number | null };

export const initialState: SessionStoreState = {
  session: null,
  tab: 'overview',
  filters: DEFAULT_FILTERS,
  selectedEventId: null,
};

/**
 * Keep the selection only while the selected event is still visible under `filters`.
 * Otherwise the detail pane would show an event that is absent from the list and the
 * listbox's aria-activedescendant would point at a row that does not exist.
 */
function selectionAfterFilter(
  state: SessionStoreState,
  filters: EventFilters,
): number | null {
  const id = state.selectedEventId;
  if (id === null || !state.session) return id;
  const event = findEventById(state.session.events, id);
  return event && eventMatchesFilters(event, filters) ? id : null;
}

export function sessionReducer(
  state: SessionStoreState,
  action: SessionAction,
): SessionStoreState {
  switch (action.type) {
    case 'LOAD_SESSION': {
      const { fileName, events, errors } = action.payload;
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
        tab: 'overview',
        filters: DEFAULT_FILTERS,
        selectedEventId: null,
      };
    }

    case 'CLOSE_SESSION':
      return {
        session: null,
        tab: 'overview',
        filters: DEFAULT_FILTERS,
        selectedEventId: null,
      };

    case 'SET_TAB':
      return {
        ...state,
        tab: action.payload,
      };

    case 'SET_FILTER': {
      const filters = {
        ...state.filters,
        ...action.payload,
      };
      return {
        ...state,
        filters,
        selectedEventId: selectionAfterFilter(state, filters),
      };
    }

    case 'CLEAR_FILTERS':
      return {
        ...state,
        filters: DEFAULT_FILTERS,
      };

    case 'SELECT_EVENT':
      return {
        ...state,
        selectedEventId: action.payload,
      };

    default:
      return state;
  }
}
