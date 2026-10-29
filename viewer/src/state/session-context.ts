import { createContext, useContext, type Dispatch } from 'react';
import type { ParsedEvent, ParseError } from '../lib/parse';
import type { EventFilters } from '../lib/filter';
import type { SessionAction, SessionStoreState, TabType } from './session-reducer';

export interface SessionContextValue {
  state: SessionStoreState;
  dispatch: Dispatch<SessionAction>;
  filteredEvents: ParsedEvent[];
  loadSession: (payload: {
    fileName: string;
    events: ParsedEvent[];
    errors: ParseError[];
  }) => void;
  closeSession: () => void;
  setTab: (tab: TabType) => void;
  setFilter: (filter: Partial<EventFilters>) => void;
  clearFilters: () => void;
  selectEvent: (id: number | null) => void;
}

export const SessionStoreContext = createContext<SessionContextValue | null>(null);

export function useSessionStore(): SessionContextValue {
  const context = useContext(SessionStoreContext);
  if (!context) {
    throw new Error('useSessionStore must be used within a SessionProvider');
  }
  return context;
}
