import {
  useMemo,
  useReducer,
  type FC,
  type ReactNode,
} from 'react';
import { filterEvents } from '../lib/filter';
import {
  initialState,
  sessionReducer,
  type SessionStoreState,
} from './session-reducer';
import { SessionStoreContext, type SessionContextValue } from './session-context';

export interface SessionProviderProps {
  children: ReactNode;
  initialValue?: SessionStoreState;
}

export const SessionProvider: FC<SessionProviderProps> = ({
  children,
  initialValue = initialState,
}) => {
  const [state, dispatch] = useReducer(sessionReducer, initialValue);

  const filteredEvents = useMemo(() => {
    if (!state.session) return [];
    return filterEvents(state.session.events, state.filters);
  }, [state.session, state.filters]);

  const value = useMemo<SessionContextValue>(
    () => ({
      state,
      dispatch,
      filteredEvents,
      loadSession: (payload) => dispatch({ type: 'LOAD_SESSION', payload }),
      closeSession: () => dispatch({ type: 'CLOSE_SESSION' }),
      setTab: (tab) => dispatch({ type: 'SET_TAB', payload: tab }),
      setFilter: (payload) => dispatch({ type: 'SET_FILTER', payload }),
      clearFilters: () => dispatch({ type: 'CLEAR_FILTERS' }),
      selectEvent: (id) => dispatch({ type: 'SELECT_EVENT', payload: id }),
    }),
    [state, filteredEvents],
  );

  return (
    <SessionStoreContext.Provider value={value}>
      {children}
    </SessionStoreContext.Provider>
  );
};
