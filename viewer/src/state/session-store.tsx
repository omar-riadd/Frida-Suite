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

  // Action creators only close over `dispatch` (stable), so build them once. Recreating them
  // on every state change gave consumers new callback identities each time, which defeated
  // React.memo on timeline rows (every visible row re-rendered on each selection).
  const actions = useMemo(
    () => ({
      loadSession: (payload: Parameters<SessionContextValue['loadSession']>[0]) =>
        dispatch({ type: 'LOAD_SESSION', payload }),
      closeSession: () => dispatch({ type: 'CLOSE_SESSION' }),
      setTab: (tab: Parameters<SessionContextValue['setTab']>[0]) =>
        dispatch({ type: 'SET_TAB', payload: tab }),
      setFilter: (payload: Parameters<SessionContextValue['setFilter']>[0]) =>
        dispatch({ type: 'SET_FILTER', payload }),
      clearFilters: () => dispatch({ type: 'CLEAR_FILTERS' }),
      selectEvent: (id: number | null) => dispatch({ type: 'SELECT_EVENT', payload: id }),
    }),
    [],
  );

  const value = useMemo<SessionContextValue>(
    () => ({
      state,
      dispatch,
      filteredEvents,
      ...actions,
    }),
    [state, filteredEvents, actions],
  );

  return (
    <SessionStoreContext.Provider value={value}>
      {children}
    </SessionStoreContext.Provider>
  );
};
