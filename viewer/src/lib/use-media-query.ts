import { useCallback, useSyncExternalStore } from 'react';

/**
 * Subscribes to a CSS media query. When `matchMedia` is unavailable (jsdom, very old
 * browsers) it reports `fallback`.
 */
export function useMediaQuery(query: string, fallback = false): boolean {
  const subscribe = useCallback(
    (onChange: () => void) => {
      if (typeof window === 'undefined' || typeof window.matchMedia !== 'function') {
        return () => {};
      }
      const mql = window.matchMedia(query);
      mql.addEventListener('change', onChange);
      return () => mql.removeEventListener('change', onChange);
    },
    [query],
  );

  const getSnapshot = () =>
    typeof window !== 'undefined' && typeof window.matchMedia === 'function'
      ? window.matchMedia(query).matches
      : fallback;

  return useSyncExternalStore(subscribe, getSnapshot, () => fallback);
}

/** Tailwind `lg` breakpoint (64rem = 1024px): side-by-side detail pane at or above it. */
export const DESKTOP_QUERY = '(min-width: 64rem)';
