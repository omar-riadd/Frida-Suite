import {
  useState,
  useEffect,
  useRef,
  useMemo,
  type FC,
  type ChangeEvent,
  type KeyboardEvent,
} from 'react';
import { useSessionStore } from '../../state/session-context';
import { Icon } from '../../components/Icon';
import { Button } from '../../components/Button';

const CATEGORIES = ['crypto', 'tamper', 'session', 'other'] as const;

export const FilterBar: FC = () => {
  const { state, setFilter, clearFilters } = useSessionStore();
  const searchInputRef = useRef<HTMLInputElement>(null);

  // Local state for debounced search text, syncing when store text changes externally
  const [prevStoreText, setPrevStoreText] = useState(state.filters.text);
  const [localText, setLocalText] = useState(state.filters.text);

  if (state.filters.text !== prevStoreText) {
    setPrevStoreText(state.filters.text);
    setLocalText(state.filters.text);
  }

  // 150ms debounce for text search
  useEffect(() => {
    if (localText === state.filters.text) return;

    const timer = setTimeout(() => {
      setFilter({ text: localText });
    }, 150);

    return () => clearTimeout(timer);
  }, [localText, state.filters.text, setFilter]);

  // Global '/' keyboard shortcut to focus search input
  useEffect(() => {
    const handleGlobalKeyDown = (e: globalThis.KeyboardEvent) => {
      if (e.key === '/') {
        const target = e.target as HTMLElement | null;
        const tagName = target?.tagName;
        if (
          tagName === 'INPUT' ||
          tagName === 'TEXTAREA' ||
          tagName === 'SELECT' ||
          target?.isContentEditable ||
          // Don't pull focus out of an open modal (e.g. the mobile detail overlay's focus trap)
          target?.closest?.('[aria-modal="true"]')
        ) {
          return;
        }
        e.preventDefault();
        searchInputRef.current?.focus();
      }
    };

    window.addEventListener('keydown', handleGlobalKeyDown);
    return () => window.removeEventListener('keydown', handleGlobalKeyDown);
  }, []);

  // Handle escape in search input
  const handleSearchKeyDown = (e: KeyboardEvent<HTMLInputElement>) => {
    if (e.key === 'Escape') {
      e.preventDefault();
      // Escape here means "clear search" only; don't let it reach the detail pane's
      // window-level Escape handler and close the selected event as well.
      e.stopPropagation();
      setLocalText('');
      setFilter({ text: '' });
      searchInputRef.current?.blur();
    }
  };

  const handleSearchChange = (e: ChangeEvent<HTMLInputElement>) => {
    setLocalText(e.target.value);
  };

  const handleClearSearch = () => {
    setLocalText('');
    setFilter({ text: '' });
    searchInputRef.current?.focus();
  };

  // Toggle category filter
  const handleToggleCategory = (cat: string) => {
    const active = state.filters.categories.includes(cat);
    const updated = active
      ? state.filters.categories.filter((c) => c !== cat)
      : [...state.filters.categories, cat];
    setFilter({ categories: updated });
  };

  // Extract available unique hooks from current session
  const sessionEvents = state.session?.events;
  const availableHooks = useMemo(() => {
    if (!sessionEvents) return [];
    const hooksSet = new Set<string>();
    for (const ev of sessionEvents) {
      if (ev.hook) {
        hooksSet.add(ev.hook);
      }
    }
    return Array.from(hooksSet).sort();
  }, [sessionEvents]);

  const handleHookChange = (e: ChangeEvent<HTMLSelectElement>) => {
    const selected = Array.from(e.target.selectedOptions, (opt) => opt.value);
    setFilter({ hooks: selected });
  };

  const hasActiveFilters = Boolean(
    state.filters.text.trim() ||
      state.filters.categories.length > 0 ||
      state.filters.hooks.length > 0,
  );

  return (
    <div
      role="search"
      aria-label="Filter events"
      className="p-3 bg-surface border border-border rounded-[6px] flex flex-wrap items-center gap-3 text-xs font-mono"
    >
      {/* Search text input */}
      <div className="flex items-center gap-2 flex-1 min-w-[220px]">
        <label
          htmlFor="timeline-search-input"
          className="text-text-muted flex items-center gap-1.5 shrink-0"
        >
          <Icon name="search" size={14} className="text-text-muted" />
          <span>Search:</span>
        </label>
        <div className="relative flex-1">
          <input
            id="timeline-search-input"
            ref={searchInputRef}
            type="text"
            value={localText}
            onChange={handleSearchChange}
            onKeyDown={handleSearchKeyDown}
            placeholder="Search hook, class, args... (/)"
            className="w-full h-8 pl-2.5 pr-7 bg-bg border border-border rounded-[4px] text-text placeholder:text-text-muted/60 text-xs focus:outline-none focus:ring-1 focus:ring-accent"
          />
          {localText && (
            <button
              type="button"
              aria-label="Clear search text"
              onClick={handleClearSearch}
              className="absolute right-2 top-1/2 -translate-y-1/2 text-text-muted hover:text-text cursor-pointer"
            >
              <Icon name="close" size={13} />
            </button>
          )}
        </div>
      </div>

      {/* Category toggle buttons */}
      <div className="flex items-center gap-1.5 shrink-0">
        <span className="text-text-muted mr-1">Category:</span>
        {CATEGORIES.map((cat) => {
          const isPressed = state.filters.categories.includes(cat);
          let activeStyles = 'border-border text-text-muted bg-transparent hover:bg-surface-2';
          if (isPressed) {
            if (cat === 'crypto') {
              activeStyles =
                'border-[var(--color-crypto)] text-[var(--color-crypto)] bg-[rgba(57,197,207,0.18)] font-semibold';
            } else if (cat === 'tamper') {
              activeStyles =
                'border-[var(--color-tamper)] text-[var(--color-tamper)] bg-[rgba(210,153,34,0.18)] font-semibold';
            } else if (cat === 'session') {
              activeStyles =
                'border-[var(--color-session)] text-[var(--color-session)] bg-[rgba(165,180,252,0.18)] font-semibold';
            } else {
              activeStyles =
                'border-[var(--color-text)] text-[var(--color-text)] bg-[rgba(154,167,180,0.22)] font-semibold';
            }
          }

          return (
            <button
              key={cat}
              type="button"
              role="button"
              aria-pressed={isPressed}
              onClick={() => handleToggleCategory(cat)}
              className={`h-7 px-2 text-[11px] rounded-[4px] border cursor-pointer uppercase transition-colors duration-100 ${activeStyles}`}
            >
              {cat}
            </button>
          );
        })}
      </div>

      {/* Native Hook Multi-select */}
      {availableHooks.length > 0 && (
        <div className="flex items-center gap-1.5 shrink-0">
          <label htmlFor="timeline-hook-select" className="text-text-muted">
            Hook:
          </label>
          <select
            id="timeline-hook-select"
            multiple
            size={1}
            value={state.filters.hooks}
            onChange={handleHookChange}
            aria-label="Filter by hooks"
            title="Hold Ctrl/Cmd to select multiple hooks"
            className="h-8 max-w-[170px] bg-bg border border-border rounded-[4px] px-2 text-text text-xs focus:outline-none focus:ring-1 focus:ring-accent cursor-pointer"
          >
            {availableHooks.map((h) => (
              <option key={h} value={h} className="bg-surface text-text py-0.5">
                {h}
              </option>
            ))}
          </select>
        </div>
      )}

      {/* Clear Filters Button */}
      {hasActiveFilters && (
        <Button
          variant="ghost"
          onClick={clearFilters}
          className="text-xs h-8 px-2.5 text-text-muted hover:text-text shrink-0"
        >
          Clear filters
        </Button>
      )}
    </div>
  );
};
