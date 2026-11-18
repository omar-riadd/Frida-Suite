import { useRef, useCallback, useMemo, type FC, type KeyboardEvent } from 'react';
import { useVirtualizer } from '@tanstack/react-virtual';
import { useSessionStore } from '../../state/session-context';
import { formatCount } from '../../lib/format';
import { findEventById, indexOfEvent } from '../../lib/event-index';
import { EmptyState } from '../../components/EmptyState';
import { Button } from '../../components/Button';
import { ModalDialog } from '../../components/ModalDialog';
import { DESKTOP_QUERY, useMediaQuery } from '../../lib/use-media-query';
import { EventRow } from './EventRow';
import { FilterBar } from './FilterBar';
import { EventDetail } from '../detail/EventDetail';

export const Timeline: FC = () => {
  const { state, filteredEvents, selectEvent, clearFilters } = useSessionStore();
  const parentRef = useRef<HTMLDivElement>(null);

  const totalEvents = state.session?.events.length ?? 0;
  const isFiltered = filteredEvents.length !== totalEvents;
  const selectedId = state.selectedEventId;
  // Render exactly one detail view: the side pane (>= lg) or the modal (< lg). Rendering both
  // and hiding one with CSS duplicated element ids and left an aria-modal dialog in the DOM.
  // Without matchMedia (jsdom) we assume desktop.
  const isDesktop = useMediaQuery(DESKTOP_QUERY, true);

  // eslint-disable-next-line react-hooks/incompatible-library
  const virtualizer = useVirtualizer({
    count: filteredEvents.length,
    getScrollElement: () => parentRef.current,
    estimateSize: () => 28,
    overscan: 10,
    initialRect: { width: 800, height: 600 },
  });

  const sessionEvents = state.session?.events;
  const selectedEvent = useMemo(() => {
    if (selectedId === null || !sessionEvents) return null;
    return findEventById(sessionEvents, selectedId);
  }, [selectedId, sessionEvents]);

  const handleSelect = useCallback(
    (id: number) => {
      selectEvent(id);
    },
    [selectEvent],
  );

  const handleKeyDown = (e: KeyboardEvent<HTMLDivElement>) => {
    if (e.key === 'Escape' && selectedId !== null) {
      e.preventDefault();
      selectEvent(null);
      return;
    }

    if (filteredEvents.length === 0) return;

    // O(1): id -> position index is cached per filtered array
    const currentIndex = indexOfEvent(filteredEvents, selectedId);

    let targetIndex = -1;

    if (e.key === 'ArrowDown' || e.key === 'j') {
      e.preventDefault();
      targetIndex =
        currentIndex < filteredEvents.length - 1 ? currentIndex + 1 : 0;
    } else if (e.key === 'ArrowUp' || e.key === 'k') {
      e.preventDefault();
      targetIndex =
        currentIndex > 0 ? currentIndex - 1 : filteredEvents.length - 1;
    } else if (e.key === 'Home') {
      e.preventDefault();
      targetIndex = 0;
    } else if (e.key === 'End') {
      e.preventDefault();
      targetIndex = filteredEvents.length - 1;
    }

    if (targetIndex !== -1 && filteredEvents[targetIndex]) {
      const nextId = filteredEvents[targetIndex].id;
      selectEvent(nextId);
      virtualizer.scrollToIndex(targetIndex, { align: 'auto' });
    }
  };

  // Zero events in the session
  if (totalEvents === 0) {
    return (
      <div className="py-12">
        <EmptyState
          variant="no-events"
          title="No events recorded"
          description="This session file contains no recorded hook events."
        />
      </div>
    );
  }

  return (
    <div className="flex-1 flex flex-col min-h-[500px] h-[calc(100vh-130px)] gap-2.5">
      {/* Filter bar */}
      <FilterBar />

      {/* Timeline subheader bar with count and live announcer */}
      <div className="flex items-center justify-between px-1 text-xs font-mono text-text-muted">
        <div
          role="status"
          aria-live="polite"
          aria-atomic="true"
          className="text-text-muted"
        >
          {isFiltered ? (
            <span>
              Showing{' '}
              <strong className="text-text font-semibold">
                {formatCount(filteredEvents.length)}
              </strong>{' '}
              of {formatCount(totalEvents)} events
            </span>
          ) : (
            <span>
              <strong className="text-text font-semibold">
                {formatCount(totalEvents)}
              </strong>{' '}
              events
            </span>
          )}
        </div>
      </div>

      {/* Split layout: Timeline list (left) and Detail Pane (right) */}
      <div className="flex-1 flex gap-4 min-h-0 relative">
        {/* Left Column: Virtualized Timeline List */}
        <div className="flex-1 flex flex-col min-h-0 w-full lg:w-[55%] xl:w-[60%] shrink-0">
          {filteredEvents.length === 0 ? (
            <div className="flex-1 flex items-center justify-center border border-border rounded-[6px] bg-surface p-8">
              <EmptyState
                variant="no-results"
                title="No matching events"
                description="No events match the current filter criteria."
                action={
                  <Button variant="ghost" onClick={clearFilters}>
                    Clear filters
                  </Button>
                }
              />
            </div>
          ) : (
            /* Virtualized List Container */
            <div
              ref={parentRef}
              role="listbox"
              aria-label="Events timeline"
              tabIndex={0}
              aria-activedescendant={
                selectedId !== null ? `event-row-${selectedId}` : undefined
              }
              onKeyDown={handleKeyDown}
              className="flex-1 min-h-0 overflow-y-auto border border-border rounded-[6px] bg-surface focus:outline-none focus:ring-1 focus:ring-accent"
            >
              <div
                style={{
                  height: `${virtualizer.getTotalSize()}px`,
                  width: '100%',
                  position: 'relative',
                }}
              >
                {virtualizer.getVirtualItems().map((virtualRow) => {
                  const event = filteredEvents[virtualRow.index];
                  if (!event) return null;
                  return (
                    <EventRow
                      key={event.id}
                      event={event}
                      index={virtualRow.index}
                      totalCount={filteredEvents.length}
                      isSelected={selectedId === event.id}
                      onSelect={handleSelect}
                      style={{
                        position: 'absolute',
                        top: 0,
                        left: 0,
                        width: '100%',
                        height: `${virtualRow.size}px`,
                        transform: `translateY(${virtualRow.start}px)`,
                      }}
                    />
                  );
                })}
              </div>
            </div>
          )}
        </div>

        {/* Right Column: Desktop Detail Pane (≥1024px) */}
        {isDesktop && (
          <div className="hidden lg:flex flex-col min-h-0 lg:w-[45%] xl:w-[40%] shrink-0">
            {selectedEvent ? (
              <EventDetail event={selectedEvent} />
            ) : (
              <div className="flex-1 flex items-center justify-center border border-border rounded-[6px] bg-surface p-8 text-center">
                <EmptyState
                  variant="none-selected"
                  title="No event selected"
                  description="Select an event from the timeline to inspect arguments and stack trace."
                />
              </div>
            )}
          </div>
        )}

        {/* Mobile/Tablet Modal Overlay (<1024px): focus trap, Esc/backdrop close, focus return */}
        {!isDesktop && selectedEvent && (
          <ModalDialog
            label="Event detail overlay"
            onClose={() => selectEvent(null)}
            returnFocusRef={parentRef}
            className="lg:hidden fixed inset-0 z-50 bg-black/70 backdrop-blur-xs p-4 flex items-center justify-center"
            panelClassName="w-full max-w-2xl h-[85vh] shadow-2xl"
          >
            <EventDetail event={selectedEvent} onClose={() => selectEvent(null)} />
          </ModalDialog>
        )}
      </div>
    </div>
  );
};
