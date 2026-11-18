import { memo, type FC, type CSSProperties } from 'react';
import type { ParsedEvent } from '../../lib/parse';
import { category } from '../../lib/schema';
import { formatTimestampLocal, formatTimestampUtc, shortHookName } from '../../lib/format';
import { Badge, type BadgeVariant } from '../../components/Badge';

export interface EventRowProps {
  event: ParsedEvent;
  index: number;
  totalCount: number;
  isSelected: boolean;
  onSelect: (id: number) => void;
  /**
   * Virtualizer position. Passed as numbers (not a style object) so React.memo can skip
   * rows whose position did not change; a fresh style object per render defeated memo.
   */
  virtualStart?: number;
  virtualSize?: number;
  style?: CSSProperties;
}

export const EventRow: FC<EventRowProps> = memo(function EventRow({
  event,
  index,
  totalCount,
  isSelected,
  onSelect,
  virtualStart,
  virtualSize,
  style,
}) {
  const rowStyle: CSSProperties | undefined =
    virtualStart !== undefined
      ? {
          position: 'absolute',
          top: 0,
          left: 0,
          width: '100%',
          height: `${virtualSize ?? 28}px`,
          transform: `translateY(${virtualStart}px)`,
          ...style,
        }
      : style;

  const cat = category(event.hook) as BadgeVariant;
  const shortHook = shortHookName(event.hook);
  const targetSummary = event.class
    ? `${event.class}${event.method ? `.${event.method}` : ''}`
    : event.result_summary || '';

  const localTime = formatTimestampLocal(event.timestamp);
  const utcTooltip = formatTimestampUtc(event.timestamp);

  return (
    <div
      role="option"
      id={`event-row-${event.id}`}
      aria-selected={isSelected}
      aria-setsize={totalCount}
      aria-posinset={index + 1}
      tabIndex={-1}
      onClick={() => onSelect(event.id)}
      style={rowStyle}
      className={`h-7 flex items-center gap-2.5 px-3 text-xs font-mono border-b border-border/30 cursor-pointer select-none transition-colors duration-100 ${
        isSelected
          ? 'bg-surface-2 text-text border-l-2 border-l-accent pl-[10px]'
          : 'bg-transparent text-text hover:bg-surface-2/60 border-l-2 border-l-transparent pl-[10px]'
      }`}
    >
      {/* Timestamp */}
      <span
        title={utcTooltip}
        className="w-20 shrink-0 text-text-muted tabular-nums truncate text-[11px]"
      >
        {localTime}
      </span>

      {/* Category badge */}
      <span className="shrink-0 w-16">
        <Badge variant={cat} className="text-[10px] px-1 py-0 uppercase">
          {cat}
        </Badge>
      </span>

      {/* Short hook name */}
      <span
        title={event.hook}
        className="w-32 shrink-0 font-semibold text-text truncate"
      >
        {shortHook}
      </span>

      {/* Class.method or result summary */}
      <span
        title={targetSummary}
        className="flex-1 min-w-0 text-text-muted truncate text-[11px]"
      >
        {targetSummary}
      </span>
    </div>
  );
});
