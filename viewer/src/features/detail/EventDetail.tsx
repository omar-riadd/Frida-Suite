import { useEffect, useCallback, type FC } from 'react';
import type { ParsedEvent } from '../../lib/parse';
import { parseArgs, category } from '../../lib/schema';
import { formatTimestampLocal, formatTimestampUtc } from '../../lib/format';
import { useSessionStore } from '../../state/session-context';
import { Badge, type BadgeVariant } from '../../components/Badge';
import { CopyButton } from '../../components/CopyButton';
import { HexView } from '../../components/HexView';
import { StackTrace } from '../../components/StackTrace';
import { Icon } from '../../components/Icon';

export interface EventDetailProps {
  event: ParsedEvent;
  onClose?: () => void;
  className?: string;
}

const HEX_ARG_KEYS = new Set([
  'key_hex',
  'iv_hex',
  'mac_hex',
  'digest_hex',
  'hash_hex',
  'signature_hex',
  'data_hex',
  'input_hex',
  'output_hex',
]);

function isHexKey(key: string): boolean {
  return HEX_ARG_KEYS.has(key) || key.endsWith('_hex');
}

export const EventDetail: FC<EventDetailProps> = ({
  event,
  onClose,
  className = '',
}) => {
  const { state, selectEvent } = useSessionStore();
  const meta = state.session?.meta;
  const maxLoggedBytes = meta?.limits?.max_logged_bytes ?? 512;
  const logRawKeys = meta?.log_raw_keys ?? true;

  const handleClose = useCallback(() => {
    if (onClose) {
      onClose();
    } else {
      selectEvent(null);
    }
  }, [onClose, selectEvent]);

  // Close on Escape key press
  useEffect(() => {
    const handleKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        e.preventDefault();
        handleClose();
      }
    };
    window.addEventListener('keydown', handleKeyDown);
    return () => window.removeEventListener('keydown', handleKeyDown);
  }, [handleClose]);

  const cat = category(event.hook) as BadgeVariant;
  const localTime = formatTimestampLocal(event.timestamp);
  const utcTooltip = formatTimestampUtc(event.timestamp);
  const targetName = event.class
    ? `${event.class}${event.method ? `.${event.method}` : ''}`
    : event.result_summary || 'Unknown target';

  // Parse args using schema registry
  const parsedArgs = parseArgs(event.hook, event.args);
  const rawArgs =
    event.args && typeof event.args === 'object'
      ? (event.args as Record<string, unknown>)
      : {};

  // Check whether this hook might expect a key but it wasn't logged
  const expectsRawKey =
    event.hook.includes('cipher') ||
    event.hook.includes('mac') ||
    event.hook.includes('secret_key') ||
    event.hook.includes('pbe');
  const missingRawKey =
    expectsRawKey &&
    !('key_hex' in rawArgs) &&
    logRawKeys === false;

  const isFieldTruncated = (key: string): boolean => {
    if (!event.truncated || !Array.isArray(event.truncated)) return false;
    return (
      event.truncated.includes(key) ||
      event.truncated.includes(`args.${key}`) ||
      event.truncated.includes(`args[${key}]`)
    );
  };

  return (
    <div
      role="region"
      aria-label="Event details"
      className={`flex flex-col h-full bg-surface border border-border rounded-[6px] overflow-hidden text-xs font-mono ${className}`}
    >
      {/* Top Header */}
      <div className="p-3.5 border-b border-border bg-surface-2/40 flex items-start justify-between gap-3">
        <div className="flex flex-col gap-1 min-w-0 flex-1">
          <div className="flex items-center gap-2 flex-wrap">
            <Badge variant={cat} className="text-[10px] uppercase font-bold px-1.5 py-0.5">
              {cat}
            </Badge>
            <span className="font-bold text-text text-sm truncate font-mono">
              {event.hook}
            </span>
            <span className="text-text-muted text-[11px] tabular-nums" title={utcTooltip}>
              {localTime}
            </span>
          </div>

          <div className="text-text-muted text-xs truncate font-mono" title={targetName}>
            {targetName}
          </div>
        </div>

        <div className="flex items-center gap-2 shrink-0">
          <CopyButton
            text={JSON.stringify(event, null, 2)}
            label="Copy JSON"
            className="text-xs h-7 px-2"
          />
          <button
            type="button"
            onClick={handleClose}
            aria-label="Close detail pane"
            title="Close (Esc)"
            className="p-1.5 rounded text-text-muted hover:text-text hover:bg-surface-2 cursor-pointer transition-colors"
          >
            <Icon name="close" size={14} />
          </button>
        </div>
      </div>

      {/* Detail Body (Scrollable) */}
      <div className="flex-1 overflow-y-auto p-4 space-y-4">
        {/* Args Section */}
        <section aria-labelledby="detail-args-heading" className="space-y-2.5">
          <div className="flex items-center justify-between">
            <h3
              id="detail-args-heading"
              className="text-xs font-semibold text-text uppercase tracking-wider text-[11px]"
            >
              Arguments
            </h3>
            {!parsedArgs.ok && (
              <span className="text-[10px] text-[var(--color-tamper)] italic font-sans">
                args did not match the expected shape
              </span>
            )}
          </div>

          <div className="space-y-2 bg-bg p-3 border border-border rounded-[4px]">
            {/* If raw key was not logged due to config */}
            {missingRawKey && (
              <div className="text-text-muted text-[11px] italic py-1 flex items-center gap-1.5 border-b border-border/40 pb-2">
                <span className="text-text font-semibold not-italic">key_hex:</span>
                <span className="text-text-muted">key not logged (log_raw_keys: false)</span>
              </div>
            )}

            {/* Display arguments */}
            {Object.keys(rawArgs).length === 0 && !missingRawKey ? (
              <div className="text-text-muted italic text-[11px]">No arguments recorded</div>
            ) : (
              Object.entries(rawArgs).map(([key, val]) => {
                const isTruncated = isFieldTruncated(key);

                if (isHexKey(key) && typeof val === 'string') {
                  return (
                    <div key={key} className="pt-1">
                      <HexView
                        title={key}
                        rawHex={val}
                        isTruncated={isTruncated}
                        limit={maxLoggedBytes}
                      />
                    </div>
                  );
                }

                return (
                  <div
                    key={key}
                    className="flex items-start justify-between gap-3 text-xs py-0.5 border-b border-border/20 last:border-0"
                  >
                    <span className="text-text-muted font-semibold shrink-0">{key}:</span>
                    <span className="text-text font-mono break-all text-right select-text">
                      {typeof val === 'object' && val !== null
                        ? JSON.stringify(val)
                        : String(val)}
                    </span>
                  </div>
                );
              })
            )}
          </div>
        </section>

        {/* Stack Trace Section */}
        {event.stack_trace && event.stack_trace.length > 0 && (
          <section aria-labelledby="detail-stack-heading" className="space-y-1.5 pt-1">
            <h3
              id="detail-stack-heading"
              className="text-xs font-semibold text-text uppercase tracking-wider text-[11px]"
            >
              Call Stack
            </h3>
            <StackTrace stackTrace={event.stack_trace} />
          </section>
        )}
      </div>
    </div>
  );
};
