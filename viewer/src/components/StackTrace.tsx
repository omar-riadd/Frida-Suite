import { useState, useMemo, useId, type FC } from 'react';
import { Icon } from './Icon';
import { CopyButton } from './CopyButton';
import { isPlatformFrame, findCallSiteIndex } from '../lib/stack';

export interface StackTraceProps {
  stackTrace: string[];
  className?: string;
}

export const StackTrace: FC<StackTraceProps> = ({
  stackTrace,
  className = '',
}) => {
  const [expanded, setExpanded] = useState(false);
  const framesId = useId();

  const callSiteIndex = useMemo(
    () => findCallSiteIndex(stackTrace),
    [stackTrace],
  );

  if (!stackTrace || stackTrace.length === 0) {
    return null;
  }

  const callSiteFrame =
    callSiteIndex !== -1 ? stackTrace[callSiteIndex] : stackTrace[0];

  return (
    <div
      className={`border border-border rounded-[4px] bg-bg overflow-hidden text-xs font-mono ${className}`}
    >
      {/* Header bar with toggle and copy */}
      <div className="flex items-center justify-between px-3 py-1.5 bg-surface border-b border-border">
        <button
          type="button"
          onClick={() => setExpanded(!expanded)}
          aria-expanded={expanded}
          aria-controls={framesId}
          className="flex items-center gap-2 text-text font-medium hover:text-accent cursor-pointer transition-colors"
        >
          <Icon
            name="chevron"
            size={13}
            className={`transition-transform duration-120 ${
              expanded ? 'rotate-90' : 'rotate-0'
            }`}
          />
          <span>Stack trace ({stackTrace.length} frames)</span>
        </button>

        <CopyButton
          text={stackTrace.join('\n')}
          label="Copy trace"
          className="text-[11px]"
        />
      </div>

      {/* Collapsed summary: shows call site frame */}
      {!expanded && callSiteFrame && (
        <div className="p-2.5 bg-surface/50 text-[11px] flex items-center justify-between gap-3">
          <div className="flex items-center gap-2 min-w-0">
            <span className="shrink-0 px-1.5 py-0.2 text-[10px] uppercase font-semibold text-accent border border-accent/40 bg-[rgba(63,185,80,0.12)] rounded">
              Call site
            </span>
            <span
              className="text-text font-medium truncate"
              title={callSiteFrame}
            >
              {callSiteFrame}
            </span>
          </div>

          <button
            type="button"
            onClick={() => setExpanded(true)}
            className="text-text-muted hover:text-accent shrink-0 text-[11px] underline cursor-pointer"
          >
            Show full trace
          </button>
        </div>
      )}

      {/* Expanded full list */}
      {expanded && (
        <div
          id={framesId}
          role="region"
          aria-label="Full stack trace"
          tabIndex={0}
          className="p-3 max-h-64 overflow-y-auto space-y-1 text-[11px] font-mono leading-snug focus:outline-none focus-visible:ring-1 focus-visible:ring-accent"
        >
          {stackTrace.map((frame, idx) => {
            const isPlatform = isPlatformFrame(frame);
            const isCallSite = idx === callSiteIndex;

            return (
              <div
                key={idx}
                className={`flex items-start gap-2 py-0.5 px-1 rounded transition-colors ${
                  isCallSite
                    ? 'bg-surface-2 text-text border-l-2 border-accent pl-1.5 font-semibold'
                    : isPlatform
                      ? 'text-text-muted/60'
                      : 'text-text font-medium'
                }`}
              >
                <span className="text-text-muted/50 select-none w-5 text-right shrink-0">
                  {idx}
                </span>

                <div className="flex-1 min-w-0 break-all">
                  <span>{frame}</span>
                  {isCallSite && (
                    <span className="ml-2 inline-flex items-center px-1 py-0 text-[9px] uppercase font-bold text-accent border border-accent/40 bg-[rgba(63,185,80,0.12)] rounded">
                      call site
                    </span>
                  )}
                </div>
              </div>
            );
          })}
        </div>
      )}
    </div>
  );
};
