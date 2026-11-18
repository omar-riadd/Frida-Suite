import { useEffect, useRef, type FC, type KeyboardEvent, type ReactNode, type RefObject } from 'react';

const FOCUSABLE =
  'a[href], button:not([disabled]), input:not([disabled]), select:not([disabled]), ' +
  'textarea:not([disabled]), [tabindex]:not([tabindex="-1"])';

export interface ModalDialogProps {
  /** Accessible name of the dialog. */
  label: string;
  onClose: () => void;
  children: ReactNode;
  /** Element to focus when the dialog closes; defaults to whatever was focused on open. */
  returnFocusRef?: RefObject<HTMLElement | null>;
  className?: string;
  panelClassName?: string;
}

function focusableIn(root: HTMLElement): HTMLElement[] {
  return Array.from(root.querySelectorAll<HTMLElement>(FOCUSABLE));
}

/**
 * Accessible modal: moves focus inside on open, traps Tab / Shift+Tab within the panel
 * (re-queried on every keypress so dynamic content such as an expanded stack trace is
 * included), closes on Escape and on backdrop click, and returns focus on close.
 */
export const ModalDialog: FC<ModalDialogProps> = ({
  label,
  onClose,
  children,
  returnFocusRef,
  className = '',
  panelClassName = '',
}) => {
  const panelRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    const previouslyFocused =
      document.activeElement instanceof HTMLElement ? document.activeElement : null;
    const returnTarget = returnFocusRef?.current ?? null;

    const panel = panelRef.current;
    if (panel) {
      (focusableIn(panel)[0] ?? panel).focus();
    }

    return () => {
      const target =
        returnTarget && returnTarget.isConnected
          ? returnTarget
          : previouslyFocused && previouslyFocused.isConnected
            ? previouslyFocused
            : null;
      target?.focus();
    };
    // Run once per open; the return target is captured at open time.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const handleKeyDown = (e: KeyboardEvent<HTMLDivElement>) => {
    if (e.key === 'Escape') {
      e.preventDefault();
      e.stopPropagation();
      onClose();
      return;
    }
    if (e.key !== 'Tab' || !panelRef.current) return;

    const items = focusableIn(panelRef.current);
    if (items.length === 0) {
      e.preventDefault();
      panelRef.current.focus();
      return;
    }
    const first = items[0];
    const last = items[items.length - 1];
    const active = document.activeElement;
    const inside = active instanceof Node && panelRef.current.contains(active);

    if (e.shiftKey && (active === first || !inside || active === panelRef.current)) {
      e.preventDefault();
      last.focus();
    } else if (!e.shiftKey && (active === last || !inside)) {
      e.preventDefault();
      first.focus();
    }
  };

  return (
    <div
      role="dialog"
      aria-modal="true"
      aria-label={label}
      onKeyDown={handleKeyDown}
      onClick={(e) => {
        // Backdrop click (not clicks that bubble up from the panel) closes the dialog
        if (e.target === e.currentTarget) onClose();
      }}
      className={className}
    >
      <div ref={panelRef} tabIndex={-1} className={`focus:outline-none ${panelClassName}`}>
        {children}
      </div>
    </div>
  );
};
