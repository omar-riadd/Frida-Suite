import { useState, useRef, useEffect, type FC } from 'react';
import { Icon } from './Icon';

export interface CopyButtonProps {
  text: string;
  label?: string;
  iconOnly?: boolean;
  className?: string;
}

export const CopyButton: FC<CopyButtonProps> = ({
  text,
  label = 'Copy',
  iconOnly = false,
  className = '',
}) => {
  const [copied, setCopied] = useState(false);
  const timerRef = useRef<ReturnType<typeof setTimeout> | null>(null);

  useEffect(() => {
    return () => {
      if (timerRef.current) {
        clearTimeout(timerRef.current);
      }
    };
  }, []);

  const handleCopy = async () => {
    try {
      if (navigator.clipboard && navigator.clipboard.writeText) {
        await navigator.clipboard.writeText(text);
      } else {
        // Fallback for older test environments
        const textArea = document.createElement('textarea');
        textArea.value = text;
        document.body.appendChild(textArea);
        textArea.select();
        document.execCommand('copy');
        document.body.removeChild(textArea);
      }

      setCopied(true);
      if (timerRef.current) {
        clearTimeout(timerRef.current);
      }
      timerRef.current = setTimeout(() => {
        setCopied(false);
      }, 2000);
    } catch (err) {
      console.error('Failed to copy text: ', err);
    }
  };

  return (
    <div className="inline-flex items-center">
      <button
        type="button"
        onClick={handleCopy}
        aria-label={iconOnly ? (copied ? 'Copied' : label) : undefined}
        title={copied ? 'Copied' : label}
        className={`inline-flex items-center gap-1.5 px-2 py-1 text-xs font-mono font-medium rounded-[4px] border cursor-pointer transition-colors duration-120 focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-accent ${
          copied
            ? 'border-accent text-accent bg-[rgba(63,185,80,0.12)]'
            : 'border-border text-text-muted hover:text-text hover:bg-surface-2'
        } ${className}`}
      >
        <Icon name={copied ? 'check' : 'copy'} size={13} className="shrink-0" />
        {!iconOnly && <span>{copied ? 'Copied' : label}</span>}
      </button>

      {/* Screen reader announcement */}
      <span className="sr-only" role="status" aria-live="polite">
        {copied ? 'Copied to clipboard' : ''}
      </span>
    </div>
  );
};
