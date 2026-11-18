import { useState, useId, useMemo, type FC } from 'react';
import { formatHexDump, hexToBytes, bytesToBase64 } from '../lib/hex';
import { downloadBytes, safeFileStem } from '../lib/download';
import { CopyButton } from './CopyButton';
import { Icon } from './Icon';

export interface HexViewProps {
  rawHex: string;
  title?: string;
  isTruncated?: boolean;
  limit?: number;
  className?: string;
}

const STORAGE_KEY = 'viewer:hex_show_ascii';

function getInitialShowAscii(): boolean {
  try {
    const saved = localStorage.getItem(STORAGE_KEY);
    return saved !== null ? saved === 'true' : true;
  } catch {
    return true;
  }
}

export const HexView: FC<HexViewProps> = ({
  rawHex,
  title,
  isTruncated = false,
  limit = 512,
  className = '',
}) => {
  const [showAscii, setShowAscii] = useState<boolean>(getInitialShowAscii);
  const dump = formatHexDump(rawHex);
  const toggleId = useId();
  const bytes = useMemo(() => hexToBytes(rawHex), [rawHex]);
  const base64 = useMemo(() => bytesToBase64(bytes), [bytes]);

  const handleDownload = () => {
    downloadBytes(bytes, `${safeFileStem(title)}.bin`);
  };

  const handleToggleAscii = () => {
    setShowAscii((prev) => {
      const next = !prev;
      try {
        localStorage.setItem(STORAGE_KEY, String(next));
      } catch {
        // Ignore localStorage errors
      }
      return next;
    });
  };

  return (
    <div
      className={`border border-border rounded-[4px] bg-bg overflow-hidden text-xs font-mono ${className}`}
    >
      {/* HexView Header Toolbar */}
      <div className="flex items-center justify-between px-3 py-1.5 bg-surface border-b border-border text-text-muted">
        <div className="flex items-center gap-2">
          {title && <span className="font-semibold text-text">{title}</span>}
          <span className="text-[11px] text-text-muted">
            ({dump.byteCount} {dump.byteCount === 1 ? 'byte' : 'bytes'})
          </span>
        </div>

        <div className="flex items-center flex-wrap justify-end gap-2">
          {/* ASCII Column Toggle */}
          <button
            type="button"
            id={toggleId}
            role="switch"
            aria-checked={showAscii}
            onClick={handleToggleAscii}
            className={`px-2 py-0.5 text-[11px] rounded border cursor-pointer transition-colors duration-100 ${
              showAscii
                ? 'border-accent text-accent bg-[rgba(63,185,80,0.1)]'
                : 'border-border text-text-muted hover:text-text'
            }`}
          >
            {showAscii ? 'ASCII on' : 'ASCII off'}
          </button>

          {/* Copy Raw Hex */}
          <CopyButton text={rawHex} label="Copy hex" />

          {/* Copy as Base64 (standard, padded) for CyberChef / scripts */}
          <CopyButton text={base64} label="Copy Base64" />

          {/* Save raw bytes as a .bin file (in-memory Blob, no network) */}
          <button
            type="button"
            onClick={handleDownload}
            disabled={bytes.length === 0}
            title={`Download ${dump.byteCount} raw bytes as a .bin file`}
            className="inline-flex items-center gap-1.5 px-2 py-1 text-xs font-mono font-medium rounded-[4px] border border-border text-text-muted hover:text-text hover:bg-surface-2 cursor-pointer transition-colors duration-120 focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-accent disabled:opacity-50 disabled:cursor-not-allowed"
          >
            <Icon name="download" size={13} className="shrink-0" />
            <span>Download .bin</span>
          </button>
        </div>
      </div>

      {/* Hex Dump Content */}
      <div className="p-3 overflow-x-auto text-[11px] leading-relaxed text-text font-mono select-text">
        {dump.lines.length === 0 ? (
          <div className="text-text-muted italic">Empty buffer (0 bytes)</div>
        ) : (
          dump.lines.map((line, idx) => (
            <div key={idx} className="flex gap-4 hover:bg-surface-2/40 px-1 rounded">
              {/* Offset */}
              <span className="text-text-muted select-none w-16 shrink-0">
                {line.offset}
              </span>

              {/* Hex bytes */}
              <span className="text-text font-mono tracking-wider shrink-0">
                {line.hexBytes.slice(0, 8).join(' ')}
                {line.hexBytes.length > 8 ? '  ' : ''}
                {line.hexBytes.slice(8).join(' ')}
                {/* Pad if fewer than 16 bytes */}
                {line.hexBytes.length < 16 && (
                  <span className="opacity-0 select-none">
                    {'   '.repeat(16 - line.hexBytes.length)}
                  </span>
                )}
              </span>

              {/* ASCII representation */}
              {showAscii && (
                <span className="text-text-muted border-l border-border/60 pl-3 select-text font-mono">
                  {line.ascii}
                </span>
              )}
            </div>
          ))
        )}
      </div>

      {/* Truncation Marker */}
      {isTruncated && (
        <div className="px-3 py-1.5 bg-[rgba(210,153,34,0.1)] border-t border-[rgba(210,153,34,0.3)] text-[var(--color-tamper)] text-[11px] flex items-center gap-1.5">
          <Icon name="warning" size={13} className="shrink-0" />
          <span>⚠ truncated at {limit} bytes</span>
        </div>
      )}
    </div>
  );
};
