import React, { useRef, useState } from 'react';
import { Button } from './Button';
import { Icon } from './Icon';
import { isAcceptedSessionFile } from '../lib/session-file';

export interface DropZoneProps {
  onFileSelect: (file: File) => void;
  disabled?: boolean;
  accept?: string;
  className?: string;
}

export const DropZone: React.FC<DropZoneProps> = ({
  onFileSelect,
  disabled = false,
  accept = '.jsonl,.ndjson,.txt,application/x-ndjson,text/plain',
  className = '',
}) => {
  const [isDragOver, setIsDragOver] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const inputRef = useRef<HTMLInputElement>(null);

  const handleDragEnter = (e: React.DragEvent<HTMLDivElement>) => {
    e.preventDefault();
    e.stopPropagation();
    if (!disabled) {
      setIsDragOver(true);
    }
  };

  const handleDragOver = (e: React.DragEvent<HTMLDivElement>) => {
    e.preventDefault();
    e.stopPropagation();
    if (!disabled && !isDragOver) {
      setIsDragOver(true);
    }
  };

  // Drag-and-drop bypasses the input's `accept` filter, and the file picker can be switched
  // to "All files", so validate here before handing the file to the parser.
  const selectFiles = (files: FileList | null) => {
    if (!files || files.length === 0) return;
    if (files.length > 1) {
      setError('Please drop a single session file.');
      return;
    }
    const file = files[0];
    if (!isAcceptedSessionFile(file.name)) {
      setError(`"${file.name}" is not a session log. Expected a .jsonl, .ndjson or .txt file.`);
      return;
    }
    setError(null);
    onFileSelect(file);
  };

  const handleDragLeave = (e: React.DragEvent<HTMLDivElement>) => {
    e.preventDefault();
    e.stopPropagation();
    setIsDragOver(false);
  };

  const handleDrop = (e: React.DragEvent<HTMLDivElement>) => {
    e.preventDefault();
    e.stopPropagation();
    setIsDragOver(false);

    if (disabled) return;

    selectFiles(e.dataTransfer.files);
  };

  const handleInputChange = (e: React.ChangeEvent<HTMLInputElement>) => {
    selectFiles(e.target.files);
    // Reset value so re-selecting the same file triggers change
    if (inputRef.current) {
      inputRef.current.value = '';
    }
  };

  const handleButtonClick = () => {
    inputRef.current?.click();
  };

  return (
    <div
      onDragEnter={handleDragEnter}
      onDragOver={handleDragOver}
      onDragLeave={handleDragLeave}
      onDrop={handleDrop}
      className={`relative flex flex-col items-center justify-center p-8 rounded-md border-2 border-dashed transition-colors duration-150 ${
        disabled
          ? 'border-[var(--color-border)] opacity-50 cursor-not-allowed bg-[var(--color-surface)]'
          : isDragOver
            ? 'border-[var(--color-accent)] bg-[var(--color-surface-2)] text-[var(--color-text)]'
            : 'border-[var(--color-border)] bg-[var(--color-surface)] hover:border-[var(--color-text-muted)] text-[var(--color-text-muted)]'
      } ${className}`}
      data-testid="dropzone-container"
    >
      <input
        ref={inputRef}
        type="file"
        accept={accept}
        disabled={disabled}
        onChange={handleInputChange}
        className="sr-only"
        aria-label="Upload session JSONL file"
        tabIndex={-1}
      />

      <div className="flex flex-col items-center gap-3 text-center pointer-events-none">
        <Icon name="upload" className="w-8 h-8 text-[var(--color-text-muted)]" />
        <p className="text-sm">
          <span className="font-medium text-[var(--color-text)]">Drop a session .jsonl here</span>{' '}
          or
        </p>
      </div>

      <div className="mt-3">
        <Button
          type="button"
          variant="primary"
          disabled={disabled}
          onClick={handleButtonClick}
        >
          Choose file
        </Button>
      </div>

      {error && (
        <p role="alert" className="mt-3 text-xs text-[var(--color-danger)] text-center">
          {error}
        </p>
      )}
    </div>
  );
};
