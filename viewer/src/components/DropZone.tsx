import React, { useRef, useState } from 'react';
import { Button } from './Button';
import { Icon } from './Icon';

export interface DropZoneProps {
  onFileSelect: (file: File) => void;
  disabled?: boolean;
  accept?: string;
  className?: string;
}

export const DropZone: React.FC<DropZoneProps> = ({
  onFileSelect,
  disabled = false,
  accept = '.jsonl,application/x-ndjson,text/plain',
  className = '',
}) => {
  const [isDragOver, setIsDragOver] = useState(false);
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

    const files = e.dataTransfer.files;
    if (files && files.length > 0) {
      onFileSelect(files[0]);
    }
  };

  const handleInputChange = (e: React.ChangeEvent<HTMLInputElement>) => {
    const files = e.target.files;
    if (files && files.length > 0) {
      onFileSelect(files[0]);
    }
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
    </div>
  );
};
