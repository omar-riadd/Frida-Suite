import React from 'react';
import fs from 'node:fs';
import path from 'node:path';
import { act, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { describe, expect, it, vi } from 'vitest';
import { DropZone } from '../../src/components/DropZone';
import { isAcceptedSessionFile } from '../../src/lib/session-file';
import { LoadScreen } from '../../src/features/load/LoadScreen';

describe('DropZone Component', () => {
  it('renders upload icon, text, and Choose file button', () => {
    const onFileSelect = vi.fn();
    render(<DropZone onFileSelect={onFileSelect} />);

    expect(screen.getByText(/Drop a session \.jsonl here/i)).toBeTruthy();
    expect(screen.getByRole('button', { name: /Choose file/i })).toBeTruthy();
  });

  it('toggles drag-over styles when dragging over', () => {
    const onFileSelect = vi.fn();
    render(<DropZone onFileSelect={onFileSelect} />);
    const container = screen.getByTestId('dropzone-container');

    fireEvent.dragEnter(container, { dataTransfer: { files: [] } });
    expect(container.className).toContain('border-[var(--color-accent)]');

    fireEvent.dragLeave(container);
    expect(container.className).not.toContain('border-[var(--color-accent)]');
  });

  it('triggers onFileSelect when a file is selected via input', () => {
    const onFileSelect = vi.fn();
    render(<DropZone onFileSelect={onFileSelect} />);
    const file = new File(['{"hook": "test"}'], 'test.jsonl', { type: 'text/plain' });
    const input = screen.getByLabelText(/Upload session JSONL file/i) as HTMLInputElement;

    fireEvent.change(input, { target: { files: [file] } });
    expect(onFileSelect).toHaveBeenCalledWith(file);
  });

  it('triggers onFileSelect when a file is dropped', () => {
    const onFileSelect = vi.fn();
    render(<DropZone onFileSelect={onFileSelect} />);
    const container = screen.getByTestId('dropzone-container');
    const file = new File(['{"hook": "test"}'], 'dropped.jsonl', { type: 'text/plain' });

    fireEvent.drop(container, {
      dataTransfer: {
        files: [file],
      },
    });

    expect(onFileSelect).toHaveBeenCalledWith(file);
  });

  it('rejects non-session file types with an inline error (drop and picker)', () => {
    const onFileSelect = vi.fn();
    render(<DropZone onFileSelect={onFileSelect} />);
    const container = screen.getByTestId('dropzone-container');

    const png = new File(['PNG'], 'screenshot.png', { type: 'image/png' });
    fireEvent.drop(container, { dataTransfer: { files: [png] } });
    expect(onFileSelect).not.toHaveBeenCalled();
    expect(screen.getByRole('alert').textContent).toMatch(/screenshot\.png.*not a session log/i);

    const input = screen.getByLabelText(/Upload session JSONL file/i) as HTMLInputElement;
    fireEvent.change(input, { target: { files: [new File(['x'], 'report.pdf')] } });
    expect(onFileSelect).not.toHaveBeenCalled();

    // A valid file (case-insensitive extension) clears the error and is accepted
    const ok = new File(['{}'], 'SESSION.JSONL');
    fireEvent.drop(container, { dataTransfer: { files: [ok] } });
    expect(onFileSelect).toHaveBeenCalledWith(ok);
    expect(screen.queryByRole('alert')).toBeNull();
  });

  it('asks for a single file when several are dropped', () => {
    const onFileSelect = vi.fn();
    render(<DropZone onFileSelect={onFileSelect} />);
    fireEvent.drop(screen.getByTestId('dropzone-container'), {
      dataTransfer: { files: [new File([''], 'a.jsonl'), new File([''], 'b.jsonl')] },
    });
    expect(onFileSelect).not.toHaveBeenCalled();
    expect(screen.getByRole('alert').textContent).toMatch(/single session file/i);
  });

  it('accepts .jsonl, .ndjson and .txt names case-insensitively', () => {
    expect(isAcceptedSessionFile('com.app_20261030-032216.jsonl')).toBe(true);
    expect(isAcceptedSessionFile('x.NDJSON')).toBe(true);
    expect(isAcceptedSessionFile('x.txt')).toBe(true);
    expect(isAcceptedSessionFile('x.json')).toBe(false);
    expect(isAcceptedSessionFile('x.jsonl.png')).toBe(false);
  });

  it('ignores drop and input changes when disabled', () => {
    const onFileSelect = vi.fn();
    render(<DropZone onFileSelect={onFileSelect} disabled={true} />);
    const container = screen.getByTestId('dropzone-container');
    const file = new File(['test'], 'test.jsonl');

    fireEvent.drop(container, { dataTransfer: { files: [file] } });
    const button = screen.getByRole('button', { name: /Choose file/i }) as HTMLButtonElement;
    expect(button.disabled).toBe(true);
  });
});

describe('LoadScreen Component', () => {
  it('renders title, drop zone, sample button, and privacy note in idle state', () => {
    const onSessionLoaded = vi.fn();
    render(<LoadScreen onSessionLoaded={onSessionLoaded} />);

    expect(screen.getByRole('heading', { level: 1, name: /frida-suite viewer/i })).toBeTruthy();
    expect(screen.getByRole('button', { name: /Choose file/i })).toBeTruthy();
    expect(screen.getByRole('button', { name: /Load sample session/i })).toBeTruthy();
    expect(screen.getByText(/Runs fully offline\./i)).toBeTruthy();
  });

  it('loads sample session on "Load sample session" click', async () => {
    const onSessionLoaded = vi.fn();
    render(<LoadScreen onSessionLoaded={onSessionLoaded} />);

    const sampleButton = screen.getByRole('button', { name: /Load sample session/i });
    await act(async () => {
      fireEvent.click(sampleButton);
    });

    await waitFor(() => {
      expect(onSessionLoaded).toHaveBeenCalled();
    });

    const callArg = onSessionLoaded.mock.calls[0][0];
    expect(callArg.fileName).toBe('sample-session.jsonl');
    expect(callArg.events.length).toBeGreaterThanOrEqual(35);
  });

  it('opens the bundled sample when the URL fragment is #demo, then clears it', async () => {
    window.history.replaceState(null, '', '/#demo');
    const onSessionLoaded = vi.fn();
    render(<LoadScreen onSessionLoaded={onSessionLoaded} />);

    await waitFor(() => {
      expect(onSessionLoaded).toHaveBeenCalled();
    });
    expect(onSessionLoaded.mock.calls[0][0].fileName).toBe('sample-session.jsonl');
    expect(window.location.hash).toBe('');
  });

  it('does not auto-load without the #demo fragment', async () => {
    window.history.replaceState(null, '', '/');
    const onSessionLoaded = vi.fn();
    render(<LoadScreen onSessionLoaded={onSessionLoaded} />);
    await new Promise((r) => setTimeout(r, 50));
    expect(onSessionLoaded).not.toHaveBeenCalled();
  });

  it('shows fatal ErrorBanner when an empty file is loaded', async () => {
    const onSessionLoaded = vi.fn();
    render(<LoadScreen onSessionLoaded={onSessionLoaded} />);

    const emptyFile = new File([], 'empty.jsonl', { type: 'text/plain' });
    const input = screen.getByLabelText(/Upload session JSONL file/i);

    await act(async () => {
      fireEvent.change(input, { target: { files: [emptyFile] } });
    });

    await waitFor(() => {
      expect(screen.getByText(/File is empty/i)).toBeTruthy();
    });
    expect(onSessionLoaded).not.toHaveBeenCalled();
  });

  it('shows partial ErrorBanner and allows continuing when malformed.jsonl is loaded', async () => {
    const fixturePath = path.resolve(__dirname, '../../fixtures/malformed.jsonl');
    const content = fs.readFileSync(fixturePath, 'utf8');
    const malformedFile = new File([content], 'malformed.jsonl', { type: 'application/x-ndjson' });

    const onSessionLoaded = vi.fn();
    render(<LoadScreen onSessionLoaded={onSessionLoaded} />);

    const input = screen.getByLabelText(/Upload session JSONL file/i);

    await act(async () => {
      fireEvent.change(input, { target: { files: [malformedFile] } });
    });

    // Should display partial error banner
    await waitFor(() => {
      expect(
        screen.getByText(/5 malformed lines were encountered and skipped during parsing\./i),
      ).toBeTruthy();
    });

    expect(screen.getByText(/Bad line numbers \(5\):/i)).toBeTruthy();
    expect(onSessionLoaded).not.toHaveBeenCalled();

    // Click "Continue with valid events"
    const continueButton = screen.getByRole('button', { name: /Continue with valid events/i });
    await act(async () => {
      fireEvent.click(continueButton);
    });

    await waitFor(() => {
      expect(onSessionLoaded).toHaveBeenCalled();
    });

    const result = onSessionLoaded.mock.calls[0][0];
    expect(result.events.length).toBeGreaterThanOrEqual(10);
    expect(result.errors).toHaveLength(5);
  });
});
