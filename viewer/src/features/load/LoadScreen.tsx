import React, { useEffect } from 'react';
import { Button } from '../../components/Button';
import { DropZone } from '../../components/DropZone';
import { ErrorBanner } from '../../components/ErrorBanner';
import { Icon } from '../../components/Icon';
import { Panel } from '../../components/Panel';
import { ProgressBar } from '../../components/ProgressBar';
import { useParseFile, type ParseFileResult } from '../../lib/use-parse-file';

export interface LoadScreenProps {
  onSessionLoaded: (result: ParseFileResult) => void;
  className?: string;
}

export const LoadScreen: React.FC<LoadScreenProps> = ({
  onSessionLoaded,
  className = '',
}) => {
  const {
    status,
    progress,
    fatalReason,
    partialErrors,
    result,
    parseFile,
    confirmLargeFile,
    loadSampleSession,
    dismissFatal,
    proceedWithPartial,
    reset,
  } = useParseFile();

  // `#demo` opens the bundled sample directly, so a demo link needs no extra click.
  // The fragment is cleared so closing the session returns to the normal load screen.
  useEffect(() => {
    if (window.location.hash === '#demo') {
      window.history.replaceState(null, '', window.location.pathname + window.location.search);
      void loadSampleSession();
    }
    // Runs once on mount; loadSampleSession is stable for the screen's lifetime.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  useEffect(() => {
    if (status === 'done' && result) {
      onSessionLoaded(result);
    }
  }, [status, result, onSessionLoaded]);

  return (
    <div
      className={`min-h-screen flex flex-col items-center justify-center p-6 bg-[var(--color-bg)] text-[var(--color-text)] ${className}`}
    >
      <main className="w-full max-w-xl flex flex-col gap-6">
        <header className="flex flex-col items-center text-center gap-2">
          <h1 className="text-2xl font-bold tracking-tight text-[var(--color-text)]">
            frida-suite viewer
          </h1>
          <p className="text-sm text-[var(--color-text-muted)]">
            Offline log inspector for runtime crypto API & anti-tamper detection
          </p>
        </header>

        {status === 'fatal' && fatalReason && (
          <ErrorBanner
            variant="fatal"
            message={fatalReason}
            onDismiss={dismissFatal}
          />
        )}

        {status === 'partial' && (
          <ErrorBanner
            variant="partial"
            message={`${partialErrors.length} malformed lines were encountered and skipped during parsing.`}
            lineNumbers={partialErrors.map((e) => e.line)}
            onContinue={proceedWithPartial}
            onDismiss={reset}
          />
        )}

        {status === 'needsConfirm' && (
          <Panel variant="warning" className="flex flex-col gap-3">
            <h2 className="text-sm font-semibold text-[var(--color-tamper)] flex items-center gap-2">
              <Icon name="warning" size={16} /> Large File Warning
            </h2>
            <p className="text-sm text-[var(--color-text)]">
              This file exceeds the recommended 200 MB limit. Processing large files
              in-browser may consume substantial memory.
            </p>
            <div className="flex items-center gap-3 mt-2">
              <Button variant="primary" onClick={confirmLargeFile}>
                Load anyway
              </Button>
              <Button variant="ghost" onClick={reset}>
                Cancel
              </Button>
            </div>
          </Panel>
        )}

        <section aria-label="File upload section" className="flex flex-col gap-4">
          <DropZone
            onFileSelect={parseFile}
            disabled={status === 'parsing'}
          />

          {status === 'parsing' && (
            <div
              className="flex flex-col gap-2 mt-2"
              aria-live="polite"
              aria-atomic="true"
            >
              <ProgressBar
                progress={progress.percent}
                label={`Parsing session log (${progress.percent}%)...`}
              />
              <span className="sr-only">
                Parsed {progress.percent} percent of file
              </span>
            </div>
          )}

          <div className="flex items-center justify-center">
            <Button
              type="button"
              variant="ghost"
              disabled={status === 'parsing'}
              onClick={loadSampleSession}
            >
              Load sample session
            </Button>
          </div>
        </section>

        <footer className="flex items-start gap-2.5 p-3.5 rounded border border-[var(--color-border)] bg-[var(--color-surface)] text-xs text-[var(--color-text-muted)]">
          <Icon name="lock" className="w-4 h-4 shrink-0 mt-0.5 text-[var(--color-accent)]" />
          <p className="leading-relaxed">
            <strong className="text-[var(--color-text)] font-medium">Runs fully offline.</strong> The
            file never leaves this browser tab and is not saved to any server or local storage.
            Session logs may contain cryptographic key material.
          </p>
        </footer>
      </main>
    </div>
  );
};
