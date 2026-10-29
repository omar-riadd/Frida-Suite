import { Button } from './components/Button';
import { Panel } from './components/Panel';
import { LoadScreen } from './features/load/LoadScreen';
import { SessionProvider } from './state/session-store';
import { useSessionStore } from './state/session-context';

function AppContent() {
  const { state, loadSession, closeSession } = useSessionStore();
  const session = state.session;

  if (!session) {
    return <LoadScreen onSessionLoaded={loadSession} />;
  }

  return (
    <div className="min-h-screen bg-[var(--color-bg)] text-[var(--color-text)] flex flex-col">
      <header className="border-b border-[var(--color-border)] bg-[var(--color-surface)] px-6 py-3 flex items-center justify-between">
        <div className="flex items-center gap-3">
          <span className="font-bold text-sm tracking-tight text-[var(--color-text)]">
            frida-suite viewer
          </span>
          <span className="text-[var(--color-border)]">|</span>
          <span className="font-mono text-xs text-[var(--color-text-muted)]">
            {session.fileName}
          </span>
          <span className="text-xs px-2 py-0.5 rounded bg-[var(--color-surface-2)] text-[var(--color-text-muted)] font-mono">
            {session.events.length} events
          </span>
        </div>
        <Button variant="ghost" onClick={closeSession}>
          Close session
        </Button>
      </header>

      <main className="flex-1 p-6 max-w-5xl mx-auto w-full">
        <Panel variant="default" className="flex flex-col gap-2">
          <h2 className="font-semibold text-base">Session Loaded Successfully</h2>
          <p className="text-sm text-[var(--color-text-muted)]">
            {session.events.length} events loaded from <code className="font-mono">{session.fileName}</code>.
            {session.errors.length > 0 && ` (${session.errors.length} malformed lines skipped).`}
          </p>
        </Panel>
      </main>
    </div>
  );
}

export function App() {
  return (
    <SessionProvider>
      <AppContent />
    </SessionProvider>
  );
}

export default App;
