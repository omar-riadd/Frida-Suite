import { Button } from './components/Button';
import { Tabs } from './components/Tabs';
import { LoadScreen } from './features/load/LoadScreen';
import { Overview } from './features/overview/Overview';
import { SessionProvider } from './state/session-store';
import { useSessionStore } from './state/session-context';

function AppContent() {
  const { state, filteredEvents, setTab, loadSession, closeSession } = useSessionStore();
  const session = state.session;

  if (!session) {
    return <LoadScreen onSessionLoaded={loadSession} />;
  }

  const { meta } = session;
  const navTabs = [
    { id: 'overview', label: 'Overview' },
    { id: 'timeline', label: 'Timeline', count: filteredEvents.length },
  ];

  return (
    <div className="min-h-screen bg-[var(--color-bg)] text-[var(--color-text)] flex flex-col">
      {/* Top Bar matching S2/S3 wireframe */}
      <header className="border-b border-[var(--color-border)] bg-[var(--color-surface)] px-6 py-2.5 flex items-center justify-between sticky top-0 z-20">
        <div className="flex items-center gap-4 min-w-0">
          <div className="flex flex-col">
            <span className="font-bold text-xs tracking-tight text-[var(--color-text)] uppercase font-mono">
              frida-suite viewer
            </span>
            <span className="font-mono text-xs text-[var(--color-text-muted)] truncate max-w-md">
              <strong className="text-[var(--color-text)] font-semibold">{meta.package}</strong>{' '}
              &middot; {meta.mode} &middot; {meta.device_id}
            </span>
          </div>

          <span className="text-[var(--color-border)] hidden sm:inline">&middot;</span>

          <span
            className="text-xs font-mono text-[var(--color-text-muted)] truncate max-w-xs hidden md:inline"
            title={session.fileName}
          >
            {session.fileName}
          </span>
        </div>

        <div className="flex items-center gap-4">
          <Tabs
            tabs={navTabs}
            activeTab={state.tab}
            onChange={(tabId) => setTab(tabId as 'overview' | 'timeline')}
            className="border-b-0"
          />

          <Button variant="ghost" onClick={closeSession}>
            Close session
          </Button>
        </div>
      </header>

      {/* Main Content Pane */}
      <main className="flex-1 p-6 max-w-6xl mx-auto w-full">
        {state.tab === 'overview' ? (
          <Overview />
        ) : (
          <div
            id="tabpanel-timeline"
            role="tabpanel"
            aria-labelledby="tab-timeline"
            className="p-8 text-center text-[var(--color-text-muted)] border border-[var(--color-border)] rounded-[6px] bg-[var(--color-surface)]"
          >
            <p className="font-mono text-sm">
              Timeline view with virtualized events list (U-008)
            </p>
            <p className="text-xs mt-2">
              Showing {filteredEvents.length} of {session.events.length} events
            </p>
          </div>
        )}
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
