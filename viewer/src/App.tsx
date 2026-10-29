import { useState } from 'react'
import { Button } from './components/Button.tsx'
import { Badge } from './components/Badge.tsx'
import { Panel } from './components/Panel.tsx'
import { EmptyState } from './components/EmptyState.tsx'
import { ProgressBar } from './components/ProgressBar.tsx'
import { ErrorBanner } from './components/ErrorBanner.tsx'
import { Icon } from './components/Icon.tsx'

export function App() {
  const [showError, setShowError] = useState(true)

  return (
    <main className="min-h-screen bg-[var(--color-bg)] text-[var(--color-text)] p-6 space-y-6 max-w-4xl mx-auto">
      <header className="border-b border-[var(--color-border)] pb-4 flex items-center justify-between">
        <div>
          <h1 className="text-xl font-bold tracking-tight">frida-suite viewer</h1>
          <p className="text-sm text-[var(--color-text-muted)]">
            Offline Android Crypto & Anti-Tamper Session Inspector
          </p>
        </div>
        <div className="flex gap-2">
          <Button variant="primary">Load File</Button>
          <Button variant="ghost">Sample Session</Button>
          <Button variant="icon-only" aria-label="Lock settings">
            <Icon name="lock" size={16} />
          </Button>
        </div>
      </header>

      {/* Temporary Component Demo Section (U-002) */}
      <section className="space-y-6" aria-label="Component Demo">
        <div>
          <h2 className="text-sm font-mono text-[var(--color-text-muted)] mb-2 uppercase tracking-wider">
            Badges
          </h2>
          <div className="flex flex-wrap gap-2">
            <Badge variant="crypto">CRYPTO</Badge>
            <Badge variant="tamper">TAMPER</Badge>
            <Badge variant="session">SESSION</Badge>
            <Badge variant="other">OTHER</Badge>
            <Badge variant="warning">WARNING</Badge>
            <Badge variant="danger">TRUNCATED</Badge>
          </div>
        </div>

        <div>
          <h2 className="text-sm font-mono text-[var(--color-text-muted)] mb-2 uppercase tracking-wider">
            Panels
          </h2>
          <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
            <Panel variant="default">
              <h3 className="font-semibold text-sm mb-1">Standard Session Info</h3>
              <p className="text-xs text-[var(--color-text-muted)]">
                Package: com.insecurebankv2 &middot; Device: emulator-5554
              </p>
            </Panel>
            <Panel variant="warning">
              <h3 className="font-semibold text-sm text-[var(--color-tamper)] mb-1">
                Framework Notice
              </h3>
              <p className="text-xs text-[var(--color-text-muted)]">
                Target runtime utilizes custom native TrustManager.
              </p>
            </Panel>
          </div>
        </div>

        <div>
          <h2 className="text-sm font-mono text-[var(--color-text-muted)] mb-2 uppercase tracking-wider">
            Progress Bar
          </h2>
          <ProgressBar progress={68} label="Reading session stream" />
        </div>

        {showError && (
          <div>
            <h2 className="text-sm font-mono text-[var(--color-text-muted)] mb-2 uppercase tracking-wider">
              Error Banners
            </h2>
            <div className="space-y-3">
              <ErrorBanner
                variant="partial"
                message="4 non-fatal malformed lines were encountered and skipped during parsing."
                lineNumbers={[18, 42, 99, 104]}
                onDismiss={() => setShowError(false)}
                onContinue={() => setShowError(false)}
              />
            </div>
          </div>
        )}

        <div>
          <h2 className="text-sm font-mono text-[var(--color-text-muted)] mb-2 uppercase tracking-wider">
            Empty State
          </h2>
          <Panel variant="default">
            <EmptyState
              variant="none-selected"
              action={<Button variant="ghost">Browse Timeline</Button>}
            />
          </Panel>
        </div>
      </section>
    </main>
  )
}

export default App
