# Frida Suite Session Viewer

A lightweight, local, offline static web application for triaging and inspecting `frida-suite` runtime JSON Lines session logs (`*.jsonl`).

---

## Features

- **S1: Load Screen**:
  - Drag-and-drop or file picker upload for `.jsonl` session files.
  - "Load sample session" button with bundled sanitized lab session.
  - Streaming parser in a Web Worker for multi-megabyte / 50k+ event logs with live byte progress.
  - Resilient line error tracking displaying syntax and envelope validation errors without crashing.
- **S2: Session Overview**:
  - Metadata header: Target package, execution mode (attach/spawn), device ID, framework, tool version.
  - Framework detection notices (e.g., non-Dalvik warning for Flutter / React Native).
  - Stat cards for categories, distinct cryptographic algorithms, anti-tamper techniques, and tool notes.
  - Interactive table rows that instantly filter the timeline.
- **S3: Virtualized Event Timeline**:
  - High-performance DOM virtualization via `@tanstack/react-virtual` maintaining ~30 DOM rows.
  - Formatted local timestamps with UTC tooltip inspection.
  - Search input debounced by 150 ms with `/` keyboard shortcut; matches hook, class, method, summary, argument values and stack trace frames.
  - Category filter toggles (`crypto`, `tamper`, `session`) and hook multi-select.
- **S4: Event Detail Pane**:
  - Structured arguments table with per-hook schema awareness and generic key/value fallback.
  - `HexView`: 16-bytes/line layout with offsets, ASCII toggle, Copy hex / Copy Base64, "Download .bin" (in-memory blob, no network), and truncation indicators.
  - `StackTrace`: Framework frames dimmed, app call-site automatically detected and highlighted.
  - Single-click "Copy event JSON" and hex values.
  - Responsive layout (side-by-side on desktop, modal overlay on viewports < 1024px). The overlay traps focus, closes on `Esc` or backdrop click, and returns focus to the timeline.
- **Accessibility & Keyboard Navigation**:
  - Full keyboard triage (`↑/↓` or `j/k` to navigate, `Enter` to view detail, `Esc` to close pane/clear search).
  - Formally audited against WCAG 2.2 AA standards with Axe-core (0 violations).

---

## Security & Privacy Model

Session logs captured during authorized security testing may contain sensitive application data, including encryption keys, IVs, and plaintext payloads. The viewer is designed from the ground up for strict confidentiality:

1. **Zero External Requests**:
   - Built with an offline Content Security Policy (CSP):
     ```text
     default-src 'self'; connect-src 'none'; script-src 'self'; worker-src 'self'; style-src 'self'; font-src 'self'; img-src 'self' data:; object-src 'none'; base-uri 'none'; form-action 'none'
     ```
   - `connect-src 'none'` guarantees the browser tab cannot send HTTP requests, telemetry, or WebSocket traffic to external servers.
   - `style-src 'self'` has no `'unsafe-inline'`: styles ship as a same-origin `.css` file, and React's `style` prop (virtualized rows, progress bar) is applied through the CSSOM, which CSP does not restrict. The policy lives in `OFFLINE_CSP` in `vite.config.ts`.
2. **Zero Persistence**:
   - The session log is parsed in a Web Worker and held in memory only.
   - Nothing is written to `localStorage`, `IndexedDB`, cookies, or URL query parameters.
   - Clicking "Close session" disposes of all object references.
   - Only user UI display preferences (e.g., HexView ASCII mode toggle) are saved to `localStorage`.
3. **Untrusted Data Sanitization**:
   - All strings originating from the hooked target app (class names, arguments, return values) are rendered strictly as text. `dangerouslySetInnerHTML` and `eval` are banned and enforced via ESLint.

---

## Why Local Serving is Required (No `file://`)

Browsers (Chromium, Firefox) restrict JavaScript ES modules and Web Workers when loaded from the `file://` protocol due to local file origin isolation policies (C-03). 

To use the viewer, serve it via local loopback (`127.0.0.1`):

```bash
# Option 1: Preview using Vite
cd viewer
npm ci
npm run build
npm run preview -- --host 127.0.0.1

# Option 2: Zero-dependency Node server
node scripts/serve-dist.mjs
```

Then open your browser at `http://127.0.0.1:4173`.

---

## Development & Verification

```bash
# Install dependencies
npm ci

# Generate synthetic schema fixtures (small, large, malformed, flutter, old-format)
npm run fixtures

# Run linter & TypeScript typecheck
npm run lint
npm run typecheck

# Run unit tests (including schema, parser, stats, and real session sanitization guard)
npm run test -- --run

# Run Playwright E2E and WCAG 2.2 AA accessibility audits
npm run test:e2e

# Build production bundle
npm run build
```

---

## Performance Budgets

- **Bundle Size**: Main JS gzip bundle is budget-capped at <= 150 KB gzip (actual: ~109 KB gzip).
- **Parse Budget**: Parses 50,000 events in under 3 seconds in a background Web Worker without blocking the UI.
