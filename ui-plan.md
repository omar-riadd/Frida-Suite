# UI Plan: Frida Suite Session Viewer

Companion to `plan.md` (backend). Backend change requests (PCR-001 to PCR-010, with `docs/EVENT_SCHEMA.md` in Appendix A) have been approved and applied directly into `plan.md`.

---

## 1. Summary and Scope

**What the UI delivers (MVP):** A **local, static, offline web viewer** for `frida-suite` session logs (`*.jsonl`, plan.md §2). You drop or pick a session file in the browser, and it shows:
- a session overview: target package, device, framework warning, event counts, algorithms seen, tamper checks fired, capped hooks
- a filterable, virtualized event timeline
- an event detail panel with args, a hex view, truncation markers and the stack trace

There is no server, no network calls, and the log is never stored.

**Target users:** you, as the pentester reviewing a session after an authorized test, plus recruiters or reviewers looking at the repo (the demo value).
**Platform:** desktop browsers (Chromium, Firefox) on Kali. Mobile is not a target.

**Out of scope (MVP)**
- Controlling the CLI from the UI (attach, spawn, config editing)
- Live streaming during a session
- Any backend server
- Comparing multiple sessions
- Exporting from the UI (the Markdown report stays the CLI's job, T-011)
- Light theme, i18n/RTL, mobile layout

**Later**
- `frida-suite view <session.jsonl>`: a CLI command that serves the built viewer on 127.0.0.1
- Live mode through a local WebSocket bridge in the orchestrator. This needs a backend server, so it would require a new plan change request.
- Comparing two sessions (diffing hook counts)
- Single-file build (for example `vite-plugin-singlefile`) so the viewer opens straight from `file://`. This adds a dependency, so it is deferred.
- Charts (an event-rate timeline), light theme, a config.yaml editor
- (A public demo on GitHub Pages is planned as stretch task U-014, not Later, because it is cheap and helps the CV. The page has no data and cannot send any: same CSP.)

**Assumptions**
- The UI is built **after the backend MVP (week 6+)**, against the final JSONL format (your answer).
- About 8-10 h/week, 2 weeks, about 20 h total ("you decide" answer).
- English only, no RTL. You did not mention Arabic. CSS logical properties are used anyway, so RTL is cheap later.
- It lives in the same repo, in a `viewer/` folder next to `frida-suite/`.
- npm 11.19.0 (seen) is the package manager. pnpm is not installed (seen).
- PCR-001 to PCR-006, PCR-009 and PCR-010 are accepted. For any that are rejected, the "If rejected" fallback in `plan-change-requests.md` (mirrored in the §5 contract table) applies.

---

## 2. UX Strategy and Information Architecture

**Personas**
- **Pentester (primary):** has just finished a session against InsecureBankv2 or a similar app. Wants three answers fast: what crypto runs, with which keys and IVs, and which defenses the app checks. Comfortable with the keyboard.
- **Reviewer/recruiter (secondary):** opens the demo with the sample session bundled in the repo. Must understand it within 30 seconds.

**Primary journeys**
1. *Triage:* open viewer → drop file → read the overview (framework OK? algorithms? tamper checks?) → click an algorithm → timeline filtered to it → open an event → copy the key or IV hex.
2. *Hunt a call:* timeline → search "doFinal" or a class name → move through the results with the keyboard → read the stack trace to find the app's call site.
3. *Explain a silent session:* drop file → the overview shows "Framework: flutter. Java hooks will not fire" (from T-004a) → done.
4. *Demo:* open viewer → "Load sample session" → explore.

**Navigation:** single page, no router. When a session is loaded, a top bar shows the file name, a "Close session" button, and two tabs: **Overview** and **Timeline**. The event detail is a right-hand pane inside Timeline.

**Wireframes (ASCII, the only wireframe tool needed at this size)**
```
LOAD SCREEN
┌──────────────────────────────────────────────────────────┐
│ frida-suite viewer                                       │
│  ┌────────────────────────────────────────────────────┐  │
│  │   Drop a session .jsonl here  or  [Choose file]     │  │
│  └────────────────────────────────────────────────────┘  │
│  [Load sample session]                                   │
│  🔒 Runs fully offline. The file never leaves this tab   │
│     and is not saved. Logs may contain key material.     │
└──────────────────────────────────────────────────────────┘

TIMELINE
┌───────────────────────────────────────────────────────────────┐
│ com.example.bank · attach · emulator-5554     [Close session] │
│ [Overview] [Timeline]                                         │
├───────────────────────────────────────────────────────────────┤
│ Search [________]  Category [crypto][tamper][session]  Hook ▾ │
│ 1,204 of 3,880 events                                         │
├──────────────────────────────────┬────────────────────────────┤
│ 10:15:03.123 CRYPTO cipher_init  │ crypto.cipher_init         │
│ 10:15:03.130 CRYPTO cipher_dofin │ javax.crypto.Cipher.init   │
│▶10:15:04.002 TAMPER root_check   │ Args                       │
│ ...  (virtualized)               │  opmode   ENCRYPT          │
│                                  │  key_hex  3f9a…  [Copy]    │
│                                  │  ⚠ truncated at 512 bytes  │
│                                  │ Stack trace (12 frames) ▾  │
└──────────────────────────────────┴────────────────────────────┘
```
Prototyping is done straight in the browser with `npm run dev` against fixture files. No design tool is needed.

**Screen inventory**

The "Endpoints used" column becomes **"Data source"**, because the backend has no HTTP API (see C-00). All data comes from one `.jsonl` file the user picks.

| Screen | Purpose | Roles | Data needed | Data source (from plan.md) | States |
|---|---|---|---|---|---|
| S1 Load | Pick, drop or load a sample file; show parse progress and errors | single local user | File contents | `*.jsonl` written by T-004 Logger; sample = sanitized real session bundled as `src/assets/sample-session.jsonl` (U-013) | idle, drag-over, parsing (progress %), error (fatal: empty, not JSONL, too large), partial (N bad lines, continue?) |
| S2 Overview | Session metadata, framework warning, counts per category and hook (capped counts shown as "500+"), algorithms seen, tamper checks, hooks disabled in config, tool notes | same | `session.start` metadata, all events | Events (§2 data model) + PCR-003 `session.start`/`session.end` + PCR-004 `session.suppressed` + PCR-010 `session.note` | loading, empty (0 events after metadata), success, warning (framework ≠ dalvik, interrupted session, damaged file, schema_version mismatch, multiple session IDs) |
| S3 Timeline | Chronological, filterable list of events | same | All events, filters | Events (§2) | loading, empty (file has no events), no-results (filters exclude all), success |
| S4 Event detail (pane in S3) | Full args, hex view, truncation flags, stack trace with app frames highlighted, copy | same | One event | Events (§2) + PCR-002 per-hook args + PCR-005 `truncated` + PCR-003 `limits`/`log_raw_keys` | none-selected, success, unknown-hook (generic key/value view), args-shape-mismatch (generic view + note), key-not-logged (`log_raw_keys: false`) |

---

## 3. UI Design System

**Visual direction:** dark, terminal-style "security tool". It is dense but readable, monospace for data and sans-serif for the chrome. Color always comes with a text label, so color is never the only signal.

**Color tokens** (defined once in CSS with Tailwind v4 `@theme`, used as utilities):

| Token | Value | Use |
|---|---|---|
| `--color-bg` | `#0b0f14` | page background |
| `--color-surface` | `#121821` | panels, top bar |
| `--color-surface-2` | `#1a2230` | hover, selected row |
| `--color-border` | `#2a3442` | dividers, inputs |
| `--color-text` | `#e6edf3` | primary text |
| `--color-text-muted` | `#9aa7b4` | secondary text, timestamps |
| `--color-accent` | `#3fb950` | focus ring, primary button, "OK" |
| `--color-crypto` | `#39c5cf` | CRYPTO category badge |
| `--color-tamper` | `#d29922` | TAMPER category badge, warnings |
| `--color-session` | `#a5b4fc` | SESSION category badge |
| `--color-danger` | `#f85149` | errors, truncated marker |

Each text/background pair must reach 4.5:1 (3:1 for large text and UI borders). The values above are chosen to meet this, but the ratios are **UNVERIFIED** until the axe run in U-011. Adjust the tokens if axe flags any.

- **Typography:** sans `ui-sans-serif, system-ui, sans-serif`; mono `ui-monospace, "JetBrains Mono", "DejaVu Sans Mono", monospace`. System fonts only, no web font downloads (offline, fast). Scale: 12 (dense table/meta), 14 (body, default), 16 (section titles), 20 (screen title). Line height 1.4, tabular numbers for counts and timestamps.
- **Spacing:** 4px base (Tailwind default scale). Row height is 28px in the timeline.
- **Radius:** 4px (inputs, badges), 6px (panels). **Elevation:** none. Panels are separated by borders, which suits a terminal look.
- **Iconography:** about 8 hand-written inline SVG icons (upload, close, copy, check, warning, chevron, search, lock). No icon library.
- **Motion:** only 120ms color/opacity transitions on hover and focus. Respect `prefers-reduced-motion` (turn them off). No animated layout.
- **Dark mode:** dark only (MVP). Set `color-scheme: dark` so native scrollbars and inputs match.

**Build vs adopt:** **Tailwind CSS v4 + about 10 hand-built components.**
- *Why:* the app has 4 screens and needs only simple widgets: tabs, a list, a split pane, badges, buttons. Tailwind keeps tokens in one place and needs no config file in v4 (`@tailwindcss/vite`).
- *Rejected:* **shadcn/ui + Radix**: copy-in components plus several Radix packages, which is overkill for one tab widget and one disclosure. **MUI**: heavy bundle, hard to get the terminal look. **Plain CSS modules**: workable, but slower to iterate than Tailwind and with no shared token utilities.

**Component inventory**

| Component | Variants | States | Used on screens |
|---|---|---|---|
| `Button` | primary, ghost, icon-only (needs `aria-label`) | default, hover, focus-visible, disabled | S1, S2, S3, S4 |
| `Badge` | crypto, tamper, session, other, warning, danger | static | S2, S3, S4 |
| `Panel` | default, warning (amber left border) | static | S2, S4 |
| `Tabs` | — | selected, focus, keyboard arrows (WAI-ARIA tabs pattern) | top bar |
| `DropZone` | — | idle, drag-over, disabled, parsing | S1 |
| `ProgressBar` | — | determinate (% of bytes read) | S1 |
| `ErrorBanner` | fatal, partial (lists the first 50 bad line numbers) | dismissible | S1, S2 |
| `EmptyState` | no-events, no-results, none-selected | static | S2, S3, S4 |
| `StatCard` | — | static, clickable (applies a timeline filter) | S2 |
| `EventRow` | per category | default, hover, selected, focus | S3 |
| `FilterBar` | — | search text, category toggles, hook multi-select, clear | S3 |
| `HexView` | hex, hex+ASCII toggle | normal, truncated (danger marker) | S4 |
| `StackTrace` | — | collapsed, expanded | S4 |
| `CopyButton` | — | idle, copied (2s, announced through `aria-live`) | S4 |

---

## 4. Front-End Architecture

| Concern | Choice | Version | Justification |
|---|---|---|---|
| Build tool | Vite (`react-ts` template) | 8.x | Fast dev server, static build, built-in Web Worker support |
| Framework | React | 19.x | Your existing skill |
| Language | TypeScript, `strict: true` | template default (6.x reported, UNVERIFIED) | Your existing skill; typed event model |
| Styling | Tailwind CSS + `@tailwindcss/vite` | 4.x | Tokens in CSS, no config file |
| State | `useReducer` + one React context | built-in | A single loaded session and filters; no Redux/Zustand needed |
| Data fetching | none. The browser `File` API (`file.stream()` + `TextDecoderStream`) runs inside a Web Worker | built-in | No HTTP; the worker keeps the UI responsive on big files |
| Validation | Zod (loose object schema for events) | 4.x | Lenient parsing of untrusted lines, inferred TS types |
| Routing | none (tab state in the reducer) | — | 2 tabs; a router would be dead weight |
| Forms | none (one search input, controlled) | — | No forms in scope |
| Virtual list | `@tanstack/react-virtual` | 3.x | Headless, handles variable row heights; preferred over `react-window` v2 for control |
| Unit tests | Vitest + `@testing-library/react` + jsdom | Vitest version must match Vite 8 (UNVERIFIED) | Native to Vite |
| E2E + a11y | `@playwright/test` + `@axe-core/playwright` | latest / 4.x | Real-browser checks, WCAG rule set |
| Lint | ESLint (template config) | template default | Ships with the template |

Version rule (same as backend T-001): U-001 pins **exact** versions in `package.json` (no `^`/`~`), taken from `npm view <pkg> version` on the day. The versions above come from a web search on 2026-10-29 and must be re-confirmed there.

**Folder structure**
```
viewer/
  index.html
  vite.config.ts            # react + tailwind plugins, build-only CSP plugin (U-012)
  playwright.config.ts
  package.json
  fixtures/                 # small, malformed, unknown-hook, flutter, old-format .jsonl (committed); large.jsonl and real/ (gitignored)
  scripts/gen-fixtures.ts   # builds fixtures from the schema in src/lib/schema.ts
  src/
    main.tsx  App.tsx
    assets/sample-session.jsonl   # sanitized real session (U-013), lazy-imported with ?raw. Not in public/: Vite cannot import public/ files from JS, and the CSP blocks fetch
    styles/index.css        # @import "tailwindcss"; @theme tokens
    lib/      schema.ts parse.ts stats.ts filter.ts hex.ts format.ts
    workers/  parse.worker.ts
    state/    session-store.tsx
    components/  Button.tsx Badge.tsx Panel.tsx Tabs.tsx ... (one per file)
    features/ load/ overview/ timeline/ detail/
  tests/
    unit/     *.test.ts(x)
    e2e/      *.spec.ts
```
Naming: components in `PascalCase.tsx`, everything else in `kebab-case.ts`. One component per file. Named exports only.

**Responsive rules:** desktop-first.
- ≥1280px: timeline 60% / detail 40% split.
- 1024–1279px: 55/45 split.
- <1024px: the detail opens as a full-width overlay pane with a close button.
- Minimum supported width is 768px (not optimized below that).
- Touch and click targets are at least 24×24px (WCAG 2.2, 2.5.8), 32px for buttons.

**Accessibility (target WCAG 2.2 AA)**
- Everything is reachable by keyboard: Tab order follows the visual order, and `focus-visible` shows a 2px accent ring.
- Timeline: the list is a `role="listbox"` with `aria-activedescendant`. `↑/↓` or `j/k` move, `Enter` opens the detail, `/` focuses search, `Esc` closes the detail or overlay and returns focus to the row.
- Tabs follow the WAI-ARIA tabs pattern. The drop zone is also a real `<button>` / file `<input>` (a keyboard alternative to dragging, 2.5.7).
- `aria-live="polite"` announces parse progress, the result count after filtering, and "copied".
- Contrast is checked with axe (U-011), plus a manual screen-reader smoke test with Orca (available on Kali, UNVERIFIED that it is installed).

**Performance budgets**
- Initial JS ≤ 150 KB gzip (checked from the `vite build` output).
- Parsing a 50,000-event / ~25 MB file takes ≤ 3 s in Chromium on your machine, with progress shown and no main-thread task over 200 ms.
- Filtering 50k events takes ≤ 100 ms (debounce search by 150 ms).
- Scrolling stays smooth: about 30 rows in the DOM at any time.
- No web fonts and no images (inline SVG only). The worker is code-split automatically by Vite.
- Sizing basis: the backend caps 500 events per hook (T-003), and there are about 15–25 hooks, so the 50k fixture covers worst-case sessions with headroom.

**Front-end security** (the logs hold sensitive data from the test app: keys, IVs, plaintext previews)
- **No network:** the production CSP is `default-src 'self'; connect-src 'none'; img-src 'self' data:; object-src 'none'; base-uri 'none'; form-action 'none'`. It is injected only at build time through a small Vite `transformIndexHtml` plugin with `apply: 'build'`, so the dev server still works. Set `build.modulePreload: { polyfill: false }`, because the polyfill uses `fetch`, which `connect-src 'none'` blocks. Chromium and Firefox support modulepreload natively. No analytics, no CDN, no remote fonts.
- **No persistence:** the session stays in memory only. Nothing goes to localStorage, IndexedDB or the URL. "Close session" drops the references. Only UI preferences (hex/ASCII toggle) go to localStorage.
- **XSS:** every log string (class names, paths, args) comes from the target app and is treated as untrusted. It is rendered only as React text. `dangerouslySetInnerHTML` and `eval` are banned, enforced with an ESLint rule (`react/no-danger`) in U-001.
- **Copy:** copying key material is an explicit user action. A one-line footer reminds you not to paste session data into public places, matching the README warning in plan.md §3.
- **No secrets:** the viewer has no secrets at all, so there are no env vars to leak.

**i18n/RTL:** not required. Strings stay in components (no i18n library). Use logical CSS utilities (`ms-`, `me-`, `ps-`) so RTL is cheap to add later.

---

## 5. API Integration and Contract Alignment

**C-00 (context, not a conflict):** the backend exposes **no HTTP API**. The only contract is the JSONL event file (plan.md §2 data model, written by T-004) plus the CLI file-naming convention (T-004: `sessions/<package>_<YYYYMMDD-HHMMSS>.jsonl`). The UI integrates by reading that file in the browser.

**Contract table**

| UI need | Backend source | Request | Fields used | Status |
|---|---|---|---|---|
| Load session | `.jsonl` from T-004 | user picks a file | whole file, one JSON object per line | OK |
| Event list rows | §2 event | — | `timestamp`, `hook`, `class`, `method`, `result_summary` | OK (optional fields: MISMATCH until PCR-006) |
| Stack trace | §2 event | — | `stack_trace[]` | OK |
| Category grouping | §2 `hook` prefix | — | `hook` split on the first `.` → `crypto` / `tamper` / `session` / other | OK |
| Per-hook args (key, IV, lengths, path, mechanism) | T-005/T-006/T-008/T-009/T-010 | — | `args.*` per hook, per PCR-002 Appendix A | MISSING. Shape undefined (PCR-002). Fallback: generic key/value view |
| Session header (package, device, mode, framework) | T-004/T-004a "first event metadata" | — | `session.start.args.*` | MISSING (PCR-003). Fallback: package and time from the file name; framework "unknown" |
| Why data is missing (limits, raw-key logging, disabled hooks) | T-003 config values | — | `session.start.args.limits`, `.log_raw_keys`, `.enabled_hooks` | MISSING (PCR-003). Fallback: generic footnotes |
| Interrupted or damaged session | T-004 Ctrl+C path | — | `session.end.args.reason`, `.events_written` | MISSING (PCR-003). Fallback: no warning (an old-format file cannot be told apart from an interrupted one) |
| Capped hooks | T-003/T-004 suppression marker | — | `session.suppressed.args.*` | MISSING (PCR-004). Fallback: counts shown as exact, with a generic footnote |
| Truncated values | T-004 `max_logged_bytes` | — | `truncated[]` | MISSING (PCR-005). Fallback: hex of exactly `max_logged_bytes × 2` chars is marked "possibly truncated" (needs PCR-003), else a generic note |
| Format version | — | — | `schema_version` | MISSING (PCR-001). Fallback: assume 1 |
| Tool notices (non-Dalvik framework, native crypto absent, unsupported hook) | T-004a/T-008/T-009 | — | `session.note.args.*` | MISSING (PCR-010). Fallback: framework from `session.start` only; other notes not shown |
| Static pinning finding | T-010 step 3 (from jadx, in Python) | — | `tamper.ssl_pinning` with `args.source = "static"` | MISSING. Unclear if it is written to the JSONL at all (PCR-002) |
| Stats agree with `frida-suite report` | T-011 | — | `docs/examples/session-example.jsonl` + `expected-summary.json` | MISSING (PCR-009). Fallback: manual comparison in U-013 |
| Test data before real sessions exist | — | — | fixtures generated from `src/lib/schema.ts` | MOCK (replaced by a real session in U-013) |

**Auth flow:** none. The viewer is a local static page with no accounts. The authorization gate stays where plan.md puts it: in the CLI (`SCOPE.md` + `--i-have-authorization`, plan.md §3).

**Error-handling strategy**
- *Fatal (no session shown):* empty file, binary or non-UTF-8 content, zero valid lines, or a file over 200 MB (asks "load anyway?").
- *Partial:* each bad line is collected as `{line, reason}` (JSON syntax error, or a missing required field: `timestamp`, `session_id`, `hook`). The banner shows the count and the first 50 line numbers, and the session still loads.
- *Per-event:* an unknown `hook` gets a generic key/value view. Args that do not match the expected per-hook shape get the generic view plus a note.
- *Version:* a `schema_version` higher than the viewer supports shows a warning banner and keeps going in lenient mode.
- No error ever shows a raw stack trace to the user. Errors go to `console.error` for debugging.

**Mock strategy:** there is no API to mock, so the "mocks" are **fixture JSONL files**.
- `src/lib/schema.ts` (Zod) is the single source of truth, written to match `docs/EVENT_SCHEMA.md` (PCR-002).
- `scripts/gen-fixtures.ts` (run with `node --experimental-strip-types`, built into Node 24, so no extra dependency; UNVERIFIED flag behaviour on 24.21, fallback: `npx tsx`, which needs approval) builds `small`, `large` (50k), `malformed`, `unknown-hook` and `flutter` fixtures from those types. Fixtures therefore cannot drift from the schema the viewer validates against.
- In U-013 a real, sanitized InsecureBankv2 session replaces `small.jsonl` as the sample, and every real session file is run through the same parser in a test. **That is the point where the mock is replaced by the real format.**
- **Contract test (PCR-009):** the backend's `docs/examples/session-example.jsonl` and `expected-summary.json` are read directly by the viewer's unit tests (U-006). Python and TypeScript are therefore checked against the same numbers on every CI run.

**Conflict report** (Phase 4 check)

| ID | Area | Conflict | Severity | Proposed fix | Owner | Status |
|---|---|---|---|---|---|---|
| C-01 | Mismatched data | `args` is `{ "...": "..." }` and the hook list ends in `...`. T-005 logs `getInstance` with no hook name. The viewer cannot build its algorithms or tamper panels reliably. | MAJOR | PCR-001 (`schema_version`) + PCR-002 (`docs/EVENT_SCHEMA.md`). UI parses leniently with a generic fallback. | Backend plan + UI | Resolved (applied to plan.md) |
| C-02 | Mismatched data | Session metadata and framework (T-004a) are "in the first event" with no shape. There is no end-of-session marker for the Ctrl+C path. | MAJOR | PCR-003 (`session.start` / `session.end`). UI fallback: file name parsing, framework "unknown". | Backend plan + UI | Resolved (applied to plan.md) |
| C-03 | Stack/hosting | A Vite build opened from `file://` will not load its ES-module scripts in Chromium. | MAJOR | Serve locally: `npm run preview -- --host 127.0.0.1` (documented in README). A single-file build or `frida-suite view` goes to Later. | UI plan | Resolved in this plan |
| C-04 | Lists | Suppression marker (T-003/T-004) has no defined shape. | MINOR | PCR-004 | Backend plan | Resolved (applied to plan.md) |
| C-05 | Data | Values cut by `max_logged_bytes` are not flagged, so a user may treat a partial key as complete. | MINOR | PCR-005; UI shows a generic note until then | Backend plan + UI | Resolved (applied to plan.md) |
| C-06 | Data | Timestamp timezone and which fields are optional are not defined (for example a static finding has no stack trace). | MINOR | PCR-006; UI treats `class`, `method`, `result_summary`, `stack_trace` as optional anyway | Backend plan + UI | Resolved (applied to plan.md) |
| C-07 | Security | Logs hold key material and strings controlled by the target app. Risks: leaking data from the page, and XSS through rendered strings. | MAJOR | Offline CSP (`connect-src 'none'`), memory-only state, text-only rendering, `react/no-danger` lint rule (§4) | UI plan | Resolved in this plan |
| C-08 | Timeline | The UI needs the final event format, but only exists after T-011. | MINOR | Built in week 6+ (your choice). Fixtures come from the schema until U-013 swaps in a real session. | UI plan | Resolved in this plan |
| C-09 | CI | plan.md CI runs only pytest and ruff, so the viewer is untested in CI. | MINOR | PCR-008; U-013 adds a `viewer` job | Backend plan + UI | Resolved (applied to plan.md) |
| C-10 | Scope | plan.md §1 says GUI is out of scope and lists a web log viewer under Later. | MINOR | PCR-007: record it as a post-MVP Phase 5 pointing to this plan | Backend plan | Resolved (applied to plan.md) |
| C-11 | Lists / chatty | No pagination: the whole file sits in browser memory. | MINOR | Streamed parse in a worker, virtualized list, 200 MB soft limit | UI plan | Resolved in this plan |
| C-12 | Duplicated logic | Stats are computed both in Python (T-011 report) and in TS (viewer), so they can disagree. | MINOR | PCR-009: shared golden example + `expected-summary.json`, asserted by pytest and Vitest. Fallback: manual cross-check in U-013. | Backend plan + UI | Resolved (applied to plan.md) |
| C-13 | Data | T-010's static network-security-config check runs in Python from jadx output, and it is unclear whether it is written to the JSONL. | MINOR | Covered by PCR-002 (`source: "static"`). If not logged, the viewer shows runtime findings only. | Backend plan | Resolved (applied to plan.md) |
| C-14 | Stack/repo | T-001's `.gitignore` has `*.jsonl`, which would silently keep the viewer's committed fixtures, the bundled sample and `docs/examples/` out of git. CI would then fail, or the sample would be missing on clone. | MAJOR | Negation rules added in U-001 (`!viewer/fixtures/*.jsonl`, `!viewer/src/assets/sample-session.jsonl`, `!docs/examples/*.jsonl`), keeping `viewer/fixtures/large.jsonl` and `viewer/fixtures/real/` ignored. Verified with `git check-ignore`. | UI plan (+ note in PCR-009) | Resolved in this plan |
| C-15 | Data | The wireframe and S4 show "truncated at 512 bytes", but no event carries the limit value. | MINOR | PCR-003 adds `limits` to `session.start` | Backend plan | Resolved (applied to plan.md) |
| C-16 | Data | T-008 ("native crypto not detected") and T-009 ("document as known limitation") produce notices with no event shape, so they are lost or mixed in with real findings. | MINOR | PCR-010 `session.note`; the viewer shows a "Tool notes" panel | Backend plan + UI | Resolved (applied to plan.md) |

Totals: **0 BLOCKER, 0 OPEN MAJOR, 0 OPEN MINOR (all 16 conflicts resolved).** All backend change requests (PCR-001 to PCR-010) are now merged directly into `plan.md`.

---

## 6. Roadmap

| Phase | Goal | Weeks | Key deliverables | Exit criteria |
|---|---|---|---|---|
| U1 | Foundation and data layer | 6 | Scaffold, tokens and base components, schema + fixtures, worker parser, load screen, store + stats | Dropping `small.jsonl` and `malformed.jsonl` loads them with correct counts and error lists; unit tests green |
| U2 | Screens, quality, real data | 7 | Overview, timeline, filters, detail, a11y pass, CSP and perf, swap to a real session, CI, README | A real InsecureBankv2 session can be triaged end to end; axe shows 0 violations; budgets met; CI green |

| Week | Phase | Deliverables | Backend dependency | Estimated hours |
|---|---|---|---|---|
| 6 | U1 | U-001 to U-006 | T-011 done (MVP format final); accepted PCRs applied, or the fallbacks used | 9.75 |
| 7 | U2 | U-007 to U-013 (+ U-014 stretch) | Real session logs from T-005/T-009/T-010; CI workflow file from backend week 1 | 11 (+1) |

**Per-task estimates (h):** U-001 1.5 · U-002 1 · U-003 2 · U-004 2 · U-005 1.5 · U-006 1.75 · U-007 2 · U-008 2 · U-009 1 · U-010 2.25 · U-011 1.5 · U-012 1 · U-013 1.25 · U-014 (stretch) 1.

Total ≈ **20.75 h** (+1 h stretch). That fits 2 weeks at 10 h/week. At 8 h/week, about 4.75 h spills into a third week, **or** cut in this order: (1) U-014, (2) the hex/ASCII toggle in U-010, (3) the `j/k` shortcuts (keep the arrow keys) in U-011, (4) the hook multi-select in U-009 (keep the category toggles and search).

---

## 7. Detailed Task List

### U-001: Scaffold the viewer project
- Phase: U1
- Depends on: T-011 (backend MVP done); T-001 (repo exists)
- Goal: an empty but runnable Vite + React + TS + Tailwind app in `viewer/`, with lint, typecheck and test scripts and exact pinned versions.
- Screens/components involved: none (placeholder `App`)
- Files to create or modify: `viewer/*` (template), `viewer/vite.config.ts`, `viewer/src/styles/index.css`, `viewer/package.json`, `viewer/eslint.config.js`, `.gitignore`
- Detailed actions:
  1. Ask before installing anything (new dependencies). Then run `npm create vite@latest viewer -- --template react-ts` (needs network, so you run it).
  2. `npm i -D tailwindcss @tailwindcss/vite vitest @testing-library/react jsdom` and `npm i zod @tanstack/react-virtual`. Add `tailwindcss()` to the Vite plugins and `@import "tailwindcss";` to `index.css`.
  3. Replace every `^`/`~` in `package.json` with the exact installed version (`npm ls --depth=0`). Commit `package-lock.json`.
  4. Scripts: `typecheck: "tsc -b"`, `test: "vitest"`, keep `dev`, `build`, `lint`, `preview`.
  5. Turn on `strict` in tsconfig. Add the `react/no-danger` ESLint rule (`eslint-plugin-react`, confirm it is available or ask before adding it). Add `no-eval`.
  6. Delete the template demo content. Render a heading "frida-suite viewer".
  7. `.gitignore` (C-14): add `viewer/node_modules/`, `viewer/dist/`, `viewer/test-results/`. **After** T-001's `*.jsonl` line, add `!viewer/fixtures/*.jsonl`, `!viewer/src/assets/sample-session.jsonl`, `!docs/examples/*.jsonl`, then re-ignore `viewer/fixtures/large.jsonl` and `viewer/fixtures/real/`. Order matters: later rules win.
- Endpoints used: none
- Acceptance criteria: `npm run dev` shows the heading on a dark page; no `^`/`~` in `package.json`; a deliberate `dangerouslySetInnerHTML` makes lint fail; committed-fixture paths are not ignored and `large.jsonl`/`real/` are.
- Verification: `cd viewer && npm run lint && npm run typecheck && npx vitest run --passWithNoTests && npm run build` all exit 0; `grep -E '"[\^~]' viewer/package.json` prints nothing; `git check-ignore -v viewer/fixtures/small.jsonl` prints nothing (exit 1) and `git check-ignore viewer/fixtures/large.jsonl sessions/x.jsonl` prints both paths.
- Risks or edge cases: the Vitest major must support Vite 8. If `npm i` reports a peer conflict, pick the Vitest version whose peer range includes the installed Vite, and do not force it.

### U-002: Design tokens and base components
- Phase: U1
- Depends on: U-001
- Goal: tokens from §3 in `@theme`, plus `Button`, `Badge`, `Panel`, `EmptyState`, `ErrorBanner`, `ProgressBar` and the inline SVG icons.
- Screens/components involved: all of the above
- Files to create or modify: `src/styles/index.css`, `src/components/{Button,Badge,Panel,EmptyState,ErrorBanner,ProgressBar,Icon}.tsx`, `tests/unit/components.test.tsx`
- Detailed actions:
  1. Add the color, font and radius tokens from §3 under `@theme`; set `color-scheme: dark`; add a reduced-motion media query.
  2. Build each component with the variants and states from the inventory. `focus-visible` ring on interactive elements. Icon-only buttons require an `aria-label` prop (required in the type).
  3. Write one render test per component (renders, variant class applied, `Button` disabled state).
- Endpoints used: none
- Acceptance criteria: all components render on a temporary demo section in `App` (removed in U-005); keyboard focus is visible on every button.
- Verification: `npm run lint && npm run typecheck && npx vitest run` pass.
- Risks or edge cases: keep it small. No variants that §3 does not list.

### U-003: Event schema and fixtures
- Phase: U1
- Depends on: U-001; backend PCR-002 (`docs/EVENT_SCHEMA.md`) if accepted, otherwise plan.md §2 + T-005 to T-010 as written
- Goal: one Zod schema for events (lenient base + known per-hook args) and generated fixtures that match it.
- Screens/components involved: none (data layer)
- Files to create or modify: `src/lib/schema.ts`, `scripts/gen-fixtures.ts`, `fixtures/*.jsonl`, `tests/unit/schema.test.ts`
- Detailed actions:
  1. Base event: a loose object with required `timestamp` (string), `session_id` (string), `hook` (string); optional `class`, `method`, `result_summary` (string), `stack_trace` (string[]), `args` (record, default `{}`), `schema_version` (int), `truncated` (string[]). Check the Zod 4 docs for the loose-object API name; do not guess.
  2. Add a `hookArgs` map: hook name → args schema, for the hooks in `docs/EVENT_SCHEMA.md` (or `plan-change-requests.md` Appendix A if the doc does not exist yet), including `session.start` (with `limits`, `log_raw_keys`, `enabled_hooks`), `session.end`, `session.suppressed` and `session.note`. Export `parseArgs(hook, args)` returning `{ok, data} | {ok:false}`.
  3. `category(hook)` = prefix before the first `.`, else `other`.
  4. The generator writes:
     - `small.jsonl`: about 40 mixed events, with `session.start`/`end`, one `session.suppressed`, one `session.note`, and one `truncated[]` value
     - `large.jsonl`: 50,000 events, gitignored, generated on demand
     - `malformed.jsonl`: 5 bad lines among good ones
     - `unknown-hook.jsonl`
     - `flutter.jsonl`: framework `flutter`, a `non_dalvik_framework` note, no hook events
     - `old-format.jsonl`: no `session.*` markers and no `schema_version`, to exercise every "If rejected" fallback
  5. Add an `npm run fixtures` script.
- Endpoints used: MOCK (fixtures)
- Acceptance criteria: every generated line passes the base schema; known hooks pass their args schema; a line missing `hook` fails with a readable reason.
- Verification: `npm run fixtures` exits 0 and creates the files; `npx vitest run tests/unit/schema.test.ts` passes.
- Risks or edge cases: if PCR-002 is rejected, the arg names here are guesses. Mark them `// UNVERIFIED vs backend` and re-check in U-013.

### U-004: Streaming JSONL parser in a Web Worker
- Phase: U1
- Depends on: U-003
- Goal: parse files of 50k events without freezing the UI. Collect line-level errors and report progress.
- Screens/components involved: none (data layer)
- Files to create or modify: `src/lib/parse.ts`, `src/workers/parse.worker.ts`, `tests/unit/parse.test.ts`
- Detailed actions:
  1. `parseLines(lines: Iterable<string>, startLine)`: a pure function returning `{events, errors:[{line, reason}]}`. It skips blank lines.
  2. The worker reads `file.stream().pipeThrough(new TextDecoderStream())`, splits on `\n` across chunk boundaries (carrying the partial last line forward), calls `parseLines` in batches, and posts `{type:'progress', bytes, total}` about every 5%, then `{type:'done', events, errors}`.
  3. Fatal checks: size 0, zero valid lines, or a NUL byte in the first chunk (binary). Over 200 MB: post `needsConfirm` before reading.
  4. Sort events once at the end by `Date.parse(timestamp)` (stable; ties keep file order). Unparseable timestamps sort last and count as a line error. Assign each event an `id` (its line number).
- Endpoints used: MOCK (fixtures)
- Acceptance criteria: `malformed.jsonl` returns exactly 5 errors with the correct line numbers; a line split across two chunks parses correctly; an empty file is fatal.
- Verification: `npx vitest run tests/unit/parse.test.ts` passes, including a chunk-boundary test that feeds `parseLines` through a split helper. The worker wiring itself is checked by e2e in U-011.
- Risks or edge cases: Windows line endings (`\r\n`): strip `\r`. A very long single line: no limit, but its display is truncated in the UI.

### U-005: Load screen
- Phase: U1
- Depends on: U-002, U-004
- Goal: S1 with drop and pick, a sample button, a privacy note, progress, and fatal/partial errors.
- Screens/components involved: S1; `DropZone`, `ProgressBar`, `ErrorBanner`, `Button`
- Files to create or modify: `src/features/load/LoadScreen.tsx`, `src/components/DropZone.tsx`, `src/lib/use-parse-file.ts`, `src/assets/sample-session.jsonl`, `tests/unit/load-screen.test.tsx`
- Detailed actions:
  1. The `DropZone` wraps a visually hidden `<input type="file" accept=".jsonl,application/x-ndjson,text/plain">` plus a visible button. Dragging only toggles the drag-over style.
  2. `useParseFile` starts the worker (`new Worker(new URL('../workers/parse.worker.ts', import.meta.url), {type:'module'})`), exposes the state (idle/parsing/done/fatal/needsConfirm), and terminates the worker when done or unmounted.
  3. "Load sample session": `const { default: text } = await import('../../assets/sample-session.jsonl?raw')`, then `new File([text], 'sample-session.jsonl')`, then the same worker path. Why not `fetch`: the CSP has `connect-src 'none'`, and `public/` files cannot be imported. The dynamic import keeps the sample in its own chunk, outside the initial-JS budget. Keep the sample ≤ 300 events / ≤ 150 KB. Until U-013 the sample is a copy of `fixtures/small.jsonl`.
  4. Show the privacy note from the wireframe and announce progress through `aria-live`.
- Endpoints used: MOCK (fixtures)
- Acceptance criteria: drop, pick and sample all load `small.jsonl`; `malformed.jsonl` shows the partial banner with 5 line numbers and a "Continue" button; an empty file shows a fatal error; everything works keyboard-only.
- Verification: `npx vitest run` passes; manual `npm run dev` with each fixture in Chromium and Firefox.
- Risks or edge cases: Firefox drag-and-drop behaviour differs. Test both browsers.

### U-006: Session store and stats
- Phase: U1
- Depends on: U-004
- Goal: one reducer holding the loaded session, filters, selected event and active tab, plus pure stats derivation.
- Screens/components involved: none (state)
- Files to create or modify: `src/state/session-store.tsx`, `src/lib/stats.ts`, `src/lib/filter.ts`, `tests/unit/stats.test.ts`, `tests/unit/filter.test.ts`, `tests/unit/contract.test.ts`
- Detailed actions:
  1. State: `{session: {fileName, events, errors, meta} | null, tab, filters: {text, categories, hooks}, selectedId}`. Actions: `loaded`, `closed`, `setTab`, `setFilter`, `clearFilters`, `select`.
  2. `meta` comes from `session.start` (PCR-003), else from the file-name pattern `<package>_<YYYYMMDD-HHMMSS>.jsonl` (T-004), else unknown. Flags:
     - `interrupted`: `session.end.reason === 'interrupted'`, **or** a `session.start` exists but no `session.end`. If there is no `session.start` (old format), the state is "unknown": no warning.
     - `damaged`: `session.end.events_written` ≠ the parsed count of non-`session.*` events.
     - `multipleSessions`: more than one distinct `session_id` in the file.
  3. `stats(events)` returns:
     - counts per category and per hook, excluding `session.*`, each with a `capped` flag from `session.suppressed`
     - distinct algorithms (from `transformation`, else `algorithm`)
     - tamper checks grouped by hook + technique/mechanism
     - disabled hooks: config keys missing from `enabled_hooks`
     - tool notes
  4. `filterEvents(events, filters)`: case-insensitive text match on `hook`, `class`, `method`, `result_summary`, and string args values.
  5. `closed` resets everything to `null` (no stale references).
  6. Contract test (PCR-009): `tests/unit/contract.test.ts` parses `../docs/examples/session-example.jsonl` and asserts `stats()` deep-equals `../docs/examples/expected-summary.json`, comparing only the fields the viewer computes. If the files do not exist (PCR-009 rejected), skip the test with a visible message.
- Endpoints used: MOCK (fixtures) + backend golden example (PCR-009)
- Acceptance criteria: the stats for `small.jsonl` match the hand-counted values written in the test; `old-format.jsonl` gives no interrupted warning; filtering combines all criteria with AND; the contract test passes or is visibly skipped.
- Verification: `npx vitest run` passes; on `large.jsonl`, `filterEvents` finishes in under 100 ms (a timing test, skipped in CI with an env flag if it is flaky).
- Risks or edge cases: the algorithm keys depend on PCR-002. Keep the key list in one constant. If the contract test fails, fix whichever side disagrees with `docs/EVENT_SCHEMA.md`, not the expected file.

### U-007: Overview screen
- Phase: U2
- Depends on: U-005, U-006
- Goal: S2 with header metadata, warnings, stat cards, an algorithms table, a tamper-checks table and a suppressed list. Clicking an item filters the timeline.
- Screens/components involved: S2; top bar + `Tabs`, `StatCard`, `Panel`, `Badge`, `EmptyState`
- Files to create or modify: `src/features/overview/Overview.tsx`, `src/components/{Tabs,StatCard}.tsx`, `src/App.tsx`, `tests/unit/overview.test.tsx`
- Detailed actions:
  1. Top bar: package · mode · device, the file name, and a "Close session" button. Tabs use the WAI-ARIA pattern.
  2. Warning panels: framework ≠ `dalvik`/unknown ("Java hooks will not fire on this framework", from T-004a), interrupted session, damaged file (count mismatch), multiple session IDs, parse errors, schema version mismatch.
  3. Stat cards per category, then the algorithms table (algorithm | count) and the tamper table (check | technique/mechanism | count | example class). Capped counts show as "500+" with a "capped" badge. Rows are buttons that set the filter and switch to Timeline.
  4. A small "Session config" panel lists hooks disabled in config and whether raw keys were logged. A "Tool notes" panel lists `session.note` events.
  5. Empty state when the only events are session markers.
- Endpoints used: MOCK (fixtures)
- Acceptance criteria: `flutter.jsonl` shows the framework warning, its note and the empty state; `small.jsonl` shows the correct tables, one capped hook as "500+" and one note; `old-format.jsonl` shows the header from the file name with no false warnings; clicking "AES/CBC/PKCS5Padding" opens Timeline filtered to it.
- Verification: `npx vitest run` passes; manual check with `small`, `flutter`, `old-format` and `malformed`.
- Risks or edge cases: long package or class names. Truncate with an ellipsis and keep the full value in `title`.

### U-008: Virtualized timeline
- Phase: U2
- Depends on: U-006, U-007
- Goal: S3 list with time, category badge, short hook name and class.method, rendering about 30 DOM rows for 50k events.
- Screens/components involved: S3; `EventRow`, `EmptyState`
- Files to create or modify: `src/features/timeline/Timeline.tsx`, `src/features/timeline/EventRow.tsx`, `src/lib/format.ts`, `tests/unit/timeline.test.tsx`
- Detailed actions:
  1. `useVirtualizer` with a fixed 28px estimate and an overscan of 10. The list container is `role="listbox"`; rows are `role="option"` with `aria-selected`, plus `aria-setsize` (filtered total) and `aria-posinset` (index + 1). Only about 30 rows exist in the DOM, so without these attributes screen readers would announce "item 3 of 30" instead of the real position.
  2. `format.ts`: show times as local `HH:MM:SS.mmm` with a UTC tooltip (PCR-006); short hook name = the part after the first dot.
  3. The result count ("1,204 of 3,880 events") sits in an `aria-live` region.
  4. Show a no-results empty state with a "Clear filters" button.
- Endpoints used: MOCK (fixtures)
- Acceptance criteria: `large.jsonl` scrolls smoothly, and DevTools shows fewer than 50 rows in the DOM; selecting a row sets `selectedId`.
- Verification: `npx vitest run` passes; manual Chromium Performance recording while scrolling shows no long task over 200 ms.
- Risks or edge cases: jsdom has no layout, so the virtualizer renders 0 rows in unit tests. Mock the element sizes or test rows in isolation, and cover the full list in e2e (U-011).

### U-009: Filters and search
- Phase: U2
- Depends on: U-008
- Goal: `FilterBar` with debounced text search, category toggles, hook multi-select and clear.
- Screens/components involved: S3; `FilterBar`
- Files to create or modify: `src/features/timeline/FilterBar.tsx`, `tests/unit/filter-bar.test.tsx`
- Detailed actions:
  1. Search input with a label, 150 ms debounce, `/` to focus, `Esc` to clear.
  2. Category toggles are `aria-pressed` buttons. The hook multi-select is a native `<select multiple>` (accessible for free).
  3. "Clear filters" resets the state; filters set from the Overview show up here.
- Endpoints used: MOCK (fixtures)
- Acceptance criteria: combined filters narrow the list correctly; the count updates; all controls work keyboard-only.
- Verification: `npx vitest run` passes; manual check on `large.jsonl` that typing stays responsive.
- Risks or edge cases: a native multi-select is clunky with the mouse, which is acceptable for the MVP (cut-list item 3).

### U-010: Event detail pane
- Phase: U2
- Depends on: U-008
- Goal: S4 with header (hook, class.method, time), args table, `HexView` with truncation marker, collapsible `StackTrace`, copy buttons.
- Screens/components involved: S4; `HexView`, `StackTrace`, `CopyButton`, `Panel`
- Files to create or modify: `src/features/detail/EventDetail.tsx`, `src/components/{HexView,StackTrace,CopyButton}.tsx`, `src/lib/hex.ts`, `tests/unit/hex.test.ts`, `tests/unit/detail.test.tsx`
- Detailed actions:
  1. Args: use `parseArgs`. If ok, show the known keys in order with labels; otherwise show a generic sorted key/value list plus the note "args did not match the expected shape". If a key field is absent and `log_raw_keys` is `false`, show "key not logged (log_raw_keys: false)" instead of leaving it blank.
  2. `HexView` groups bytes in 16 per line with offsets; the ASCII toggle shows printable characters or `.`; the preference is saved to localStorage (preferences only). Truncation: if the value's path is in `truncated[]` (PCR-005), show "truncated at N bytes" with N from `session.start.limits.max_logged_bytes`. Otherwise use the fallback from the §5 contract table.
  3. `StackTrace`: frames from the platform (`java.`, `javax.`, `android.`, `androidx.`, `com.android.`, `dalvik.`, `kotlin.`) are dimmed; app frames are normal weight, and the first app frame is marked "call site" and shown when collapsed. This answers "where in the app is this called?" (journey 2).
  4. Copy buttons for each hex value and for "copy event JSON" (`navigator.clipboard.writeText`), with "copied" announced.
  5. Below 1024px the pane is an overlay; `Esc` closes it and returns focus to the row.
- Endpoints used: MOCK (fixtures)
- Acceptance criteria: a cipher_init event shows the opmode, key and IV in hex; a truncated value shows "truncated at 512 bytes"; the first app frame is marked as the call site; the unknown-hook fixture shows the generic view; a long string is never rendered as HTML (a test with `<img src=x onerror=alert(1)>` in `class` renders it as plain text).
- Verification: `npx vitest run` passes (`hex.test.ts`: odd-length or invalid hex handled; `detail.test.tsx`: call-site detection, key-not-logged text).
- Risks or edge cases: the clipboard API needs a secure context. `localhost`/`127.0.0.1` counts as one, so it works under `npm run preview`.

### U-011: Keyboard and accessibility pass, plus E2E
- Phase: U2
- Depends on: U-007, U-009, U-010
- Goal: WCAG 2.2 AA checks automated with Playwright + axe, and the keyboard flow finished.
- Screens/components involved: all
- Files to create or modify: `playwright.config.ts`, `tests/e2e/flows.spec.ts`, `tests/e2e/a11y.spec.ts`, plus fixes in components
- Detailed actions:
  1. Ask before adding `@playwright/test` and `@axe-core/playwright`. Use the system Chromium (`/usr/bin/chromium`, seen) through `launchOptions.executablePath` to avoid a browser download. If the versions are incompatible, run `npx playwright install chromium` instead (network, you run it).
  2. `webServer` runs `npm run build && npm run preview -- --host 127.0.0.1 --port 4173`.
  3. Flow test: load `small.jsonl` through `setInputFiles` → Overview tables → click an algorithm → Timeline filtered → `↓`/`Enter` opens the detail → `Esc` returns focus.
  4. a11y test: axe with tags `wcag2a, wcag2aa, wcag21aa, wcag22aa` on S1, S2, S3 and S4 → 0 violations. Fix any token contrast issues in `index.css`.
  5. Manual: an Orca smoke test, if installed; otherwise record it as not done.
- Endpoints used: MOCK (fixtures)
- Acceptance criteria: both e2e specs pass; axe reports 0 violations on all 4 screens; the whole triage journey works without a mouse.
- Verification: `npx playwright test` exits 0.
- Risks or edge cases: axe cannot catch everything (for example a sensible focus order), so the manual keyboard run is still required.

### U-012: Security hardening and performance budget
- Phase: U2
- Depends on: U-011
- Goal: enforce the offline CSP in builds and verify the §4 budgets.
- Screens/components involved: all
- Files to create or modify: `vite.config.ts` (build-only CSP plugin), `tests/e2e/security.spec.ts`, `tests/e2e/perf.spec.ts`
- Detailed actions:
  1. Add a plugin `{ name: 'csp', apply: 'build', transformIndexHtml }` that injects the §4 CSP `<meta>` tag, and set `build.modulePreload: { polyfill: false }`.
  2. Security e2e: record every `page.on('request')` while loading and browsing a session. Assert that every request is same-origin (static assets only) and that nothing goes to another host. Assert there are no CSP violation console errors (React style updates and the Vite worker chunk must work under the CSP; **UNVERIFIED** until this test runs).
  3. Assert that localStorage holds no event data after loading a session (only the hex preference key).
  4. Perf e2e: load `large.jsonl` and assert it parses in ≤ 3 s. Check the gzip JS size in the `vite build` output is ≤ 150 KB (a small script reads `dist/assets/*.js` and gzips them with Node's `zlib`).
- Endpoints used: MOCK (fixtures)
- Acceptance criteria: the built app runs under the CSP with no violations; there are zero requests to other hosts; budgets are met or the overrun is written down with a reason.
- Verification: `npx playwright test tests/e2e/security.spec.ts tests/e2e/perf.spec.ts` exits 0; `npm run build` output shows the bundle sizes.
- Risks or edge cases: the parse time depends on the machine. Treat 3 s as the budget on your Kali box and set the CI threshold more loosely.

### U-013: Real-session swap, CI job and docs
- Phase: U2
- Depends on: U-012; backend T-005, T-009, T-010, T-011 (real sessions exist), CI workflow file from backend week 1, PCR-008
- Goal: replace the fixture sample with a real, sanitized lab session, cross-check it against the CLI report, add CI, and document how to run it. **The mock is replaced by the real format here.**
- Screens/components involved: all
- Files to create or modify: `viewer/src/assets/sample-session.jsonl`, `tests/unit/real-sessions.test.ts`, `.github/workflows/ci.yml`, `README.md` (Viewer section), `viewer/README.md`
- Detailed actions:
  1. Take a real InsecureBankv2 session from T-009/T-010 and trim it to ≤ 300 events (U-005 limit). **Sanitize it:**
     - replace every `*_hex` value with a clearly fake pattern (for example `deadbeef…`) of the same length
     - replace `device_id` with `emulator-5554`
     - keep the structure, hooks and counts
     It is lab data, but plan.md §3 says never to commit real session data. Ask before committing it.
  2. `real-sessions.test.ts`:
     - parse every `*.jsonl` in the gitignored `viewer/fixtures/real/` folder (if it exists), and assert 0 schema errors and that every hook is known or explicitly listed as generic
     - also assert the committed sample has no `*_hex` value outside the fake pattern (a sanitization guard)
  3. Cross-check with the CLI. If PCR-009 is accepted, the contract test from U-006 already covers this, so just run `frida-suite report` once on the unsanitized session and eyeball the totals against the Overview. If PCR-009 is rejected, compare the counts per category and the algorithm list by hand and fix whichever side is wrong (C-12).
  4. CI: add a `viewer` job: `npm ci`, `npm run fixtures`, `npm run lint`, `npm run typecheck`, `npx vitest run`, `npm run build` (Playwright stays local for the MVP).
  5. Docs: how to run (`cd viewer && npm ci && npm run build && npm run preview -- --host 127.0.0.1`), why it does not open from `file://` (C-03), the privacy model, and a screenshot of the sample session.
- Endpoints used: real JSONL from T-004 (replaces MOCK)
- Acceptance criteria: a real session loads with 0 parse errors; viewer and report counts match; the CI viewer job is green; following the README from a clean clone works.
- Verification: `npx vitest run` passes; push and see both CI jobs pass; follow the README in a fresh shell.
- Risks or edge cases: real logs may contain hook names that are missing from `EVENT_SCHEMA.md`. Add them to the schema and the doc, not as special cases in the UI.

### U-014 (stretch): Public demo on GitHub Pages
- Phase: U2
- Depends on: U-013
- Goal: a live demo link for the CV/README that opens the viewer with the sanitized sample. It is safe to publish: the page holds no data except the sanitized sample, and the same CSP (`connect-src 'none'`) means a dropped file can never leave the visitor's browser.
- Screens/components involved: all (no UI changes)
- Files to create or modify: `.github/workflows/pages.yml`, `viewer/vite.config.ts` (`base` from an env var), `README.md` (demo link)
- Detailed actions:
  1. Read `base` from `process.env.VIEWER_BASE ?? '/'` in `vite.config.ts`, so local builds are unchanged.
  2. Add a workflow on push to `main`: build with `VIEWER_BASE=/<repo-name>/`, then publish `viewer/dist` with GitHub's official Pages actions (`actions/upload-pages-artifact` + `actions/deploy-pages`; check their current major versions in GitHub's docs when writing the file).
  3. Enable Pages (source: GitHub Actions) in the repo settings. That is your step, because it is a settings change.
  4. Add the link to the README with one line on the privacy model.
- Endpoints used: none
- Acceptance criteria: the Pages URL loads, "Load sample session" works, and dropping a local file works with zero network requests to other hosts (DevTools Network tab).
- Verification: the workflow run is green; open the URL in Chromium with DevTools Network open and repeat the U-012 security checks by hand.
- Risks or edge cases: a wrong `base` gives a blank page (asset 404s), so check the console first. Skip this task entirely if the repo stays private.

---

## 8. Combined Build Order

Backend first (your choice). Accepted change requests are folded into the tasks named in the "Apply in" column of `plan-change-requests.md`:

1. T-001 Repo + skeleton (+ PCR-007 scope note in plan.md)
2. T-002 CLI skeleton
3. T-003 Config loader (defines `limits`, which PCR-003/004 reuse)
4. T-004 Session manager + logger (+ PCR-001 `schema_version`, PCR-003 `session.start`/`end`, PCR-004 `session.suppressed`, PCR-005 `truncated[]`, PCR-006 timestamp rules)
5. T-004a Framework detection (+ PCR-003 `framework` field, PCR-010 `session.note`)
6. T-004b Console summary
7. T-005 Cipher hooks (+ PCR-002: create `docs/EVENT_SCHEMA.md` from Appendix A)
8. T-006 Mac/MessageDigest/KeyGenerator (update EVENT_SCHEMA.md)
9. T-007 Config toggling end-to-end
10. T-008 (stretch) Native crypto (update EVENT_SCHEMA.md, PCR-010 note if absent)
11. T-009 Root/debugger detection (update EVENT_SCHEMA.md, PCR-010 notes for unsupported hooks)
12. T-010 SSL pinning detection (update EVENT_SCHEMA.md, `source` field)
13. T-011 Report generator (+ PCR-009 golden example + expected summary) ← **backend MVP format frozen**
14. T-012 Docs and demo
15. U-001 Scaffold viewer
16. U-002 Tokens + base components
17. U-003 Schema + fixtures (MOCK starts; built from EVENT_SCHEMA.md)
18. U-004 Worker parser
19. U-005 Load screen
20. U-006 Store + stats
21. U-007 Overview
22. U-008 Timeline
23. U-009 Filters
24. U-010 Event detail
25. U-011 A11y + E2E
26. U-012 CSP + performance
27. U-013 Real-session swap + CI + docs ← **MOCK replaced by real sessions here** (PCR-008 CI job)
28. U-014 (stretch) GitHub Pages demo

No cycles: every U-task depends only on earlier U-tasks and on T-tasks that are already done (all T-tasks precede U-001). The PCR-009 contract test (U-006) is the first point where viewer and backend are checked against each other automatically.

---

## 9. Risks and Mitigations

| Risk | Likelihood | Impact | Mitigation | Early warning sign |
|---|---|---|---|---|
| Event `args` shapes drift from what the viewer expects | Medium | Medium (generic views, wrong stats) | PCR-002 schema doc; lenient Zod + generic fallback; `old-format.jsonl` fixture; U-013 real-session test | `real-sessions.test.ts` reports unknown hooks or arg mismatches |
| Viewer and `report` disagree on counts | Medium | Low | PCR-009 contract test on both sides in CI; manual U-013 fallback | `contract.test.ts` or `test_report.py` fails |
| Session data leaks (commits, screenshots, network) | Low | High | CSP `connect-src 'none'`, memory-only state, sanitized sample with a guard test (U-013), gitignored `fixtures/real/`, explicit `.gitignore` exceptions only for synthetic or sanitized files (C-14) | `git status` shows a `.jsonl` outside `viewer/fixtures/`, `viewer/src/assets/` or `docs/examples/` |
| XSS through strings from the target app | Low | High | Text-only rendering, `react/no-danger`, U-010 injection test | Lint rule disabled, or any HTML rendering added |
| Big sessions make the UI slow | Low | Medium | Worker parse, virtualization, budgets tested in U-012 | Parse over 3 s or long tasks in the profiler |
| Tool version incompatibilities (Vite 8 / Vitest / Playwright vs system Chromium) | Medium | Low | Exact pins, peer-range check in U-001, Playwright browser download as a fallback | `npm i` peer warnings; Playwright launch errors |
| Accepted PCRs overload backend week 1 (about +1.85 h on a 9-11 h week) | Medium | Low | PCR-006/007 are doc-only and can slip to week 2. If week 1 runs long, move PCR-004/005 into the week 2 buffer; they must still land before T-011 | Week 1 ends with T-004 not done |
| Scope creep (live mode, charts) eats the 20 h | Medium | Medium | Later list; cut-list in §6; U-014 is the first cut | Week 6 ends with U-005 not done |
| Content filters on agent tool calls (see plan.md risk) | Medium | Low | Keep the wording on "viewer", "logs", "detection" | Agent tool calls get blocked |

---

## 10. Open Questions and UNVERIFIED Items

**Resolved Decisions**
- PCR-001 through PCR-010: Approved and integrated directly into `plan.md`.
- All 16 potential conflicts between UI and backend contracts are resolved.

**Remaining Optional Preferences (for later phases)**
1. Is a sanitized real session acceptable as the committed demo sample in U-013, or should the sample stay fully synthetic? (Can be decided during Phase 5).
2. Will the repository be public on GitHub? If yes, stretch task U-014 deploys the demo to GitHub Pages; if private, U-014 can be skipped.

**UNVERIFIED**
- Exact current versions: Vite 8.x, React 19.x, TypeScript 6.x, Tailwind 4.x, TanStack Virtual 3.x, Zod 4.x, Vitest (major compatible with Vite 8), axe-core/playwright 4.x. Source: web search on 2026-10-29. Confirm with `npm view` in U-001.
- The Zod 4 loose-object API name (check zod.dev in U-003).
- `eslint-plugin-react` being present in the current Vite template (U-001).
- `node --experimental-strip-types` working for `gen-fixtures.ts` on Node 24.21.0 (seen version); fallback `tsx` needs approval.
- Playwright working with the system `/usr/bin/chromium` (seen) instead of its bundled build.
- The color token contrast ratios (axe in U-011).
- React style updates and the Vite worker chunk working under the CSP (U-012 test).
- Current major versions of the GitHub Pages actions (U-014).
- Whether Orca is installed.

**Sources:** vite.dev, react.dev, tailwindcss.com (Vite plugin install), tanstack.com/virtual, zod.dev, vitest.dev, playwright.dev, npmjs.com/@axe-core/playwright. Environment checked: Node v24.21.0, npm 11.19.0, Chromium and Firefox present, no pnpm (all seen).

**Review changelog (2026-10-29, consistency check + improvements)**
- Fixed: the sample was in `public/` but loaded by `?raw` import (impossible in Vite) while the CSP blocks `fetch`. It now lives in `src/assets/` with a lazy import (U-005, U-013, folder tree).
- Fixed: T-001's `*.jsonl` ignore would have dropped the committed fixtures and sample (new C-14, U-001 step 7).
- Fixed: the wireframe showed "truncated at 512 bytes" but no event carried the limit (C-15 → `limits` in PCR-003).
- Fixed: the old "no `session.end` = interrupted" rule would flag every old-format log. Now there is no warning without `session.start` (U-006, contract table).
- Fixed: PCR fallbacks and "Apply in" tasks were inconsistent between the two files (PCR-004 task, PCR-008 owner). Both files now match.
- Fixed: Vite's modulepreload polyfill uses `fetch`, which conflicts with `connect-src 'none'`. It is now disabled (§4, U-012).
- Added: PCR-009 golden contract test, PCR-010 `session.note`, Appendix A concrete event schema, per-task estimates, the `old-format.jsonl` fixture, capped "500+" counts, disabled-hooks and tool-notes panels, call-site highlighting in stack traces, `aria-setsize`/`aria-posinset` for the virtual list, a sanitization guard test, and stretch U-014 (Pages demo).
