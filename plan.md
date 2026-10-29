# Project Plan: Frida Crypto & Anti-Tamper-Detection Toolkit

## Assumptions (not asked, confirm or correct)
- Goal: CV/portfolio project supporting your OSCP track and pentesting focus, not a commercial product.
- Solo project.
- Time: ~8-10 hrs/week, MVP target 4-5 weeks.
- Environment: Kali Linux (bare metal), VirtualBox for an Android test VM/emulator, your own Android test devices or HTB/authorized lab apps (e.g. InsecureBankv2) as targets.
- Budget: $0 — all tooling free/open-source.
- Language: Python for the CLI and orchestration, JavaScript for Frida hook scripts (the standard Frida scripting language).
- Distribution: a GitHub repo with a README good enough to link from your CV/LinkedIn.

---

## 1. Project Summary and Scope

**Problem:** During authorized Android pentests, two tasks are repetitive and manual: (1) finding where an app encrypts data so you can observe the plaintext, and (2) finding which root/debugger/tamper-detection checks an app uses so you know what you're up against. This toolkit automates both with Frida, on devices/apps you are authorized to test.

**Functional requirements**
1. CLI to attach Frida to a running app on a connected device/emulator by package name.
2. Hook common Java crypto APIs (`javax.crypto.Cipher`, `Mac`, `MessageDigest`, `KeyGenerator`) and log algorithm, mode, key (when derivable), IV, and plaintext/ciphertext at call time.
3. Hook common native crypto entry points used via JNI where feasible (OpenSSL/BoringSSL `EVP_*` functions), logging the same fields, as a stretch goal.
4. Detect and log common anti-tamper/RASP checks: root detection (file/path checks, `su` binary checks, build tags), debugger detection (`Debug.isDebuggerConnected`, ptrace-based checks), emulator detection, and SSL pinning implementations (TrustManager overrides, OkHttp `CertificatePinner`, network security config).
5. Structured output: every event logged as JSON (timestamp, hook name, class/method, args, stack trace) to a file, plus a human-readable console summary.
6. A config file (YAML) to turn individual hooks on/off per run, so output isn't overwhelming on a real target.
7. A "report" command that reads a session's JSON log and produces a Markdown summary: crypto calls seen, algorithms used, tamper checks detected.

**Requirement → task mapping** (added after a plan review — confirms every requirement has a task)
| Requirement | Task(s) |
|---|---|
| 1. Attach by package name | T-002, T-004 |
| 2. Java crypto hooks | T-005, T-006 |
| 3. Native crypto hooks (stretch) | T-008 |
| 4. Anti-tamper detection | T-009, T-010 |
| 5. JSON file log + console summary | T-004 (file log), T-004b (console summary) — originally only the file log was planned, console summary was missing a task |
| 6. Config-driven hook toggling | T-003, T-007 |
| 7. Markdown report | T-011 |
| (implicit) `list-hooks` command | T-003 — stubbed in T-002 but never implemented; fixed |
| (implicit) works only on Dalvik/ART apps, not Flutter/RN/Xamarin | T-004a — this gap wasn't flagged anywhere before; now a pre-flight check warns instead of silently logging nothing |

**Non-functional requirements**
- Must not crash the target app under normal use.
- Must run against both a rooted emulator and a rooted physical test device.
- Hook scripts must be readable and commented, since this is a CV piece others may read.

**Out of scope for MVP**
- Automated SSL pinning bypass/patching (detection only, not bypass, for MVP — see Later).
- GUI (CLI only for MVP; web log viewer planned as Phase 5 in `ui-plan.md`).
- iOS support.
- Automatic APK patching/repackaging.

**Later**
- Post-MVP Phase 5 (weeks 6-7): local static web log viewer, detailed in `ui-plan.md`.
- One-click SSL pinning bypass using known universal bypass scripts (built on top of the detection module).
- Support for Frida's `frida-trace` style auto-generated hooks for unknown classes.
- iOS version.

---

## 2. Architecture and Tech Stack

| Component | Choice | Why |
|---|---|---|
| CLI/orchestration | Python 3.11+, `click` for the CLI | You know Python; `click` is the standard, well-documented CLI library, minimal boilerplate. |
| Instrumentation | Frida (`frida-tools`, `frida-core`) | Industry standard for this exact use case; huge community, works on your rooted test devices and emulator. |
| Hook scripts | JavaScript (Frida's native scripting language) | Hooks must be JS — Frida's Python bindings call into JS hook scripts; this is not optional, it's how Frida works. |
| Output format | JSON Lines (`.jsonl`) per session | Easy to stream-append from the hook, easy to parse later; avoids rewriting a whole JSON file every event. |
| Report generation | Python, template-based Markdown (`jinja2`) | Simple, you likely already know it or it's a 10-minute learn; avoids hand-building Markdown strings. |
| Config | YAML (`pyyaml`) | Human-editable hook toggles, standard choice for this kind of config. |
| Testing | `pytest` for Python-side logic; manual verification against lab APKs for the Frida hooks themselves (hooks can't be meaningfully unit-tested without a running target) | Standard Python testing; Frida hook correctness has to be verified against real running apps, which is normal for this category of tool. |

**Alternatives considered**
- Objection (over Frida directly): rejected — objection is itself built on Frida and is a finished tool; building your own is the point of the CV project.
- Go instead of Python for the CLI: rejected — slower to iterate, and Python's Frida bindings are the most mature/best documented.

**Component diagram**
```mermaid
graph LR
    CLI[CLI - click] --> Orchestrator[Session Orchestrator - Python]
    Orchestrator --> FridaCore[Frida Python Bindings]
    FridaCore --> Device[Rooted Device/Emulator]
    Device --> TargetApp[Target App Process]
    HookScripts[JS Hook Scripts: crypto.js, antitamper.js] --> FridaCore
    TargetApp -. hooked calls .-> HookScripts
    HookScripts -. events .-> Orchestrator
    Orchestrator --> Logger[JSONL Logger]
    Logger --> ReportGen[Report Generator - jinja2]
    ReportGen --> MDReport[session-report.md]
    Config[config.yaml] --> Orchestrator
```

**Data model (session log event, JSON)**
Every event written to `.jsonl` has the following schema. Field schemas and exact hook argument keys are defined in `docs/EVENT_SCHEMA.md` (created in T-005, PCR-002).
```json
{
  "schema_version": 1,
  "timestamp": "2026-11-02T10:15:03.123+00:00",
  "session_id": "uuid",
  "hook": "session.start | session.end | session.suppressed | session.note | crypto.cipher_init | crypto.cipher_dofinal | tamper.root_check | tamper.ssl_pinning | ...",
  "class": "string (optional)",
  "method": "string (optional)",
  "args": { "...": "..." },
  "result_summary": "string, truncated (optional)",
  "stack_trace": ["frame1", "frame2"],
  "truncated": ["args.input_hex"]
}
```
- `schema_version`: integer (starts at `1`), bumped only on breaking changes to field names or types (PCR-001).
- `timestamp`: ISO 8601 UTC with offset, millisecond precision (e.g. `2026-11-02T10:15:03.123+00:00`) (PCR-006).
- Required fields on every line: `schema_version`, `timestamp`, `session_id`, `hook`.
- Optional fields: `class`, `method`, `args` (default `{}`), `result_summary`, `stack_trace`, `truncated` (list of field paths truncated by `max_logged_bytes`, PCR-005).
- Lifecycle events: `session.start` (first line) and `session.end` (last line, including on SIGINT) (PCR-003). Suppression marker: `session.suppressed` (PCR-004). Tool notices: `session.note` (PCR-010).

**CLI commands**
| Command | Purpose |
|---|---|
| `frida-suite attach <package> [--config config.yaml] [--out session.jsonl] [--device/-s <id>]` | Attach and start hooking. If more than one device is connected and `--device` isn't given, list them and exit with a clear message instead of guessing. |
| `frida-suite spawn <package> [--config ...] [--out ...] [--device/-s <id>]` | Spawn the app under Frida from the start (catches early init) |
| `frida-suite report <session.jsonl> [--out report.md]` | Generate the Markdown summary |
| `frida-suite list-hooks` | Show available hooks and their config keys |

**Folder structure**
```
frida-suite/
  cli/            # click commands
  core/           # orchestrator, session manager, logger
  hooks/
    crypto.js
    antitamper.js
  report/         # jinja2 templates + generator
  config/
    default.yaml
  tests/
  docs/
    LAB_SETUP.md
    EVENT_SCHEMA.md        # complete schema of hook names and arguments (PCR-002)
    examples/
      session-example.jsonl  # synthetic shared contract fixture (PCR-009)
      expected-summary.json  # shared contract expected numbers (PCR-009)
  SCOPE.md
  README.md
```

---

## 3. Infrastructure and Security

- **Hosting:** none — this runs entirely locally against your lab devices/emulator. No cloud component for MVP.
- **Environments:** local dev only (your Kali machine + VirtualBox Android VM/emulator + optional physical test device).
- **CI/CD:** GitHub Actions running `pytest` and `ruff`/`flake8` lint on every push, since the Python side is testable even without a live device. In Phase 5 (U-013), a second job is added to the same workflow for `viewer/` (`npm ci`, lint, typecheck, unit tests, build; PCR-008). No deployment stage needed for MVP.
- **Secrets management:** none required — no API keys, no cloud credentials. If you add remote logging later, use environment variables, never hardcoded.
- **Logging/monitoring:** local JSONL files only, rotated per session (session ID in filename).
- **Backups:** the git repo itself is the backup; session logs are disposable test artifacts, not committed.

**Threat model (for the tool itself, since it's security tooling)**
| Asset | Risk | Mitigation |
|---|---|---|
| Hook scripts | Accidentally run against a non-authorized target | `SCOPE.md` + CLI prompts for explicit `--i-have-authorization` flag before attaching to a package not in a local allow-list |
| Session logs | May contain sensitive plaintext (keys, tokens) from the test app | Logs stored locally only, `.gitignore`'d by default, README warns never to commit real session data |
| The tool itself, if misused | Could be mistaken for or repurposed as malware tooling | README states authorized-use-only clearly, SCOPE.md required, no bundled exploit/bypass code in MVP |

**Baseline security measures**
- No network calls from the tool itself (fully offline/local).
- Input validation on package names before passing to Frida.
- No auto-execution of arbitrary remote scripts.

**Estimated monthly cost:** $0.

---

## 4. Development Methodology

- **Branching:** trunk-based with short-lived feature branches (`feat/t-003-crypto-hook`), merged to `main` after self-review. No need for `develop`/`release` branches at this scale.
- **Commits:** Conventional Commits (`feat:`, `fix:`, `docs:`, `test:`, `chore:`), one per completed task, as project-builder already enforces.
- **Testing:** `pytest` for CLI parsing, config loading, logger, and report generator (all pure Python, fully testable). Frida hooks verified manually against InsecureBankv2 and/or your own rooted test APKs, with the verification steps written into each task.
- **Definition of Done (task):** code written, relevant automated test passing (where applicable), manually verified against a real target where the task involves a hook, committed.
- **Definition of Done (phase):** all tasks in the phase done, README section for that phase updated, no known regressions.

---

## 5. Roadmap

| Phase | Goal | Weeks | Key deliverables | Exit criteria |
|---|---|---|---|---|
| 1 | Foundation | 1 | CLI skeleton, config loader, logger, session manager, repo/CI setup | `frida-suite attach` connects to a test app and logs a basic lifecycle event |
| 2 | Crypto hooks | 2 | Java crypto API hooks (Cipher, Mac, MessageDigest, KeyGenerator) | Plaintext/ciphertext/algorithm logged correctly against a lab app with known crypto calls |
| 3 | Anti-tamper detection hooks | 1 | Root/debugger/emulator/SSL-pinning detection hooks | Detected checks logged with class/method evidence against InsecureBankv2 or similar |
| 4 | Reporting + polish | 1 | `report` command, README, LAB_SETUP.md, demo recording | A full session on a lab app produces a clean Markdown report; README allows a stranger to run it in 10 minutes |
| 5 | Web Log Viewer | 2 (post-MVP) | Offline static viewer (React/TS), virtualized timeline, detail inspector | All U- tasks in `ui-plan.md` complete and passing tests |

| Week | Phase | Technical milestones | Est. hours |
|---|---|---|---|
| 1 | 1 | Repo init (versions pinned), CLI skeleton, config.yaml schema + list-hooks, JSONL logger + device selection + Ctrl+C handling, framework pre-flight check, console summary, GitHub Actions CI | 9-11 |
| 2 | 2 | `crypto.js`: hook `Cipher.getInstance`/`init`/`doFinal`, log args, start `docs/EVENT_SCHEMA.md` | 8-10 |
| 3 | 2 | `crypto.js`: hook `Mac`, `MessageDigest`, `KeyGenerator`; verify against lab app; update EVENT_SCHEMA.md | 8-10 |
| 4 | 3 | `antitamper.js`: root/debugger/emulator checks + SSL pinning detection; update EVENT_SCHEMA.md | 8-10 |
| 5 | 4 | `report` command, shared contract fixture, docs, demo, final verification pass | 6-8 |
| 6-7 | 5 | Post-MVP: Web log viewer (see `ui-plan.md` U-001 through U-014) | ~20 |

---

## 6. Detailed Task List

### T-001: Repo and project skeleton
- Phase: 1
- Depends on: none
- Goal: A runnable, empty-but-structured Python project.
- Files to create or modify: `pyproject.toml`, `frida-suite/__init__.py`, `cli/__init__.py`, `core/__init__.py`, `hooks/.gitkeep`, `report/__init__.py`, `config/default.yaml`, `.gitignore`, `README.md` (stub), `SCOPE.md`
- Detailed actions:
  1. Init Python project with `pyproject.toml` (click, frida-tools, pyyaml, jinja2 as deps; pytest, ruff as dev deps).
  2. Pin the exact `frida` and `frida-tools` versions in `pyproject.toml` (not a range) the moment they're installed. Run `frida --version` and write the same version into `docs/LAB_SETUP.md` as the required `frida-server` version for the device, right here, not deferred to T-012.
  3. Create package folders listed above.
  4. Write `SCOPE.md`: this tool is for devices/apps you own or are explicitly authorized to test; list your current authorized targets (your own devices, InsecureBankv2, named labs).
  5. Add `.gitignore`: `*.jsonl`, `__pycache__/`, `.venv/`, `*.egg-info/`, plus exception `!docs/examples/*.jsonl` so the shared contract test fixture can be committed (PCR-009).
- Acceptance criteria: `pip install -e .` succeeds; `python -c "import frida"` succeeds; `pyproject.toml` has exact pinned versions, not ranges; `docs/LAB_SETUP.md` exists with the matching `frida-server` version noted.
- Verification: `pip install -e .` then `python -c "import frida_suite"` exits 0; `frida --version` matches what's written in `pyproject.toml` and `docs/LAB_SETUP.md`.
- Risks or edge cases: Frida native bindings must match the `frida-server` version on the device exactly — this is why the version is pinned here at project start rather than left until docs are written in T-012.

### T-002: CLI skeleton with click
- Phase: 1
- Depends on: T-001
- Goal: `frida-suite` command runs and shows help with the 4 planned subcommands (stubs).
- Files to create or modify: `cli/main.py`, `pyproject.toml` (entry point)
- Detailed actions:
  1. Define `attach`, `spawn`, `report`, `list-hooks` as click commands, each printing "not implemented" for now.
  2. Wire the `frida-suite` console script entry point.
- Acceptance criteria: `frida-suite --help` lists all 4 commands.
- Verification: `frida-suite --help` exits 0 and shows all commands.
- Risks or edge cases: none.

### T-003: Config loader
- Phase: 1
- Depends on: T-002
- Goal: Load `config.yaml`, validate it, expose which hooks are enabled.
- Files to create or modify: `core/config.py`, `config/default.yaml`, `tests/test_config.py`
- Detailed actions:
  1. Define the YAML schema: top-level `hooks:` with `crypto:` and `antitamper:` sub-keys, each a dict of `hookname: true/false`.
  2. Also define a `limits:` section: `max_events_per_hook` (default e.g. 500 — stop logging new events for a hook that fires this many times in one session, log one final `hook: "session.suppressed"` marker with args `{target_hook, limit}` instead of flooding the file; PCR-004) and `max_logged_bytes` (default e.g. 512 — truncate any single logged buffer/key beyond this many bytes; PCR-005).
  3. Also define a `security:` section: `log_raw_keys: false` by default (referenced by T-006).
  4. Write `load_config(path) -> Config` with validation (unknown keys raise a clear error).
  5. Write `default.yaml` with every known hook listed and enabled by default, and the `limits`/`security` defaults above.
  6. Implement `Config.list_hooks() -> list[dict]` (name, category, enabled, one-line description) and wire it into the `list-hooks` CLI command stubbed in T-002, so it actually prints the table instead of "not implemented".
- Acceptance criteria: loading `default.yaml` returns all hooks enabled; loading a malformed file raises a clear error, not a traceback dump; `frida-suite list-hooks` prints every hook with its enabled state.
- Verification: `pytest tests/test_config.py` passes; `frida-suite list-hooks` runs and lists hooks (no live device needed).
- Risks or edge cases: keep the hook list here in sync with what T-005/T-006/T-008/T-009/T-010 actually implement — update it as hooks are added.

### T-004: Session manager and JSONL logger
- Phase: 1
- Depends on: T-002, T-003
- Goal: A `Session` object that can list/select a device, attach/spawn a target, and append events to a `.jsonl` file as they arrive from JS hooks, with a safe default output filename and clean shutdown.
- Files to create or modify: `core/session.py`, `core/logger.py`, `tests/test_logger.py`
- Detailed actions:
  1. `Logger.log_event(event: dict)` appends one JSON line with `schema_version: 1` (integer, PCR-001), `timestamp` in ISO 8601 UTC with offset/ms precision (PCR-006), and `session_id`, flushing immediately (no buffering loss on crash).
  2. Enforce limits: if a string/buffer value exceeds `limits.max_logged_bytes` (T-003), truncate it and record the field path in top-level `truncated: [...]` list (PCR-005). If a hook fires past `limits.max_events_per_hook`, suppress further events and log one final event `hook: "session.suppressed"` with args `{target_hook, limit}` (PCR-004).
  3. Lifecycle events (PCR-003): On session start, log `hook: "session.start"` as the very first line with args `{package, device_id, mode: attach|spawn, framework: dalvik|flutter|react_native|xamarin|unknown, tool_version, frida_version, limits: {max_events_per_hook, max_logged_bytes}, log_raw_keys, enabled_hooks}`. On exit (normal completion or SIGINT Ctrl+C handler), log `hook: "session.end"` as the last event with args `{reason: normal|interrupted|target_exited, events_written: <count of non-session.* events>}`.
  4. Default output filename when `--out` isn't given: `<package>_<YYYYMMDD-HHMMSS>.jsonl`, written under a `sessions/` folder (gitignored).
  5. `list_devices()` wraps `frida.enumerate_devices()`. If `--device` isn't passed and more than one USB/local device is found, print the list with IDs and exit cleanly asking the user to pick one — never guess.
  6. `Session.attach(package, device_id=None)` / `Session.spawn(package, device_id=None)` wrap the matching Frida calls, with clear, caught errors if no device/app is found (not a raw traceback).
  7. Register a SIGINT (Ctrl+C) handler: on interrupt, emit `session.end` with `reason: "interrupted"`, detach cleanly, flush and close the logger, and print the output file path before exiting. No partial/corrupt session files.
  8. Wire `frida.ScriptMessageHandler`-style `on('message', ...)` callback to call `Logger.log_event`.
- Acceptance criteria: calling the logger directly writes a valid JSON line with `schema_version: 1` per call; `session.start` and `session.end` are written; truncated values contain a `truncated` list; a hook firing past `max_events_per_hook` emits `session.suppressed`; `Session.attach` on a non-existent package raises a clear, caught error; Ctrl+C during a session leaves a valid, readable `.jsonl` file ending with `session.end`.
- Verification: `pytest tests/test_logger.py` passes (including tests for start/end events, schema_version, truncated array, and suppression marker); manually run `frida-suite attach com.fake.package` and confirm a clean error message; manually run against a real target and press Ctrl+C, confirming the `.jsonl` file has valid `session.start` and `session.end`.
- Risks or edge cases: requires a connected device/emulator with `frida-server` running to test attach for real — note this in the task when you run it.

### T-004a: Pre-flight framework detection
- Phase: 1
- Depends on: T-004
- Goal: Before any hook is installed, detect whether the target app is a Dalvik/ART (Java/Kotlin) app, since every hook in this tool relies on `Java.perform()` and silently does nothing on Flutter, React Native, or Xamarin apps — that gap wasn't caught anywhere else in the plan.
- Files to create or modify: `core/framework_detect.py`, `tests/test_framework_detect.py`
- Detailed actions:
  1. After attach/spawn, check for telltale files/libraries via Frida's `Process` APIs: `libflutter.so` (Flutter), `libmonodroid.so` or `assemblies/` (Xamarin), `index.android.bundle` or `libreactnativejni.so` (React Native).
  2. If a non-Dalvik framework is detected, print a clear warning before hooking starts: which framework was detected, and that Java-based hooks will not fire on it. This is a warning, not a hard stop — let the user proceed if they want to confirm the (expected) empty result.
  3. Emit tool notice: if a non-Dalvik framework is detected, emit `hook: "session.note"` with args `{level: "warning", code: "non_dalvik_framework", message: "Non-Dalvik framework detected (<framework>); Java-based hooks will not fire."}` (PCR-010).
  4. Write the detected (`dalvik` | `flutter` | `react_native` | `xamarin` | `unknown`) framework into the `framework` field of the `session.start` event args (PCR-003), so the report (T-011) and UI viewer (U-007) can surface it.
- Acceptance criteria: against a known Flutter test app (or a lab APK with `libflutter.so` added for test purposes), the warning is printed and a `session.note` event is logged; `session.start` has the correct `framework` value; against a standard Java lab app, no false-positive warning or note.
- Verification: `pytest tests/test_framework_detect.py` with fixture module lists; manual run against one Java lab app (no warning) and, if available, one Flutter/RN sample app (warning shown).
- Risks or edge cases: detection is best-effort and file/library names can change across framework versions — treat a missed detection as a known limitation, documented in the README, not a silent failure.

### T-004b: Live console summary
- Phase: 1
- Depends on: T-004
- Goal: Cover functional requirement 5's "human-readable console summary" — the file log alone (already in T-004) doesn't satisfy it.
- Files to create or modify: `core/console_reporter.py`
- Detailed actions:
  1. On each logged event, print one short line to the console in addition to writing it to the `.jsonl` file: e.g. `[crypto] Cipher.doFinal AES/CBC/PKCS5Padding (128 bytes)`.
  2. Keep a running in-memory tally (counts per hook) and print a one-line summary every N events or every few seconds (configurable, default every 20 events), so a long session doesn't scroll past everything with no overview.
  3. On exit (including the Ctrl+C path from T-004), print a final summary: total events per hook category, output file path.
- Acceptance criteria: running `attach` against a lab app shows live per-event lines and a final summary without needing to open the `.jsonl` file.
- Verification: manual run against a lab app, confirm console output matches the `.jsonl` content for a sample of events.
- Risks or edge cases: keep console output terse — the `.jsonl` file remains the full record, the console is a human-readable overview only.

### T-005: Crypto hook — Cipher
- Phase: 2
- Depends on: T-004a
- Goal: Hook `javax.crypto.Cipher` to log algorithm, mode, key (if derivable from a `SecretKeySpec`), IV, and input/output bytes (truncated/hex) on `init`, `update`, `doFinal`, and establish `docs/EVENT_SCHEMA.md`.
- Files to create or modify: `hooks/crypto.js`, `core/hook_loader.py`, `docs/EVENT_SCHEMA.md`, `tests/test_hook_loader.py`
- Detailed actions:
  1. Create `docs/EVENT_SCHEMA.md` using the schema table from `plan-change-requests.md` Appendix A as the baseline, documenting event shapes and exact hook argument fields for all hooks implemented so far (`session.*` and `crypto.cipher_*`) (PCR-002).
  2. In `crypto.js`, use `Java.perform` and `Java.use('javax.crypto.Cipher')` to hook `getInstance`, `init`, `doFinal`.
  3. On `getInstance`, emit `hook: "crypto.cipher_getinstance"` with args `{transformation}`.
  4. On `init`, emit `hook: "crypto.cipher_init"`. If the key arg is a `SecretKeySpec`, extract and hex-encode the key bytes (`key_hex`); log `opmode` (`ENCRYPT`/`DECRYPT`/`WRAP`/`UNWRAP`) and `iv_hex` if an `IvParameterSpec` is present.
  5. On `doFinal`, emit `hook: "crypto.cipher_dofinal"` with `input_len`, `output_len`, and truncated hex previews `input_hex`, `output_hex` (enforcing `limits.max_logged_bytes`).
  6. `hook_loader.py`: Python helper that reads `hooks/*.js`, injects config (which sub-hooks are enabled) into the script source before loading it into the Frida session.
- Acceptance criteria: against a lab app that calls AES encryption, the log shows the correct algorithm string, key (if a SecretKeySpec is used), and plaintext/ciphertext lengths; `docs/EVENT_SCHEMA.md` exists and documents the cipher hook event structures.
- Verification: run `frida-suite attach <lab-app-package>` while triggering an encrypted action in the app; inspect the resulting `.jsonl` and confirm `crypto.cipher_init` and `crypto.cipher_dofinal` events with schema-matching values.
- Risks or edge cases: apps using native (JNI) crypto won't be caught here — that's T-008 (stretch). Some apps use `Cipher` from a provider that resists reflection; note any failures as UNVERIFIED with the app name.

### T-006: Crypto hooks — Mac, MessageDigest, KeyGenerator
- Phase: 2
- Depends on: T-005
- Goal: Extend `crypto.js` with hooks for `javax.crypto.Mac`, `java.security.MessageDigest`, and `javax.crypto.KeyGenerator`, updating `docs/EVENT_SCHEMA.md`.
- Files to create or modify: `hooks/crypto.js`, `docs/EVENT_SCHEMA.md`
- Detailed actions:
  1. Hook `Mac.getInstance`/`init`/`doFinal` using hook names `crypto.mac_getinstance`, `crypto.mac_init`, `crypto.mac_dofinal`.
  2. Hook `MessageDigest.getInstance`/`digest` using `crypto.digest_getinstance`, `crypto.digest_digest`.
  3. Hook `KeyGenerator.getInstance`/`generateKey` using `crypto.keygen_getinstance`, `crypto.keygen_generatekey`, logging algorithm and key size (and `key_hex` only when `security.log_raw_keys: true` in config).
  4. Update `docs/EVENT_SCHEMA.md` with the new hook names and their argument field schemas (PCR-002).
- Acceptance criteria: against a lab app using HMAC or hashing, matching events appear in the log with schema-defined field names; `docs/EVENT_SCHEMA.md` is updated.
- Verification: same manual process as T-005, targeting an app/action that triggers hashing or HMAC; check `.jsonl` output against schema doc.
- Risks or edge cases: keep key-material logging behind an explicit `log_raw_keys: false` default in config, since this is more sensitive than ciphertext.

### T-007: Config-driven hook toggling end-to-end
- Phase: 2
- Depends on: T-003, T-006
- Goal: Confirm that disabling a hook in `config.yaml` actually stops it from firing, not just from being listed.
- Files to create or modify: `core/hook_loader.py`
- Detailed actions:
  1. Pass the enabled-hooks list from Python into the JS script (e.g. as a JSON string injected at the top of the script, or via `script.exports`).
  2. In `crypto.js`, wrap each hook installation in a check against the enabled-hooks object.
- Acceptance criteria: with `cipher: false` in config, no `crypto.cipher_*` events appear even though the app is calling Cipher.
- Verification: run the same lab app with `cipher: false`, confirm no cipher events in the output `.jsonl`.
- Risks or edge cases: none expected.

### T-008 (stretch): Native crypto hooks via JNI
- Phase: 2
- Depends on: T-005
- Goal: Hook `EVP_EncryptUpdate`/`EVP_DecryptUpdate` (OpenSSL/BoringSSL) via `Interceptor.attach` on the native module, as a best-effort addition.
- Files to create or modify: `hooks/crypto_native.js`, `docs/EVENT_SCHEMA.md`
- Detailed actions:
  1. Locate the loaded `libssl.so`/`libcrypto.so` module with `Process.findModuleByName`.
  2. Attach to the relevant exported symbols if present; log call args (`function`, `library`, `len`, `data_hex`) using `hook: "crypto.native_evp_update"`. Update `docs/EVENT_SCHEMA.md` accordingly (PCR-002).
  3. If the library/symbols aren't present, emit `hook: "session.note"` with args `{level: "info", code: "native_crypto_absent", message: "Native crypto library/symbols not detected in process."}` rather than failing (PCR-010).
- Acceptance criteria: against a lab app known to use native TLS/crypto, at least one native call is logged with correct buffer length; if absent, a `session.note` is logged; `docs/EVENT_SCHEMA.md` is kept up to date.
- Verification: manual run against a chosen native-crypto lab target; mark results UNVERIFIED if no suitable lab target is available by this point, and document what would be needed to test it.
- Risks or edge cases: this is genuinely hard and symbol names vary by library version — treat as a learning/stretch task, not a blocker for MVP completion. If it eats more than ~4 hours with no progress, stop and move to Phase 3; this task is explicitly allowed to ship as UNVERIFIED/partial.

### T-009: Anti-tamper hooks — root and debugger detection
- Phase: 3
- Depends on: T-004, T-004a, T-007
- Goal: Detect and log when the app itself performs root-detection or debugger-detection checks (you're observing the app's defenses, not bypassing them).
- Files to create or modify: `hooks/antitamper.js`, `docs/EVENT_SCHEMA.md`
- Detailed actions:
  1. Hook common root-check patterns: `File.exists` calls against known su/root paths (log using `hook: "tamper.root_check"` with `{technique: "file_exists", path, returned}`), `Runtime.exec` calls with `su`/`which`/`busybox` (`{technique: "exec", command, returned}`).
  2. Hook `Debug.isDebuggerConnected` (`hook: "tamper.debugger_check"`, `{technique: "is_debugger_connected", returned}`).
  3. Hook `android.os.Build` field reads commonly used for emulator detection (`hook: "tamper.emulator_check"`, `{field}`). If a field hook technique is unsupported or fails on the target ART version, log `hook: "session.note"` with `{level: "warning", code: "hook_unsupported", message: "Build field hooking unsupported on this runtime; falling back to property inspection."}` (PCR-010).
  4. Update `docs/EVENT_SCHEMA.md` with these hooks and their exact argument schemas (PCR-002).
- Acceptance criteria: against InsecureBankv2 (or similar lab app with known root-detection), the relevant checks are logged with file paths/class names as evidence; `docs/EVENT_SCHEMA.md` is updated.
- Verification: run `frida-suite attach` against the lab app, trigger its root-check flow if manual triggering is needed, inspect `.jsonl` for `tamper.root_check`/`tamper.debugger_check` events.
- Risks or edge cases: field-read hooking is less reliable than method hooking in Frida — document limitations via `session.note` and README rather than silently dropping them.

### T-010: Anti-tamper hooks — SSL pinning detection
- Phase: 3
- Depends on: T-009
- Goal: Detect common SSL pinning implementations without bypassing them (detection only, bypass is explicitly Later/out of scope for MVP).
- Files to create or modify: `hooks/antitamper.js`, `docs/EVENT_SCHEMA.md`
- Detailed actions:
  1. Hook `javax.net.ssl.X509TrustManager` implementations: log when a custom (non-default) TrustManager's `checkServerTrusted` is called (`hook: "tamper.ssl_pinning"`, `{mechanism: "custom_trustmanager", source: "runtime"}`).
  2. Hook OkHttp's `CertificatePinner.check` if the class is present, logging `{mechanism: "okhttp_certificatepinner", hostname, source: "runtime"}`.
  3. Check for a `network_security_config.xml` reference in the manifest (static check, done in Python from the decompiled APK via jadx output). If pinning is found, log an event to the session `.jsonl` with `hook: "tamper.ssl_pinning"`, `{mechanism: "network_security_config", source: "static"}` (no `class`/`method`/`stack_trace`, valid under PCR-006).
  4. Update `docs/EVENT_SCHEMA.md` with SSL pinning arguments (PCR-002).
- Acceptance criteria: against a lab app using certificate pinning, a `tamper.ssl_pinning` event is logged identifying the pinning mechanism and source; static findings are written to the JSONL log; `docs/EVENT_SCHEMA.md` is updated.
- Verification: manual run against chosen lab target; if no pinned lab app is available, note it as UNVERIFIED and record what's needed to verify it later.
- Risks or edge cases: explicitly do NOT bypass pinning in this task — detection and logging only. Flag any temptation to add a bypass as a separate Later task, not silently included here.

### T-011: Report generator
- Phase: 4
- Depends on: T-006, T-010
- Goal: `frida-suite report session.jsonl` produces a readable Markdown summary.
- Files to create or modify: `report/generator.py`, `report/templates/session_report.md.j2`, `docs/examples/session-example.jsonl`, `docs/examples/expected-summary.json`, `tests/test_report.py`
- Detailed actions:
  1. Parse the `.jsonl` file into events grouped by hook category (crypto / tamper). Exclude `session.*` lifecycle events from count tallies; read metadata (`package`, `mode`, `framework`, `tool_version`) from `session.start` if present.
  2. Build summary stats: distinct algorithms seen (read from `args.transformation`, else `args.algorithm`), number of crypto calls, which tamper checks fired, and list any `session.note` entries in a dedicated section.
  3. Render via a jinja2 template into Markdown: title, session metadata, crypto summary table, tamper-detection summary table, raw event count.
  4. Create shared contract fixture (PCR-009): populate `docs/examples/session-example.jsonl` covering all hook types and `docs/examples/expected-summary.json` with the exact expected counts and algorithm lists.
  5. In `tests/test_report.py`, assert that running the report generator against `docs/examples/session-example.jsonl` matches `docs/examples/expected-summary.json` exactly.
- Acceptance criteria: running `report` on a sample `.jsonl` produces valid Markdown with correct counts; `docs/examples/session-example.jsonl` and `docs/examples/expected-summary.json` exist; `test_report.py` validates the shared contract.
- Verification: `pytest tests/test_report.py` passes; manually run `frida-suite report` on a real session log from T-005/T-009 and read the output.
- Risks or edge cases: handle an empty or malformed log gracefully with a clear error, not a crash.

### T-012: Documentation and demo
- Phase: 4
- Depends on: T-011
- Goal: A README good enough for a stranger (or recruiter) to understand and run the tool, plus a lab setup guide.
- Files to create or modify: `README.md`, `docs/LAB_SETUP.md`
- Detailed actions:
  1. README: what it does, authorized-use warning linking to SCOPE.md, install steps, quickstart (`attach` + `report` example), architecture diagram (reuse the Mermaid one from the plan), list of hooks.
  2. `LAB_SETUP.md`: how to set up a rooted emulator/VM and `frida-server`, and which lab apps were used to verify each hook (InsecureBankv2 etc.), version-pinned.
  3. Optional: record a short terminal demo (asciinema or a screen recording) and link it.
- Acceptance criteria: a fresh read-through of the README alone is enough to run the tool against a lab app.
- Verification: follow your own README from scratch in a clean shell to confirm no missing steps.
- Risks or edge cases: none.

---

## 7. Risks and Mitigations

| Risk | Likelihood | Impact | Mitigation | Early warning sign |
|---|---|---|---|---|
| Frida version mismatch between `frida-tools` and `frida-server` on device | Medium | Medium (attach fails) | Pin and document exact versions in LAB_SETUP.md | `frida.get_usb_device()` throws a protocol version error |
| Target app uses heavy obfuscation, hooks don't resolve classes | Medium | Medium | Pick lab apps (InsecureBankv2) known not to be obfuscated for MVP verification; note obfuscated-app support as a limitation | Hook install throws "class not found" |
| Native crypto hooking (T-008) consumes disproportionate time | High | Low (it's a stretch task) | Explicit time-box in T-008, allowed to ship UNVERIFIED | No progress after ~4 hours |
| Automated content-safety filters flag the project description again in future tool calls | Medium | Low (annoyance only) | Keep descriptions framed around "authorized," "detection," "logging" rather than "bypass"/"interceptor suite" | Agent tool calls get blocked |
| Session logs accidentally contain sensitive data from a real (non-lab) app | Low (if SCOPE.md is followed) | High | `.gitignore` on `*.jsonl`, SCOPE.md authorization gate, never test non-authorized targets | N/A — preventive |
| Target app isn't Dalvik/ART (Flutter/React Native/Xamarin) — all hooks silently produce nothing, looking like "no crypto found" | Medium | Medium (misleading result, not a crash) | T-004a pre-flight detection warns before hooking starts; documented as a known limitation (cross-framework support is Later, not MVP) | Session completes with zero events against an app known to use crypto |
| A hook fires very frequently (e.g. hashing called in a UI loop), flooding the log file | Medium | Medium (huge files, hard-to-read reports) | `limits.max_events_per_hook` and `limits.max_logged_bytes` in config (T-003), enforced in the logger (T-004) | `.jsonl` file size grows unusually fast during a session |

---

## 8. Open Questions and UNVERIFIED Items

- Which specific lab app(s)/devices will you verify each hook against? (InsecureBankv2 assumed for root/SSL-pinning tasks — confirm or name others.)
- Do you want native crypto hooking (T-008) in the MVP at all, or pushed straight to Later, given it's the highest-risk task for the least certain payoff?
- Target device: physical rooted device, emulator, or both? (Affects LAB_SETUP.md and which `frida-server` binary/arch to document.)
- Any interest in a GitHub Actions badge / demo GIF for the README, or is a plain written walkthrough enough for your CV purposes?
