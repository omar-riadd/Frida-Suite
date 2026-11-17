# Improvement Plan: frida-suite
Date: 2026-11-17 | Based on commit: b5fd9b2

## 1. Project Summary

**frida-suite** is an authorized Android penetration testing toolkit that automates runtime cryptographic API inspection and anti-tamper detection using Frida 17. It pairs a Python CLI (`click`) with JavaScript hook scripts injected into target app processes, logging events as JSONL. A companion React 19 / TypeScript / Vite static web viewer provides offline session analysis.

**Stack:** Python 3.14/3.11+, Frida 17.21.0, Click, PyYAML, Jinja2 | React 19, TypeScript, Tailwind CSS v4, Vite 8, Zod 4, TanStack Virtual 3 | Kali Linux.

**Current state:** MVP complete (T-001..T-012, U-001..U-014). Backend: 78 pytest tests passing (0.42s). Viewer: 136 Vitest tests passing, 2 skipped (2.23s). Live verified on `com.android.insecurebankv2` (AVD emulator-5554) with stable attach and spawn. Working tree clean on `main`.

**Purpose:** CV/portfolio project supporting OSCP track and pentesting focus.

---

## 2. Findings

| # | Area | Finding | Evidence | Severity |
|---|------|---------|----------|----------|
| F-01 | Security | Raw key material leaked in `Cipher.init` even when `log_raw_keys: false` | `hooks/crypto.js#L140-L144` logs `key_hex` unconditionally; `config/default.yaml#L20` sets `log_raw_keys: false` | CRITICAL |
| F-02 | Packaging | `pyproject.toml` excludes `hooks/` and `config/` from wheel — `pip install .` produces broken installs | `pyproject.toml#L30-L33` only includes `cli*`, `core*`, `report*` | HIGH |
| F-03 | Validation | `bool` passes as positive `int` in config limits validation (`isinstance(True, int) == True`) | `core/config.py#L140` | MEDIUM |
| F-04 | Security | Path traversal in viewer dev server — `..` in URL reads arbitrary files | `viewer/scripts/serve-dist.mjs#L25-L26` | HIGH |
| F-05 | Reliability | Thread race in session teardown — `stop()` called from signal handler and main thread without locking | `core/session.py#L332-L352` | HIGH |
| F-06 | Correctness | NaN sort instability — multiple unparseable timestamps produce `Infinity - Infinity = NaN` | `viewer/src/lib/parse.ts#L93-L103` | MEDIUM |
| F-07 | Correctness | Hex padding bug — odd-length hex gets trailing `0` instead of leading `0` (`"f"` → `"f0"` not `"0f"`) | `viewer/src/lib/hex.ts#L40-L42` | LOW |
| F-08 | Feature gap | No Android Keystore provider observation (alias queries, key lifecycle) | Competing tools: Objection, Medusa | HIGH |
| F-09 | Feature gap | No KDF hooks (`SecretKeyFactory.generateSecret`, `PBKDF2WithHmacSHA1`, `PBEKeySpec`) | `hooks/crypto.js` — only `Cipher`, `Mac`, `MessageDigest`, `KeyGenerator` | HIGH |
| F-10 | Feature gap | No asymmetric signature hooks (`java.security.Signature.sign/verify`, `KeyPairGenerator`) | `hooks/crypto.js` — symmetric crypto only | HIGH |
| F-11 | Feature gap | No BoringSSL AEAD hooks (`EVP_AEAD_CTX_seal/open`) — modern TLS bypasses `EVP_Encrypt*` | `hooks/crypto_native.js` — only `EVP_EncryptUpdate/DecryptUpdate` | HIGH |
| F-12 | Feature gap | No ClassLoader enumeration — packed/dynamic apps invisible to `Java.use()` | No `Java.enumerateClassLoaders()` usage | MEDIUM |
| F-13 | Feature gap | No OWASP MASVS / MITRE ATT&CK mapping in reports | `report/templates/session_report.md.j2` | MEDIUM |
| F-14 | Performance | Synchronous stack trace on every crypto call via Java reflection — ANR risk in hot loops | `hooks/crypto.js#L66-L78` — `Thread.currentThread().getStackTrace()` | HIGH |
| F-15 | Performance | Per-event disk flush blocks thread — `self._file.flush()` on every JSONL line | `core/logger.py#L122-L123` | MEDIUM |
| F-16 | Performance | No in-script event batching — high-frequency hooks saturate Frida IPC | `hooks/crypto.js` calls `send()` synchronously per event | MEDIUM |
| F-17 | Performance | O(N) linear scans on every event selection/keypress in viewer (50k events) | `viewer/src/features/timeline/Timeline.tsx#L29-L32, L50-L54` | MEDIUM |
| F-18 | Quality | Duplicated attach/spawn command handlers — near-identical ~70-line blocks | `cli/main.py#L42-L110` | MEDIUM |
| F-19 | Quality | Version string `"0.1.0"` hardcoded in 4 places across `core/session.py` | `core/session.py#L194, L209, L224, L252` | LOW |
| F-20 | Quality | Silent exception swallowing in 7+ locations — bare `except Exception: pass` | `core/hook_loader.py#L46`, `core/session.py#L179,L243,L336,L343`, `core/framework_detect.py#L68` | MEDIUM |
| F-21 | Quality | Viewer context causes full-tree re-renders — single context value bundles all state | `viewer/src/state/session-store.tsx#L31-L44` | MEDIUM |
| F-22 | Test gap | Zero functional E2E Playwright tests — only accessibility (axe) tests exist | `viewer/tests/e2e/a11y.spec.ts` | MEDIUM |
| F-23 | Test gap | Web Worker never tested — explicitly disabled in Vitest | `viewer/src/lib/use-parse-file.ts#L151` | MEDIUM |
| F-24 | Accessibility | Missing focus trap in mobile detail modal; `<tr role="button">` breaks table semantics | `viewer/src/features/timeline/Timeline.tsx#L205`, `viewer/src/features/overview/Overview.tsx#L246` | MEDIUM |
| F-25 | DX | `GCMParameterSpec` ignored in Cipher.init — IV extraction fails for AES-GCM | `hooks/crypto.js#L151-L160` | MEDIUM |
| F-26 | Feature gap | No `Cipher.update` deduplication — streaming crypto generates flood of events | `hooks/crypto.js#L197-L240` | MEDIUM |
| F-27 | Reliability | Global non-thread-safe `reporting` flag drops concurrent root checks | `hooks/antitamper.js#L93` | MEDIUM |
| F-28 | Reliability | Premature `native_crypto_absent` — libraries loaded after script init are missed | `hooks/crypto_native.js#L113-L124` | MEDIUM |
| F-29 | Feature gap | No modern root detection indicators (KernelSU, APatch, Zygisk) | `hooks/antitamper.js#L57-L61` | MEDIUM |
| F-30 | Viewer | Stack trace search not supported — text filter ignores `stack_trace` array | `viewer/src/lib/filter.ts#L54-L81` | LOW |
| F-31 | Viewer | No "Copy as Base64" / "Download as binary" for hex values | `viewer/src/components/HexView.tsx` | LOW |
| F-32 | Viewer | CSP omits `style-src` while inline styles are used (Timeline, ProgressBar) | `viewer/vite.config.ts#L10`, `viewer/src/features/timeline/Timeline.tsx#L156` | MEDIUM |

---

## 3. Research Summary

### Competing tools gap analysis
- **Objection** (sensepost): Android Keystore enumeration, wildcard method watching, `android deoptimize` for JIT-inlined methods, active SSL pinning bypass.
- **Medusa** (Ch0pin): 90+ modular `.med` recipes, Android Keystore hooks, Google Tink and SQLCipher coverage, SharedPreferences snooping, iOS cross-platform.
- **r2frida** (NowSecure): Hybrid static/dynamic with disassembly, breakpoints at non-exported native offsets, in-memory byte search, live memory patching.
- **House** (NCC Group): Web dashboard for dynamic hook writing, ClassLoader hierarchy visualizer, overload inspector.
- **frida-java-crypto-spy**: `Cipher.updateAAD`, AEAD tag tracking, KDF tracing (`PBKDF2`, `SecretKeyFactory`), UTF-8/Base64 heuristics.

### Key domain insights
- Modern Android BoringSSL uses `EVP_AEAD_CTX_seal/open` (not `EVP_Encrypt*`) for TLS and app-level encryption. Source: [BoringSSL aead.h](https://boringssl.googlesource.com/boringssl/+/master/include/openssl/aead.h).
- Frida 17 unbundled Java bridge from core — scripts must bundle `frida-java-bridge` explicitly. Source: [Frida 17.0.0 release](https://frida.re/news/2025/05/17/frida-17-0-0-released/).
- `Java.enumerateClassLoaders()` + `Java.ClassFactory.get(loader)` needed for packed/modular apps. Source: [Frida JS API](https://frida.re/docs/javascript-api/#java).
- High-frequency hooks should batch events in-script before `send()` to avoid IPC saturation and `Blob exceeds maximum message length`. Source: Frida community best practices.
- OWASP MASVS-CRYPTO and MASVS-RESILIENCE mapping adds immediate credibility with security hiring managers. Source: [OWASP MASVS](https://mas.owasp.org/MASVS/).
- Portfolio projects stand out with: visual demos, zero-friction setup, documented limitations, and industry framework alignment. Source: Offensive Security guidelines.

### Sources
- Frida 17.0.0 Release | https://frida.re/news/2025/05/17/frida-17-0-0-released/ | Bridge unbundling, ESM support
- Frida JavaScript API | https://frida.re/docs/javascript-api/#java | ClassLoader enumeration, Java.ClassFactory
- BoringSSL aead.h | https://boringssl.googlesource.com/boringssl/+/master/include/openssl/aead.h | AEAD API surface
- OWASP MASVS | https://mas.owasp.org/MASVS/ | MASVS-CRYPTO and MASVS-RESILIENCE controls
- MITRE Mobile ATT&CK | https://attack.mitre.org/matrices/mobile/ | Technique IDs for anti-tamper
- Objection GitHub | https://github.com/sensepost/objection | Keystore, deoptimize, bypass features
- Medusa GitHub | https://github.com/Ch0pin/medusa | Modular recipes, 90+ hooks
- TanStack Virtual | https://tanstack.com/virtual/latest | Headless virtualization, ~3.5 KB gzip

---

## 4. Improvement Ideas (scored)

Impact/Effort/Risk each 1–5 (5 = highest).

| ID | Idea | Impact | Effort | Risk | Decision | Reason |
|----|------|--------|--------|------|----------|--------|
| I-01 | Fix raw key leak in crypto.js | 5 | 1 | 1 | **Do** | Security bug contradicting documented config |
| I-02 | Fix pyproject.toml package data | 4 | 1 | 1 | **Do** | Broken installs |
| I-03 | Add Android Keystore hooks | 5 | 3 | 2 | **Do** | Major gap vs competitors; high CV value |
| I-04 | Add KDF hooks (SecretKeyFactory, PBKDF2) | 5 | 2 | 2 | **Do** | Missing from all Java crypto coverage |
| I-05 | Add Signature hooks (sign/verify, KeyPairGenerator) | 4 | 2 | 2 | **Do** | Completes asymmetric crypto coverage |
| I-06 | Add BoringSSL AEAD hooks | 5 | 3 | 3 | **Do** | Modern TLS invisible without these |
| I-07 | ClassLoader enumeration for packed apps | 4 | 3 | 3 | **Do** | Critical for real-world app testing |
| I-08 | OWASP MASVS mapping in reports | 5 | 2 | 1 | **Do** | Major CV differentiator |
| I-09 | In-script event batching | 4 | 2 | 2 | **Do** | Prevents IPC saturation on hot hooks |
| I-10 | Configurable stack trace collection | 4 | 1 | 1 | **Do** | Major performance win, easy toggle |
| I-11 | Thread-safe session teardown | 4 | 2 | 2 | **Do** | Real crash risk |
| I-12 | Fix GCMParameterSpec handling | 3 | 1 | 1 | **Do** | AES-GCM is ubiquitous |
| I-13 | Update root/emulator indicators | 3 | 1 | 1 | **Do** | KernelSU/APatch increasingly common |
| I-14 | Lazy native module hooking (dlopen watch) | 4 | 3 | 3 | **Do** | Fixes premature absence notifications |
| I-15 | Viewer O(1) event lookup by ID | 3 | 1 | 1 | **Do** | Simple Map; fixes 50k-event jank |
| I-16 | Viewer stack trace search | 3 | 1 | 1 | **Do** | Requested by triage journey |
| I-17 | Viewer copy-as-base64 | 2 | 1 | 1 | **Do** | Small effort, good UX |
| I-18 | Fix path traversal in serve-dist.mjs | 3 | 1 | 1 | **Do** | Security fix |
| I-19 | Deduplicate CLI attach/spawn | 3 | 1 | 1 | **Do** | Code quality |
| I-20 | Single version source of truth | 2 | 1 | 1 | **Do** | DX improvement |
| I-21 | Fix viewer CSP for inline styles | 3 | 1 | 1 | **Do** | Real CSP violation in production |
| I-22 | Fix viewer hex padding and NaN sort | 2 | 1 | 1 | **Do** | Correctness bugs |
| I-23 | Fix bool-as-int config validation | 2 | 1 | 1 | **Do** | Edge case bug |
| I-24 | Functional E2E Playwright tests | 3 | 3 | 2 | **Do** | Shows testing maturity |
| I-25 | Demo recording for README | 4 | 1 | 1 | **Do** | 90-second recruiter test |
| I-26 | Cipher.update deduplication/batching | 3 | 2 | 2 | Later | Complex; batching (I-09) partially addresses |
| I-27 | Viewer context splitting | 3 | 3 | 2 | Later | Optimization; not blocking UX now |
| I-28 | Worker Transferable ArrayBuffer | 2 | 2 | 2 | Later | Only matters for 100MB+ files |
| I-29 | Session comparison (diff two sessions) | 3 | 4 | 2 | Later | Nice-to-have; large scope |
| I-30 | Viewer deep linking / URL state | 2 | 3 | 2 | Later | MVP doesn't need shareable state |
| I-31 | iOS support | 5 | 5 | 4 | Later | Entire new platform; out of scope |
| I-32 | Active SSL pinning bypass | 4 | 3 | 4 | Drop | Explicitly out of scope (detection only) |
| I-33 | Full mypy strict typing | 2 | 3 | 1 | Drop | Diminishing returns for CV project |

---

## 5. Roadmap

```
Phase 1: Critical Fixes (Steps 1-6)         ~5 hours    | No dependencies
Phase 2: Hook Coverage Expansion (Steps 7-14) ~16 hours  | Depends on Phase 1
Phase 3: Viewer Enhancement (Steps 15-19)    ~6 hours    | Independent of Phase 2
Phase 4: Quality & Performance (Steps 20-23) ~8 hours    | After Phase 2-3
Phase 5: CV Polish (Steps 24-25)             ~5 hours    | After Phase 4
                                             ─────────
                                      Total: ~40 hours
```

```mermaid
flowchart LR
    P1["Phase 1\nCritical Fixes\n~5h"] --> P2["Phase 2\nHook Expansion\n~16h"]
    P1 --> P3["Phase 3\nViewer Enhancement\n~6h"]
    P2 --> P4["Phase 4\nQuality & Perf\n~8h"]
    P3 --> P4
    P4 --> P5["Phase 5\nCV Polish\n~5h"]
```

---

## 6. Detailed Steps

### Step 1: Fix raw key leak in Cipher.init
- Goal: Respect `security.log_raw_keys: false` for all key material — this is a real security bug where the documented config is ignored.
- Problem it solves: F-01
- Depends on: none
- Files to create/modify: `hooks/crypto.js`, `tests/test_hook_loader.py`
- Detailed actions:
  1. In `hooks/crypto.js`, locate the `Cipher.init` hook (around L140-L144) where `details.key_hex = bytesToHex(encoded, maxLoggedBytes)` is called unconditionally.
  2. Wrap the key extraction in `if (shouldLogRawKeys()) { ... }`. When `false`, set `details.key_hex = "[redacted]"` and `details.key_length = encoded.length` (log the size without the material).
  3. Apply the same pattern to `Mac.init` (check if it already respects the flag — the audit shows `KeyGenerator.generateKey` does).
  4. Add a Node-based mock test in `tests/test_hook_loader.py` that verifies the `shouldLogRawKeys()` function returns false when `CONFIG.security.log_raw_keys` is false, and that the hook path branches correctly.
  5. Update `docs/EVENT_SCHEMA.md` to document that `key_hex` contains `"[redacted]"` when `log_raw_keys: false`.
- Design notes: Chosen over removing the field entirely because the redacted marker signals to the user that a key was present but not logged, which is more informative than a missing field.
- Libraries/tools: none
- Edge cases to handle: Ensure `key_length` is still logged even when redacted (shows key size without material). Handle null keys gracefully.
- Tests to add or update: Mock test validating both branches of `shouldLogRawKeys()`.
- Verification: `.venv/bin/pytest -q` passes; manually inspect `crypto.js` to confirm no path logs `key_hex` without checking `shouldLogRawKeys()`.
- Done when: `grep -n 'key_hex' hooks/crypto.js` shows every assignment is guarded by `shouldLogRawKeys()`.
- Rollback: `git revert` the commit.
- Effort: 0.5 hours

---

### Step 2: Fix pyproject.toml package data
- Goal: Include `hooks/` JS files, `config/default.yaml`, and `report/templates/` in wheel distributions so `pip install .` produces working installs.
- Problem it solves: F-02
- Depends on: none
- Files to create/modify: `pyproject.toml`
- Detailed actions:
  1. Add `[tool.setuptools.package-data]` section including `hooks = ["*.js"]`, `config = ["*.yaml"]`, `report = ["templates/*.j2"]`.
  2. Alternatively, restructure to use `packages.find` with `include = ["cli*", "core*", "report*", "hooks*", "config*"]` and add `__init__.py` stubs to `hooks/` and `config/`.
  3. Build a wheel with `pip wheel .` and inspect its contents with `unzip -l dist/*.whl | grep -E '\.(js|yaml|j2)'` to verify all assets are included.
- Design notes: `package-data` is simpler and doesn't require restructuring. The JS files and YAML are data files consumed at runtime, not Python modules.
- Libraries/tools: none
- Edge cases to handle: Ensure `.gitkeep` files are not included. Verify `hooks/` subdirectory resolves correctly from installed location via `importlib.resources` or `pkg_resources`.
- Tests to add or update: Add a test that `get_hooks_dir()` resolves to a directory containing `crypto.js` when imported as a package.
- Verification: `pip install . && python -c "from core.hook_loader import get_hooks_dir; print(list(get_hooks_dir().glob('*.js')))"` lists all JS files.
- Done when: `pip wheel . && unzip -l dist/*.whl | grep crypto.js` shows the file.
- Rollback: `git revert` the commit.
- Effort: 1 hour

---

### Step 3: Fix config validation, hex padding, NaN sort, and bool-as-int
- Goal: Fix four small correctness bugs in one pass.
- Problem it solves: F-03, F-06, F-07, F-23
- Depends on: none
- Files to create/modify: `core/config.py`, `viewer/src/lib/hex.ts`, `viewer/src/lib/parse.ts`, `tests/test_config.py`, `viewer/tests/unit/hex.test.ts`, `viewer/tests/unit/parse.test.ts`
- Detailed actions:
  1. **Bool-as-int** (`core/config.py#L140`): Change `if not isinstance(val, int) or val <= 0:` to `if not isinstance(val, int) or isinstance(val, bool) or val <= 0:`.
  2. **Hex padding** (`viewer/src/lib/hex.ts#L40-L42`): Change `clean += '0'` to `clean = '0' + clean` (prepend, not append).
  3. **NaN sort** (`viewer/src/lib/parse.ts#L93-L103`): Replace `Number.POSITIVE_INFINITY` for bad timestamps with `Number.MAX_SAFE_INTEGER - index` so each bad timestamp gets a unique finite value that sorts deterministically at the end while preserving file order.
  4. Add test cases for each fix: `True` as a limit value should raise; `"f"` hex should produce `0f`; two events with unparseable timestamps should maintain stable file order.
- Design notes: Grouped because each is a one-line fix with a one-line test.
- Libraries/tools: none
- Edge cases to handle: `False` should also fail config validation. Empty hex string should remain empty.
- Tests to add or update: 3 new test cases across the respective test files.
- Verification: `.venv/bin/pytest tests/test_config.py -q` and `cd viewer && npm run test -- --run tests/unit/hex.test.ts tests/unit/parse.test.ts` pass.
- Done when: All 3 new test cases pass.
- Rollback: `git revert`.
- Effort: 0.5 hours

---

### Step 4: Fix path traversal in serve-dist.mjs
- Goal: Prevent directory traversal in the viewer's dev/preview server.
- Problem it solves: F-04
- Depends on: none
- Files to create/modify: `viewer/scripts/serve-dist.mjs`
- Detailed actions:
  1. After resolving `filePath`, add: `const resolved = path.resolve(filePath); if (!resolved.startsWith(distDir)) { res.writeHead(403); res.end('Forbidden'); return; }`.
  2. Normalize `distDir` with `path.resolve()` at startup to ensure consistent comparison.
  3. Add a comment explaining the security check.
- Design notes: Simple path prefix check is sufficient for a local dev server. No need for a full security library.
- Libraries/tools: none
- Edge cases to handle: URL-encoded `..` (`%2e%2e`), null bytes, symlinks within `dist/`.
- Tests to add or update: Manual test: `curl http://127.0.0.1:4173/../../etc/passwd` should return 403.
- Verification: Start the server, run `curl -s -o /dev/null -w "%{http_code}" http://127.0.0.1:4173/../../../etc/passwd` → `403`.
- Done when: Traversal attempts return 403.
- Rollback: `git revert`.
- Effort: 0.25 hours

---

### Step 5: Fix thread-safe session teardown
- Goal: Prevent race conditions when SIGINT handler and main thread both call `stop()` concurrently.
- Problem it solves: F-05, F-27 (partial)
- Depends on: none
- Files to create/modify: `core/session.py`
- Detailed actions:
  1. Add a `threading.Lock` to `Session.__init__()`: `self._teardown_lock = threading.Lock()`.
  2. In `stop()`, wrap the entire teardown sequence (script unload, session detach, logger close) in `with self._teardown_lock:`. Add an early return if `self._stopped` flag is already set.
  3. Replace `while not self._stop_event.is_set(): time.sleep(0.5)` in `run()` with `self._stop_event.wait()` (blocks efficiently without busy-polling).
  4. Add a `self._stopped = False` flag, set to `True` at the start of `stop()` within the lock.
- Design notes: Lock-based approach is simplest for this use case. The `_stop_event.wait()` change eliminates the busy-wait loop from F-05.
- Libraries/tools: `threading` (stdlib)
- Edge cases to handle: Double SIGINT (user presses Ctrl+C twice quickly). The lock ensures the second call is a no-op.
- Tests to add or update: Add a test that calls `session.stop()` from two threads concurrently and asserts no exceptions.
- Verification: `.venv/bin/pytest -q` passes; manual test with rapid Ctrl+C during a session.
- Done when: `stop()` is idempotent and thread-safe.
- Rollback: `git revert`.
- Effort: 1 hour

---

### Step 6: Fix CSP and GCMParameterSpec handling
- Goal: Fix the viewer CSP to allow inline styles, and handle GCM cipher parameters in hooks.
- Problem it solves: F-25, F-32
- Depends on: none
- Files to create/modify: `viewer/vite.config.ts`, `hooks/crypto.js`
- Detailed actions:
  1. **CSP** (`viewer/vite.config.ts`): Add `style-src 'self' 'unsafe-inline';` to the CSP meta tag. Inline styles are required by TanStack Virtual for positioning (dynamic `transform` and `height` on virtual rows). Document this in a comment.
  2. **GCMParameterSpec** (`hooks/crypto.js#L151-L160`): After checking for `IvParameterSpec`, add a check for `javax.crypto.spec.GCMParameterSpec`. Extract `getIV()` and `getTLen()` (tag length in bits). Add `gcm_tag_length` to the event args.
  3. Add `gcm_tag_length` to `docs/EVENT_SCHEMA.md` under `crypto.cipher_init`.
- Design notes: `'unsafe-inline'` for styles is acceptable because the CSP's primary defense is `connect-src 'none'` (preventing data exfiltration). Style injection is not a viable attack vector for a local offline tool.
- Libraries/tools: none
- Edge cases to handle: GCMParameterSpec may not be available on older Android versions — wrap in try/catch.
- Tests to add or update: Add a mock test for GCMParameterSpec extraction. Verify CSP in e2e security test.
- Verification: `npm run build` and inspect the CSP in `dist/index.html`; run `npm run test -- --run` to verify no regressions.
- Done when: CSP includes `style-src`; GCMParameterSpec IV extraction works.
- Rollback: `git revert`.
- Effort: 1 hour

---

### Step 7: Add Android Keystore provider observation hooks
- Goal: Log when apps query or use hardware-backed key aliases via `AndroidKeyStore`, exposing key lifecycle misconfigurations without extracting private material.
- Problem it solves: F-08
- Depends on: Step 1
- Files to create/modify: `hooks/crypto.js`, `core/config.py`, `config/default.yaml`, `docs/EVENT_SCHEMA.md`, `viewer/src/lib/schema.ts`
- Detailed actions:
  1. Add a new `keystore` toggle under `hooks.crypto` in `config/default.yaml` and `HOOK_METADATA` in `core/config.py`.
  2. In `hooks/crypto.js`, add hooks for:
     - `java.security.KeyStore.getInstance("AndroidKeyStore")` → emit `crypto.keystore_getinstance` with `{type: "AndroidKeyStore"}`.
     - `KeyStore.getKey(alias, password)` → emit `crypto.keystore_getkey` with `{alias}` (never log password).
     - `KeyStore.getEntry(alias, protectionParam)` → emit `crypto.keystore_getentry` with `{alias, entry_type}`.
     - `KeyStore.aliases()` → emit `crypto.keystore_aliases` with `{count}` (count of aliases enumerated).
  3. Update `docs/EVENT_SCHEMA.md` with the new hook names and argument schemas.
  4. Update `viewer/src/lib/schema.ts` to add hookArgs entries for the new hooks.
  5. Update `viewer/scripts/gen-fixtures.ts` to include Keystore events in fixtures.
- Design notes: Observation only — never log passwords or attempt to extract TEE-backed keys. Log alias names because they indicate key purpose (e.g., "user_auth_key", "ssl_cert").
- Libraries/tools: none
- Edge cases to handle: Some apps use custom KeyStore types (PKCS12, BKS); only log AndroidKeyStore as the primary target but accept others with a note. `aliases()` returns an `Enumeration` — count items without converting to array.
- Tests to add or update: Add Node mock tests for Keystore hooks. Add fixture events for viewer schema tests.
- Verification: `.venv/bin/pytest -q` passes; `frida-suite list-hooks` shows keystore hooks; manually test against InsecureBankv2 if it uses KeyStore.
- Done when: `crypto.keystore_*` events appear in JSONL for apps using AndroidKeyStore.
- Rollback: `git revert`.
- Effort: 2.5 hours

---

### Step 8: Add Key Derivation Function (KDF) hooks
- Goal: Capture password-based key derivation calls that reveal how apps derive encryption keys from user passwords — critical for assessing crypto strength.
- Problem it solves: F-09
- Depends on: Step 7 (config pattern established)
- Files to create/modify: `hooks/crypto.js`, `core/config.py`, `config/default.yaml`, `docs/EVENT_SCHEMA.md`, `viewer/src/lib/schema.ts`
- Detailed actions:
  1. Add `kdf` toggle under `hooks.crypto`.
  2. Hook `javax.crypto.SecretKeyFactory.getInstance(algorithm)` → `crypto.kdf_getinstance` with `{algorithm}` (e.g., `PBKDF2WithHmacSHA1`, `PBKDF2WithHmacSHA256`).
  3. Hook `SecretKeyFactory.generateSecret(keySpec)` → `crypto.kdf_generate`. If `keySpec` is `PBEKeySpec`, extract: `{algorithm, iteration_count, key_length, salt_hex, password_length}`. Never log the password itself, only its length.
  4. Hook `javax.crypto.spec.PBEKeySpec` constructor to capture iteration count and salt at creation time if `generateSecret` doesn't expose them.
  5. Update schema docs and viewer schema.
- Design notes: KDF parameters (iteration count, salt length, algorithm) are the most security-relevant fields — low iteration counts are a common finding in pentests. Password is never logged.
- Libraries/tools: none
- Edge cases to handle: Some apps use `SecretKeyFactory` with non-PBE specs. Log generic args for unknown spec types. `PBEKeySpec.getPassword()` returns `char[]` — do NOT log it.
- Tests to add or update: Mock tests for PBEKeySpec extraction. Test that password is never in event args.
- Verification: `.venv/bin/pytest -q` passes; test against an app known to use PBKDF2.
- Done when: `crypto.kdf_generate` events show iteration count, salt hex, and key length.
- Rollback: `git revert`.
- Effort: 2 hours

---

### Step 9: Add asymmetric Signature hooks
- Goal: Capture digital signature operations (`Signature.sign`, `Signature.verify`) and key pair generation, completing coverage of Java's core crypto APIs.
- Problem it solves: F-10
- Depends on: Step 7
- Files to create/modify: `hooks/crypto.js`, `core/config.py`, `config/default.yaml`, `docs/EVENT_SCHEMA.md`, `viewer/src/lib/schema.ts`
- Detailed actions:
  1. Add `signature` toggle under `hooks.crypto`.
  2. Hook `java.security.Signature.getInstance(algorithm)` → `crypto.signature_getinstance` with `{algorithm}`.
  3. Hook `Signature.initSign(privateKey)` → `crypto.signature_initsign` with `{algorithm, key_algorithm, key_format}`.
  4. Hook `Signature.initVerify(publicKey/certificate)` → `crypto.signature_initverify` with `{algorithm, key_algorithm}`.
  5. Hook `Signature.sign()` → `crypto.signature_sign` with `{signature_length, signature_hex}` (hex preview, truncated by `max_logged_bytes`).
  6. Hook `Signature.verify(sigBytes)` → `crypto.signature_verify` with `{returned, signature_length}`.
  7. Hook `java.security.KeyPairGenerator.getInstance(algorithm)` → `crypto.keypairgen_getinstance` with `{algorithm}`.
  8. Hook `KeyPairGenerator.initialize(keysize, ...)` → `crypto.keypairgen_init` with `{algorithm, key_size}`.
  9. Update schema docs and viewer.
- Design notes: Private key material is never logged. Only algorithm, format, and operation metadata.
- Libraries/tools: none
- Edge cases to handle: Multiple `Signature.update()` calls before `sign()`; log only the final `sign()` to avoid flooding. Certificate-based `initVerify` — extract subject DN if available.
- Tests to add or update: Mock tests for each hook. Fixture events for viewer.
- Verification: `.venv/bin/pytest -q` passes; `frida-suite list-hooks` shows signature hooks.
- Done when: `crypto.signature_*` and `crypto.keypairgen_*` events are emitted.
- Rollback: `git revert`.
- Effort: 2 hours

---

### Step 10: Add BoringSSL AEAD native hooks
- Goal: Intercept modern authenticated encryption (`EVP_AEAD_CTX_seal/open`) used by Android's TLS stack, which bypasses the existing `EVP_Encrypt*/Decrypt*` hooks entirely.
- Problem it solves: F-11
- Depends on: Step 1
- Files to create/modify: `hooks/crypto_native.js`, `core/config.py`, `config/default.yaml`, `docs/EVENT_SCHEMA.md`, `viewer/src/lib/schema.ts`
- Detailed actions:
  1. Add `native_aead` toggle under `hooks.crypto`.
  2. In `crypto_native.js`, after existing `EVP_Encrypt/Decrypt` hooks, search for `EVP_AEAD_CTX_seal` and `EVP_AEAD_CTX_open` exports in `libcrypto.so` / `libssl.so`.
  3. Hook `EVP_AEAD_CTX_seal(ctx, out, out_len, max_out_len, nonce, nonce_len, in, in_len, ad, ad_len)`:
     - `onEnter`: Save `nonce` (hex), `in_len`, `ad_len`.
     - `onLeave`: Read `out_len` for sealed output length.
     - Emit `crypto.native_aead_seal` with `{function: "EVP_AEAD_CTX_seal", nonce_hex, plaintext_len, ad_len, ciphertext_len, library}`.
  4. Hook `EVP_AEAD_CTX_open` similarly → `crypto.native_aead_open`.
  5. Also add `EVP_EncryptInit_ex` and `EVP_DecryptInit_ex` hooks to capture cipher algorithm and IV at init time (currently only `Update` is hooked).
  6. Update schema and viewer.
- Design notes: AEAD hooks are more valuable than the existing `EVP_Encrypt/Decrypt` hooks for modern apps. Nonces are logged as hex; plaintext is NOT logged at the native level (too risky for performance and size).
- Libraries/tools: none
- Edge cases to handle: Some devices strip exports from `libcrypto.so`. Use `Module.findExportByName(null, ...)` as fallback to search all loaded modules. Emit `session.note` if symbols not found.
- Tests to add or update: Node mock tests for symbol resolution. Update viewer fixtures.
- Verification: `.venv/bin/pytest -q` passes; test against any HTTPS-using app to verify AEAD events.
- Done when: `crypto.native_aead_seal` events appear when an app makes TLS connections.
- Rollback: `git revert`.
- Effort: 3 hours

---

### Step 11: Add ClassLoader enumeration for packed/dynamic apps
- Goal: Automatically discover classes loaded by custom ClassLoaders (DexClassLoader, InMemoryDexClassLoader) so hooks fire on packed or modular apps.
- Problem it solves: F-12
- Depends on: Step 1
- Files to create/modify: `hooks/crypto.js`, `hooks/antitamper.js`, `core/config.py`, `config/default.yaml`, `docs/EVENT_SCHEMA.md`
- Detailed actions:
  1. Add `classloader_enumeration` toggle under `hooks.crypto` (default: `true`).
  2. Create a shared `hookWithClassLoaders(className, callback)` utility function that:
     a. First tries `Java.use(className)` with the default ClassLoader.
     b. If the class is not found, calls `Java.enumerateClassLoaders()` and tries `Java.ClassFactory.get(loader).use(className)` for each loader.
     c. Emits `session.note` with `{level: "info", code: "classloader_found", message: "Found <class> in custom ClassLoader: <loader>"}` when a non-default loader is used.
  3. Replace direct `Java.use()` calls in `crypto.js` and `antitamper.js` with `hookWithClassLoaders()`.
  4. Document the feature in `docs/EVENT_SCHEMA.md` and `README.md`.
- Design notes: The enumeration runs once at hook installation time, not per-call. Performance cost is a one-time scan. Fallback: if enumeration throws (some ROM builds restrict it), log a `session.note` and proceed with default ClassLoader only.
- Libraries/tools: Frida `Java.enumerateClassLoaders`, `Java.ClassFactory`
- Edge cases to handle: ClassLoaders that throw on `use()` for unrelated classes — wrap each attempt in try/catch. Very large number of ClassLoaders (>100) — cap enumeration with a warning.
- Tests to add or update: Mock test simulating a class found only in a secondary ClassLoader.
- Verification: Test against a packed APK (e.g., a DexProtector sample) if available; otherwise mark UNVERIFIED.
- Done when: `hookWithClassLoaders` function exists and is used by all major hooks.
- Rollback: `git revert`.
- Effort: 2.5 hours

---

### Step 12: Add modern root/emulator indicators
- Goal: Detect KernelSU, APatch, Zygisk, and modern hypervisor properties alongside existing su/Magisk checks.
- Problem it solves: F-29
- Depends on: none
- Files to create/modify: `hooks/antitamper.js`, `docs/EVENT_SCHEMA.md`
- Detailed actions:
  1. Add to root file path list: `/data/adb/ksu/`, `/data/adb/ap/`, `/data/adb/modules/zygisksu/`, KernelSU manager package (`me.weishu.kernelsu`).
  2. Add to exec command patterns: `ksud`, `apd` (APatch daemon).
  3. Add emulator property checks for `ro.boot.qemu`, `ro.kernel.qemu`, `ro.hardware.chipname` patterns indicating Cloud/CI emulators.
  4. Update `docs/EVENT_SCHEMA.md` with new technique values.
- Design notes: These are detection observations, not bypasses. Adding newer root mechanisms shows the tool stays current with the Android security landscape.
- Libraries/tools: none
- Edge cases to handle: False positives from path names that coincidentally match (unlikely but possible).
- Tests to add or update: Update Node mock tests to include new patterns.
- Verification: `.venv/bin/pytest -q` passes; test on a KernelSU-rooted device if available, otherwise UNVERIFIED.
- Done when: New root paths and exec patterns are in the hook and documented.
- Rollback: `git revert`.
- Effort: 1 hour

---

### Step 13: Configurable stack trace collection and in-script batching
- Goal: Add a config toggle for stack traces (major performance win) and batch events in-script before `send()` to prevent IPC saturation.
- Problem it solves: F-14, F-16
- Depends on: Step 1
- Files to create/modify: `hooks/crypto.js`, `hooks/antitamper.js`, `config/default.yaml`, `core/config.py`, `docs/EVENT_SCHEMA.md`
- Detailed actions:
  1. **Stack trace toggle**: Add `limits.capture_stack_traces: true` to config and default.yaml. In hooks, wrap `getStackTrace()` calls in `if (CONFIG.limits.capture_stack_traces) { ... }`. When false, omit `stack_trace` from events entirely.
  2. **Event batching**: In each hook script, create a shared `eventBatch = []` array and a `flushBatch()` function. Each hook pushes events to `eventBatch` instead of calling `send()` directly. `flushBatch()` sends the array when: (a) `eventBatch.length >= 100`, or (b) a `setTimeout(flushBatch, 50)` timer fires. Use a single timer, reset on each push.
  3. On the Python side (`core/session.py`), handle batch messages: if the received payload is an array, iterate and log each event individually.
  4. Update `core/config.py` to validate the new `capture_stack_traces` boolean.
  5. Document both features.
- Design notes: Stack traces are the single largest performance cost in hooks (Java reflection + string formatting per call). Making them optional lets users choose speed vs. detail. Batching reduces Frida IPC overhead by 10-100x for chatty hooks.
- Libraries/tools: none
- Edge cases to handle: Ensure `flushBatch()` fires on script unload (Frida `Script.dispose` callback). Handle the case where the Python side receives both single events and arrays.
- Tests to add or update: Test config validation for `capture_stack_traces`. Test Python batch message handling.
- Verification: `.venv/bin/pytest -q` passes; run against a crypto-heavy app with `capture_stack_traces: false` and observe reduced event processing time.
- Done when: Stack traces are optional; events arrive in batches.
- Rollback: `git revert`.
- Effort: 2 hours

---

### Step 14: Lazy native module hooking via dlopen watch
- Goal: Hook native crypto libraries that are loaded dynamically after script initialization, fixing premature "native crypto absent" notifications.
- Problem it solves: F-28
- Depends on: Step 10 (AEAD hooks)
- Files to create/modify: `hooks/crypto_native.js`
- Detailed actions:
  1. After the initial synchronous check for `libcrypto.so` / `libssl.so`, install a `Module.load` or `Interceptor.attach` on `dlopen` / `android_dlopen_ext` to watch for late-loading crypto libraries.
  2. When a matching library is loaded, run the hook installation logic (EVP_Encrypt*, EVP_AEAD_CTX_*) against the newly loaded module.
  3. Remove the premature `session.note` for `native_crypto_absent` and instead emit it only after a configurable delay (e.g., 5 seconds after session start) if no native crypto module has been loaded.
  4. Emit `session.note` with `{level: "info", code: "native_crypto_loaded", message: "Native crypto library loaded dynamically: <name>"}` when a late load is detected.
- Design notes: `Interceptor.attach` on `dlopen` is the standard Frida pattern for watching late library loads. This is more reliable than `Module.load` which may not be available in all Frida versions.
- Libraries/tools: Frida `Interceptor`, `Module`
- Edge cases to handle: Multiple calls to `dlopen` with the same library (deduplicate). Libraries loaded before `Java.perform` completes (race with the initial check).
- Tests to add or update: Mock test simulating a late `dlopen` trigger.
- Verification: `.venv/bin/pytest -q` passes; test against an app that loads BoringSSL lazily.
- Done when: Native crypto hooks fire even when libraries are loaded after script init.
- Rollback: `git revert`.
- Effort: 1.5 hours

---

### Step 15: Viewer — O(1) event lookup and stack trace search
- Goal: Eliminate O(N) scans on every event selection/keypress by building an ID→index Map, and add stack trace text to the search filter.
- Problem it solves: F-17, F-30
- Depends on: none
- Files to create/modify: `viewer/src/state/session-reducer.ts`, `viewer/src/features/timeline/Timeline.tsx`, `viewer/src/lib/filter.ts`, `viewer/tests/unit/filter.test.ts`
- Detailed actions:
  1. **ID→index Map**: In `session-reducer.ts` `LOAD_SESSION`, build `eventIndex: Map<number, number>` mapping `event.id` to its array index. Store it in state. In `Timeline.tsx`, replace `sessionEvents.find(e => e.id === selectedId)` with `sessionEvents[eventIndex.get(selectedId)]` (O(1)).
  2. Similarly build `filteredIndex: Map<number, number>` after filtering and replace `filteredEvents.findIndex(...)` with a Map lookup.
  3. **Stack trace search**: In `filter.ts` `filterEvents()`, extend the text search to also check each string in `event.stack_trace` array (join and search, or iterate).
  4. Add a test case that searches for a method name that only appears in a stack trace.
- Design notes: Maps are rebuilt only when events or filters change, not on every keypress. The overhead is O(N) construction once, then O(1) per lookup.
- Libraries/tools: none
- Edge cases to handle: Empty `stack_trace` arrays. `selectedId` not in `filteredIndex` (event was filtered out — clear selection).
- Tests to add or update: Filter test for stack trace text match. Performance test that O(1) lookup works on 50k events.
- Verification: `cd viewer && npm run test -- --run` passes; manual check that arrow-key navigation through 50k events is smooth.
- Done when: No `.find()` or `.findIndex()` calls on the full events array in Timeline.tsx.
- Rollback: `git revert`.
- Effort: 1.5 hours

---

### Step 16: Viewer — Copy as Base64 and format options
- Goal: Add "Copy as Base64" and "Copy as UTF-8" actions alongside the existing "Copy as Hex" in the detail pane.
- Problem it solves: F-31
- Depends on: none
- Files to create/modify: `viewer/src/components/HexView.tsx`, `viewer/src/components/CopyButton.tsx`, `viewer/tests/unit/detail.test.tsx`
- Detailed actions:
  1. In `HexView.tsx`, add a row of copy buttons below the hex dump: "Copy Hex", "Copy Base64", "Copy UTF-8".
  2. For Base64: convert the hex string to a `Uint8Array`, then use `btoa(String.fromCharCode(...bytes))`.
  3. For UTF-8: use `new TextDecoder().decode(Uint8Array)`.
  4. Each button uses `CopyButton` with the appropriate transformed text.
  5. Add `aria-label` to each button describing the copy format.
- Design notes: Pentesters frequently need to paste key material into CyberChef, Python scripts, or curl commands in different formats. This saves manual conversion.
- Libraries/tools: none (browser APIs only)
- Edge cases to handle: Invalid hex (after cleaning). Very long hex strings — limit copy to `max_logged_bytes` equivalent. UTF-8 decoding of non-text bytes (show replacement characters).
- Tests to add or update: Test that Copy Base64 produces correct output for a known hex string.
- Verification: `cd viewer && npm run test -- --run tests/unit/detail.test.tsx` passes.
- Done when: Three copy buttons appear in the hex view.
- Rollback: `git revert`.
- Effort: 1 hour

---

### Step 17: Viewer — Fix accessibility issues
- Goal: Fix the focus trap, table role, and scrollable container accessibility issues.
- Problem it solves: F-24
- Depends on: none
- Files to create/modify: `viewer/src/features/timeline/Timeline.tsx`, `viewer/src/features/overview/Overview.tsx`, `viewer/src/components/ErrorBanner.tsx`, `viewer/src/components/StackTrace.tsx`
- Detailed actions:
  1. **Focus trap** (`Timeline.tsx#L205-L216`): When the mobile detail overlay is open, trap focus within it using a `focusTrap` utility (manual implementation: on Tab at the last element, move to the first; on Shift+Tab at the first, move to the last). Close on backdrop click.
  2. **Table rows** (`Overview.tsx#L246, L305`): Remove `role="button"` from `<tr>`. Instead, add a visually hidden `<button>` inside the first `<td>` that triggers the filter action, keeping table semantics intact.
  3. **Scrollable containers** (`ErrorBanner.tsx#L54`, `StackTrace.tsx#L85`): Add `tabIndex={0}` and `role="region"` with `aria-label` to scrollable overflow containers.
  4. **StackTrace.tsx#L35-L49**: Add `aria-controls` referencing the expanded content ID.
- Design notes: These are WCAG 2.2 AA compliance fixes. The table role fix is particularly important — `role="button"` on `<tr>` completely breaks table navigation in screen readers.
- Libraries/tools: none
- Edge cases to handle: Focus trap should work with dynamic content inside the modal.
- Tests to add or update: E2E axe test should continue to pass with 0 violations. Add a unit test for focus trap behavior.
- Verification: `cd viewer && npm run test -- --run` passes; re-run axe e2e if Playwright is available.
- Done when: `role="button"` removed from all `<tr>` elements; focus trap implemented.
- Rollback: `git revert`.
- Effort: 1.5 hours

---

### Step 18: Viewer — Fix CSP, DropZone validation, and selected event desync
- Goal: Fix three small viewer bugs in one pass.
- Problem it solves: F-32 (remaining), F-06 (selected event desync from viewer audit)
- Depends on: none
- Files to create/modify: `viewer/src/components/DropZone.tsx`, `viewer/src/state/session-reducer.ts`
- Detailed actions:
  1. **DropZone file validation** (`DropZone.tsx#L50-L54`): Before calling `onFileSelect`, check that the file name ends with `.jsonl` or `.ndjson` or `.txt`. If not, show an inline error message. When multiple files are dropped, show a message "Please drop a single file".
  2. **Selected event desync** (`session-reducer.ts#L84-L91`): In `SET_FILTER`, after computing new filters, check if `state.selectedEventId` is still present in the filtered results. If not, clear it to `null`. This requires the filtered event set to be computed in the reducer or the check deferred.
  3. Add test cases for each fix.
- Design notes: The desync fix requires either moving `filterEvents` into the reducer or passing the current events to the reducer. The simpler approach is to clear `selectedEventId` on any filter change and let the user re-select.
- Libraries/tools: none
- Edge cases to handle: File with `.JSONL` (case-insensitive check). Filter that matches zero events should clear selection.
- Tests to add or update: DropZone test for rejected file types. Reducer test for selection clearing on filter change.
- Verification: `cd viewer && npm run test -- --run` passes.
- Done when: Dropping a `.png` shows an error; changing filters doesn't leave a phantom selection.
- Rollback: `git revert`.
- Effort: 1 hour

---

### Step 19: OWASP MASVS mapping in reports
- Goal: Map each hook finding to OWASP MASVS controls and MITRE Mobile ATT&CK techniques, adding immediate professional credibility to reports.
- Problem it solves: F-13
- Depends on: Steps 7-10 (new hooks exist)
- Files to create/modify: `report/generator.py`, `report/templates/session_report.md.j2`, `core/config.py`, `docs/EVENT_SCHEMA.md`
- Detailed actions:
  1. Create a `report/masvs_mapping.py` module with a dictionary mapping hook names to MASVS controls and ATT&CK techniques:
     - `crypto.cipher_*` → MASVS-CRYPTO-1 (Use of proven cryptographic primitives), MASVS-CRYPTO-2 (Proper key management)
     - `crypto.kdf_*` → MASVS-CRYPTO-1 (iteration count assessment)
     - `crypto.keystore_*` → MASVS-CRYPTO-2 (key storage)
     - `crypto.signature_*` → MASVS-CRYPTO-1
     - `tamper.root_check` → MASVS-RESILIENCE-1 (Anti-tampering), T1407 (Download New Code at Runtime)
     - `tamper.debugger_check` → MASVS-RESILIENCE-2 (Anti-debugging), T1407
     - `tamper.ssl_pinning` → MASVS-NETWORK-1 (Certificate pinning), T1557 (Adversary-in-the-Middle)
  2. In `report/generator.py`, after computing stats, enrich each finding with its MASVS/ATT&CK references.
  3. Update the Jinja2 template to render a "Security Framework Alignment" section showing which MASVS controls and ATT&CK techniques were observed, with counts and severity notes (e.g., "PBKDF2 with <10,000 iterations" → warning).
  4. Update `docs/EVENT_SCHEMA.md` to reference the mapping.
- Design notes: The mapping is static and maintained in Python, not embedded in the hooks. This keeps the hooks focused on observation and the report focused on interpretation.
- Libraries/tools: none (mapping is a Python dict)
- Edge cases to handle: Unknown hooks get no mapping (generic section). Empty sessions get no framework section.
- Tests to add or update: Test that the mapping dict covers all known hooks. Test report output includes MASVS references.
- Verification: `.venv/bin/pytest tests/test_report.py -q` passes; `frida-suite report docs/examples/session-example.jsonl` includes the framework section.
- Done when: Generated reports include MASVS and ATT&CK references for each finding category.
- Rollback: `git revert`.
- Effort: 2.5 hours

---

### Step 20: Deduplicate CLI commands and single version source
- Goal: Reduce code duplication and establish a single source of truth for the tool version.
- Problem it solves: F-18, F-19, F-20
- Depends on: none
- Files to create/modify: `cli/main.py`, `core/session.py`, `core/__init__.py` (or `__version__.py`)
- Detailed actions:
  1. **Version**: Create `core/__version__.py` with `__version__ = "0.2.0"` (bumped for the improvement release). Import it in `core/session.py`, `cli/main.py`, and `pyproject.toml` (`dynamic = ["version"]` with `[tool.setuptools.dynamic] version = {attr = "core.__version__.__version__"}`).
  2. **CLI dedup**: Extract common logic from `attach_cmd` and `spawn_cmd` into a shared `_run_session(mode, package, config_path, output, device, auth_flag)` function. Each command becomes a thin wrapper that calls `_run_session` with the appropriate mode.
  3. Remove all hardcoded `"0.1.0"` strings.
- Design notes: `__version__.py` pattern is standard Python. Dynamic version in `pyproject.toml` avoids maintaining version in two places.
- Libraries/tools: none
- Edge cases to handle: Ensure `frida-suite --version` shows the correct version.
- Tests to add or update: Test `--version` output. Test that `_run_session` works for both modes.
- Verification: `.venv/bin/pytest -q` passes; `frida-suite --version` shows `0.2.0`.
- Done when: `grep -rn "0.1.0" core/ cli/` finds nothing.
- Rollback: `git revert`.
- Effort: 1 hour

---

### Step 21: Replace silent exception swallowing with logging
- Goal: Replace all bare `except Exception: pass` patterns with diagnostic logging so failures are observable without crashing.
- Problem it solves: F-20
- Depends on: none
- Files to create/modify: `core/hook_loader.py`, `core/session.py`, `core/framework_detect.py`
- Detailed actions:
  1. Add `import logging` and `logger = logging.getLogger(__name__)` to each module.
  2. Replace each `except Exception: pass` with `except Exception: logger.debug("...", exc_info=True)` with a descriptive message (e.g., "Failed to load Java bridge code", "Failed to enumerate applications").
  3. In `core/session.py` teardown, use `logger.warning` for cleanup failures that might indicate a real problem (script unload, session detach).
  4. Configure logging in `cli/main.py` with `logging.basicConfig(level=logging.WARNING)` by default, with a `--verbose` flag that sets `DEBUG`.
- Design notes: `logging` is stdlib and zero-cost when not configured. Debug messages are invisible by default but available with `--verbose`.
- Libraries/tools: `logging` (stdlib)
- Edge cases to handle: Don't log at WARNING for expected failures (e.g., RPC module not available on Frida 17).
- Tests to add or update: Test that `--verbose` flag enables debug output.
- Verification: `.venv/bin/pytest -q` passes; `frida-suite --verbose attach com.example.test` shows debug messages.
- Done when: `grep -n "except.*pass" core/` finds zero bare passes.
- Rollback: `git revert`.
- Effort: 1.5 hours

---

### Step 22: Add functional E2E Playwright tests
- Goal: Add real user flow tests (load file, search, filter, select event, copy, close session) to complement the existing axe-only e2e suite.
- Problem it solves: F-22
- Depends on: Steps 15-18 (viewer fixes)
- Files to create/modify: `viewer/tests/e2e/flows.spec.ts`
- Detailed actions:
  1. Create `flows.spec.ts` with these tests:
     - **Load and triage**: Load `small.jsonl` via `setInputFiles` → verify Overview shows correct event counts → click an algorithm → verify Timeline is filtered → verify count label matches.
     - **Keyboard navigation**: Focus Timeline → press `j` to move down → press `Enter` to open detail → verify detail pane shows event data → press `Escape` to close → verify focus returns to the row.
     - **Search**: Type a class name in search → verify filtered count updates → clear search → verify full count restores.
     - **Copy**: Open an event with hex data → click "Copy Hex" → verify clipboard content (use `page.evaluate(() => navigator.clipboard.readText())`).
     - **Close session**: Click "Close session" → verify Load screen appears.
     - **Sample session**: Click "Load sample session" → verify Overview loads.
  2. Use `webServer` from existing `playwright.config.ts`.
  3. Keep tests fast — use `small.jsonl` (41 events), not `large.jsonl`.
- Design notes: These tests exercise the complete user journey. Combined with the existing axe tests, they provide both accessibility and functional coverage.
- Libraries/tools: `@playwright/test` (already installed)
- Edge cases to handle: Clipboard API may not be available in headless Chromium — skip the clipboard test with `test.skip()` if needed.
- Tests to add or update: 6 new e2e tests.
- Verification: `cd viewer && npx playwright test` passes (requires pre-built `dist/`).
- Done when: All 6 flow tests pass in Chromium.
- Rollback: `git revert`.
- Effort: 2.5 hours

---

### Step 23: Buffered disk writes in logger
- Goal: Reduce disk I/O overhead by buffering JSONL writes and flushing periodically instead of per-event.
- Problem it solves: F-15
- Depends on: Step 5 (thread safety)
- Files to create/modify: `core/logger.py`, `tests/test_logger.py`
- Detailed actions:
  1. Replace per-line `self._file.flush()` with a write buffer: accumulate lines in a `list` and flush when: (a) buffer exceeds 50 lines, or (b) 200ms have elapsed since last flush, or (c) `close()` is called.
  2. Use a `threading.Timer` for the periodic flush, cancelled on `close()`.
  3. Keep the existing immediate flush for `session.start` and `session.end` events (these are critical lifecycle markers).
  4. Update tests to verify that events are flushed on close even if the buffer threshold isn't reached.
- Design notes: 50-line / 200ms buffer provides a good balance between write efficiency and data freshness. Session markers are always flushed immediately to prevent data loss.
- Libraries/tools: `threading.Timer` (stdlib)
- Edge cases to handle: Crash before flush — data since last flush is lost. This is acceptable because the session is already recording; loss of a few events is preferable to per-event disk blocking.
- Tests to add or update: Test that buffered events appear in the file after `close()`. Test that `session.end` is flushed immediately.
- Verification: `.venv/bin/pytest tests/test_logger.py -q` passes.
- Done when: `grep -n "self._file.flush()" core/logger.py` appears only in the immediate-flush path.
- Rollback: `git revert`.
- Effort: 1.5 hours

---

### Step 24: Demo recording and README update
- Goal: Create a terminal recording showing the full workflow (attach → capture → report → viewer) and update the README with the new hooks and MASVS mapping.
- Problem it solves: F-13 (CV value), recruiter "90-second test"
- Depends on: Steps 7-13, 19 (new hooks and MASVS mapping exist)
- Files to create/modify: `README.md`, `docs/LAB_SETUP.md`, `docs/demo.gif` (or `docs/demo.cast`)
- Detailed actions:
  1. Record a terminal session using `asciinema rec docs/demo.cast` (or `terminalizer` for GIF) showing:
     a. `frida-suite list-hooks` (shows all hooks including new Keystore, KDF, Signature)
     b. `frida-suite attach com.android.insecurebankv2` (live capture with events scrolling)
     c. Ctrl+C to stop
     d. `frida-suite report sessions/<file>.jsonl` (shows Markdown report with MASVS mapping)
     e. Opening the viewer in the browser with the sample session
  2. Update `README.md`:
     - Add a "Demo" section at the top with the recording embed
     - Update the hook list to include all new hooks (Keystore, KDF, Signature, AEAD, ClassLoader)
     - Add a "Security Framework Alignment" section mentioning OWASP MASVS and MITRE ATT&CK
     - Update install instructions to reflect the new version
  3. Update `docs/LAB_SETUP.md` with any new lab setup notes for testing the new hooks.
- Design notes: asciinema recordings are small (text-based) and can be embedded in README or linked. A GIF is more universally visible but larger.
- Libraries/tools: `asciinema` (or `terminalizer`)
- Edge cases to handle: Recording should use sanitized/lab data only. Trim the recording to under 60 seconds.
- Tests to add or update: none (documentation only)
- Verification: The README renders correctly on GitHub; the demo link works; following the README from scratch installs and runs the tool.
- Done when: README has a working demo embed and updated hook list.
- Rollback: `git revert`.
- Effort: 2 hours

---

### Step 25: Update improve-plan.md, EVENT_SCHEMA.md, and STATE.md
- Goal: Final consistency pass — ensure all documentation reflects the implemented improvements.
- Problem it solves: Documentation drift
- Depends on: All previous steps
- Files to create/modify: `docs/EVENT_SCHEMA.md`, `.agent/STATE.md`, `improve-plan.md`
- Detailed actions:
  1. Review `docs/EVENT_SCHEMA.md` to confirm all new hooks (Keystore, KDF, Signature, AEAD, ClassLoader notes) are documented with their argument schemas.
  2. Update `.agent/STATE.md` with the new state: list all improvements done, update version, update test counts.
  3. Mark each step in `improve-plan.md` as complete.
  4. Run full test suites and record results.
  5. Commit with `docs: update project state after improvements`.
- Design notes: This is a documentation-only step to ensure the project is ready for a fresh session or handoff.
- Libraries/tools: none
- Edge cases to handle: none
- Tests to add or update: none
- Verification: `.venv/bin/pytest -q` and `cd viewer && npm run lint && npm run typecheck && npm run test -- --run && npm run build` both pass.
- Done when: All documentation is consistent; test suites pass; working tree is clean.
- Rollback: N/A
- Effort: 1 hour

---

## 7. Risks and Mitigations

| Risk | Likelihood | Impact | Mitigation |
|------|-----------|--------|------------|
| New hooks crash target apps on untested Android versions/ROMs | Medium | High | Wrap every hook in try/catch with original method fallback; test on AVD first; document UNVERIFIED targets |
| BoringSSL AEAD symbols stripped or renamed on OEM builds | Medium | Medium | Use `Module.findExportByName(null, ...)` as fallback; emit `session.note` if not found |
| ClassLoader enumeration throws on restricted ROMs | Low | Medium | Catch and fall back to default ClassLoader with a warning |
| Event batching causes data loss on abrupt termination | Low | Low | Flush buffer on `Script.dispose`; session markers are always immediate |
| OWASP MASVS mapping becomes outdated | Low | Low | Version-pin the MASVS version referenced; mapping is a simple dict to update |
| Scope creep from "Later" items (session comparison, iOS, bypass) | Medium | Medium | Strict adherence to the plan; "Later" items require a new plan |
| Test count regression from new hooks without matching test updates | Medium | Medium | Each step includes specific test requirements; CI catches regressions |

---

## 8. Open Questions / UNVERIFIED items

1. **KernelSU/APatch testing**: No KernelSU or APatch device available for verification. Root indicator additions are based on documented paths — mark as UNVERIFIED until tested.
2. **BoringSSL AEAD symbol availability**: `EVP_AEAD_CTX_seal` export presence on Android 11 AVD (x86) is UNVERIFIED. Need to run `readelf -s` on the AVD's `libcrypto.so` to confirm.
3. **ClassLoader enumeration on packed apps**: No packed APK available for testing. The `hookWithClassLoaders` utility is based on documented Frida API — mark UNVERIFIED until tested against a real packed app.
4. **Cipher.update deduplication** (I-26, deferred to Later): High-frequency streaming crypto calls may still generate excessive events even with batching. A proper solution (merge consecutive `update` calls into a single event at `doFinal` time) is complex and deferred.
5. **asciinema installation**: UNVERIFIED whether `asciinema` is installed on the Kali machine. Fallback: `script` + manual editing, or a simple screen recording.
6. **Viewer context splitting** (I-27, deferred to Later): The single-context re-render issue is real but not blocking UX at current scale. If 100k+ event sessions become common, this needs revisiting.
