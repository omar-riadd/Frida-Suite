# Backend Plan Change Requests (from ui-plan.md)

These come from the conflict check in `ui-plan.md` §5. All requests below have been approved and applied directly into `plan.md`.

## Summary

| ID | Title | Priority | Apply in | Backend effort | Fixes | Status |
|---|---|---|---|---|---|---|
| PCR-001 | `schema_version` on every event | Must | T-004 | 0.1 h | C-01 | Accepted (applied in plan.md) |
| PCR-002 | `docs/EVENT_SCHEMA.md`: hook names + args | Must | T-005 (create), then T-006, T-008, T-009, T-010 (extend) | 1.5 h total | C-01, C-13 | Accepted (applied in plan.md) |
| PCR-003 | `session.start` / `session.end` events | Must | T-004, T-004a | 0.75 h | C-02, C-15 | Accepted (applied in plan.md) |
| PCR-004 | `session.suppressed` marker | Should | T-004 (limits are enforced there) | 0.25 h | C-04 | Accepted (applied in plan.md) |
| PCR-005 | `truncated[]` field list | Should | T-004 | 0.5 h | C-05 | Accepted (applied in plan.md) |
| PCR-006 | Timestamp format + optional fields | Should | T-004 (doc line in §2) | 0.25 h | C-06 | Accepted (applied in plan.md) |
| PCR-007 | Record the viewer as post-MVP Phase 5 | Nice | T-001 (doc edit to plan.md) | 0.1 h | C-10 | Accepted (applied in plan.md) |
| PCR-008 | CI job for `viewer/` | Should | U-013 (UI side; edits the workflow file from backend week 1) | 0 h backend | C-09 | Accepted (applied in plan.md) |
| PCR-009 | Shared golden example session + expected summary | Should | T-011 | 0.5 h | C-12 | Accepted (applied in plan.md) |
| PCR-010 | `session.note` event for tool-side notices | Nice | T-004a, T-008, T-009 | 0.25 h | C-16 | Accepted (applied in plan.md) |

Total backend effort if all are accepted: **about 4.2 h**, of which about 1.85 h lands in week 1 (T-004/T-004a). Week 1 is already planned at 9-11 h, so see the risk in `ui-plan.md` §9.

## Details

### PCR-001: `schema_version` on every event
- **Backend section:** plan.md §2 data model, T-004
- **Change:** `Logger.log_event` adds an integer `schema_version` (start at `1`) to every event. Bump it only on breaking changes to field names or types.
- **Reason:** the viewer must detect logs written in an older or newer format and warn instead of misrendering. It goes on every event (not only the first) so a file whose first line is damaged can still be read.
- **Affected tasks:** T-004; T-011 may ignore it.
- **If rejected:** the viewer assumes version 1.

### PCR-002: `docs/EVENT_SCHEMA.md`
- **Backend section:** plan.md §2 data model; T-005, T-006, T-008, T-009, T-010
- **Change:** create `docs/EVENT_SCHEMA.md` in T-005 from the skeleton in **Appendix A**. Each hook task adds or adjusts its rows when it lands, just as T-003 already says for the hook list in `default.yaml`. Hex is lowercase with no separators. Lengths are in bytes.
- **Reason:**
  - Today `args` is `{ "...": "..." }` and the hook list ends in `...`.
  - T-005 logs `getInstance` but has no hook name for it. Its Goal also mentions `update`, which its actions never hook.
  - T-010's static network-security-config check (jadx, Python) may never reach the JSONL (C-13).
  - The viewer's "algorithms seen" and "tamper checks" panels, and T-011's report, need the same known keys.
- **Affected tasks:** T-005, T-006, T-008, T-009, T-010, T-011
- **If rejected:** the viewer shows a generic key/value view for args, and its algorithm and tamper panels only pick up keys that happen to match Appendix A.

### PCR-003: `session.start` / `session.end`
- **Backend section:** T-004, T-004a
- **Change:**
  - The first event is `hook: "session.start"` with `args`:
    - `package`, `device_id`
    - `mode`: `attach` | `spawn`
    - `framework`: `dalvik` | `flutter` | `react_native` | `xamarin` | `unknown`
    - `tool_version`, `frida_version`
    - `limits`: {`max_events_per_hook`, `max_logged_bytes`}
    - `log_raw_keys`: bool
    - `enabled_hooks`: string[] of config keys, for example `crypto.cipher`
  - On every clean exit, including the Ctrl+C path from T-004 step 5, the last event is `hook: "session.end"` with `args`:
    - `reason`: `normal` | `interrupted` | `target_exited`
    - `events_written`: count of non-`session.*` events written to the file
- **Reason:**
  - T-004a says framework info goes "into the first log event as metadata" but gives it no shape.
  - The viewer's header and framework warning need fixed fields.
  - `limits` lets the viewer say "truncated at 512 bytes" (the wireframe needs the number; C-15) and "capped at 500".
  - `log_raw_keys` and `enabled_hooks` let it explain *why* data is missing (key not logged, hook disabled) instead of looking like "nothing happened".
  - `events_written` lets it detect a damaged or cut file.
- **Affected tasks:** T-004, T-004a, T-004b (the final summary can reuse `events_written`), T-011
- **If rejected:**
  - Package and time come from the file name `<package>_<YYYYMMDD-HHMMSS>.jsonl`.
  - Framework shows as "unknown".
  - No truncation or cap numbers are shown.
  - No interrupted-session warning is shown, because the viewer cannot tell an old-format file from an interrupted one.

### PCR-004: `session.suppressed` marker
- **Backend section:** T-003 (defines the limit), T-004 (enforces it)
- **Change:** the marker written when `max_events_per_hook` is hit is `hook: "session.suppressed"` with `args` {`target_hook`, `limit`}.
- **Reason:** the viewer shows "crypto.digest_digest: 500+ (capped)". Without a fixed shape it cannot tell the marker from a real event, and its counts would look exact when they are not.
- **Affected tasks:** T-003, T-004, T-011
- **If rejected:** counts are shown as exact, with a generic footnote that hooks may be capped by `max_events_per_hook`.

### PCR-005: `truncated[]` field list
- **Backend section:** T-004 (`max_logged_bytes`)
- **Change:** when the logger cuts a value, it adds a top-level `truncated` list of the cut field paths, for example `["args.input_hex"]`.
- **Reason:** without it the viewer cannot mark a hex value as partial, and a user might copy a truncated key as if it were complete.
- **Affected tasks:** T-004
- **If rejected:** every hex value of exactly `max_logged_bytes × 2` characters is marked "possibly truncated" (needs PCR-003 `limits`), otherwise a generic note is shown.

### PCR-006: Timestamp format + optional fields
- **Backend section:** plan.md §2 data model
- **Change:**
  - `timestamp` is ISO 8601 **UTC with offset**, millisecond precision (for example `2026-11-02T10:15:03.123+00:00`).
  - Required fields: `timestamp`, `session_id`, `hook`.
  - Optional: `class`, `method`, `args` (default `{}`), `result_summary`, `stack_trace`, `truncated`.
- **Reason:** the viewer sorts and shows times, and must know which fields can be absent (for example a static finding has no stack trace).
- **Affected tasks:** T-004, T-010
- **If rejected:** the viewer parses any `Date.parse`-able timestamp and treats every non-required field as optional anyway.

### PCR-007: Record the viewer as post-MVP Phase 5
- **Backend section:** plan.md §1 Later list, §5 Roadmap
- **Change:** move "A small web UI to browse session logs" from Later to a post-MVP Phase 5 (weeks 6-7) that points to `ui-plan.md`. The GUI stays out of the 5-week MVP.
- **Reason:** keeps both plans consistent.
- **Affected tasks:** none (docs only)
- **If rejected:** the two plans disagree on paper only.

### PCR-008: CI job for `viewer/`
- **Backend section:** plan.md §3 CI/CD. Note: plan.md names no task for creating the CI workflow; it appears only in the week 1 milestones.
- **Change:** add a second GitHub Actions job for `viewer/` (`npm ci`, lint, typecheck, unit tests, build). U-013 does this in the same workflow file.
- **Reason:** the plan's CI only runs pytest and ruff.
- **Affected tasks:** none in the backend (the work is in U-013).
- **If rejected:** the viewer is only checked locally.

### PCR-009: Shared golden example session + expected summary
- **Backend section:** T-011
- **Change:**
  - T-011 already needs "a fixture file in tests". Store it at `docs/examples/session-example.jsonl` instead (synthetic, no real data), covering every hook in Appendix A plus `session.*` markers.
  - Next to it, add `docs/examples/expected-summary.json`: counts per category, counts per hook, distinct algorithms, tamper checks, capped hooks.
  - `tests/test_report.py` asserts the report generator's numbers equal this file.
  - The viewer's unit tests (U-006) assert the same.
- **Reason:** stats are computed twice, in Python (report) and TypeScript (viewer). A shared golden file turns "they might disagree" (C-12) into an automated contract test on both sides.
- **Affected tasks:** T-011. Also add a `.gitignore` exception: `!docs/examples/*.jsonl`, because T-001 ignores `*.jsonl`.
- **If rejected:** U-013 compares the viewer and the report by hand on one real session.

### PCR-010: `session.note` event for tool-side notices
- **Backend section:** T-004a, T-008, T-009
- **Change:** tool-side notices that are not app behaviour are logged as `hook: "session.note"` with `args` {`level`: `info` | `warning`, `code`, `message`}. Examples:
  - T-004a framework warning (`code: "non_dalvik_framework"`)
  - T-008 "native crypto not detected" (`code: "native_crypto_absent"`)
  - T-009 field-read hook limitation (`code: "hook_unsupported"`)
- **Reason:** T-008 step 3 and T-009's "document it as a known limitation" otherwise either go nowhere or get mixed in with real `crypto.*`/`tamper.*` events. The viewer lists notes in a "Tool notes" panel (C-16).
- **Affected tasks:** T-004a, T-008, T-009, T-011 (optional "Notes" section in the report)
- **If rejected:** those notices appear only on the console.

## Appendix A: proposed `docs/EVENT_SCHEMA.md` skeleton

`?` = optional. All `*_hex` values are subject to `max_logged_bytes` and PCR-005.

| Hook | Written by | `args` |
|---|---|---|
| `session.start` | T-004/T-004a | see PCR-003 |
| `session.end` | T-004 | `reason`, `events_written` |
| `session.suppressed` | T-004 | `target_hook`, `limit` |
| `session.note` | T-004a/T-008/T-009 | `level`, `code`, `message` |
| `crypto.cipher_getinstance` | T-005 | `transformation` |
| `crypto.cipher_init` | T-005 | `transformation?`, `opmode` (`ENCRYPT`/`DECRYPT`/`WRAP`/`UNWRAP`), `key_algorithm?`, `key_hex?`, `iv_hex?` |
| `crypto.cipher_update` | T-005 (only if `update` is hooked; see PCR-002 reason) | `input_len`, `output_len`, `input_hex?`, `output_hex?` |
| `crypto.cipher_dofinal` | T-005 | `transformation?`, `input_len`, `output_len`, `input_hex?`, `output_hex?` |
| `crypto.mac_getinstance` | T-006 | `algorithm` |
| `crypto.mac_init` | T-006 | `algorithm?`, `key_hex?` |
| `crypto.mac_dofinal` | T-006 | `algorithm?`, `input_len`, `output_hex` |
| `crypto.digest_getinstance` | T-006 | `algorithm` |
| `crypto.digest_digest` | T-006 | `algorithm?`, `input_len`, `input_hex?`, `output_hex` |
| `crypto.keygen_getinstance` | T-006 | `algorithm` |
| `crypto.keygen_generatekey` | T-006 | `algorithm`, `key_size`, `key_hex?` (only when `security.log_raw_keys: true`) |
| `crypto.native_evp_update` | T-008 (stretch) | `function`, `library`, `len`, `data_hex?` |
| `tamper.root_check` | T-009 | `technique` (`file_exists`/`exec`/`build_tags`), `path?`, `command?`, `returned?` |
| `tamper.debugger_check` | T-009 | `technique` (`is_debugger_connected`/`ptrace`), `returned?` |
| `tamper.emulator_check` | T-009 | `field` (`FINGERPRINT`/`MODEL`/`PRODUCT`/...) |
| `tamper.ssl_pinning` | T-010 | `mechanism` (`custom_trustmanager`/`okhttp_certificatepinner`/`network_security_config`), `hostname?`, `source` (`runtime`/`static`) |

Category = the part of `hook` before the first `.` (`session`, `crypto`, `tamper`). The algorithm for the "algorithms seen" panel comes from `transformation`, else `algorithm`.
