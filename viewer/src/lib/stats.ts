import { category } from './schema';
import type { ParsedEvent } from './parse';

export interface SessionLimits {
  max_events_per_hook: number;
  max_logged_bytes: number;
}

export interface SessionMeta {
  package: string;
  device_id: string;
  mode: string;
  framework: string;
  tool_version: string;
  frida_version: string;
  limits?: SessionLimits;
  log_raw_keys?: boolean;
  enabled_hooks?: string[];
  disabled_hooks: string[];
  start_time?: string;
  end_time?: string;
  end_reason?: string;
  events_written?: number;
  interrupted: boolean;
  damaged: boolean;
  multipleSessions: boolean;
}

export interface TamperCheckStat {
  hook: string;
  technique?: string;
  field?: string;
  mechanism?: string;
  type?: string;
  count: number;
}

export interface CappedHookStat {
  hook: string;
  limit: number;
}

export interface ToolNoteStat {
  level: 'info' | 'warning' | 'error';
  code: string;
  message: string;
}

export interface SessionStats {
  total_events: number;
  counts_by_category: Record<string, number>;
  counts_by_hook: Record<string, number>;
  crypto_hooks: Record<string, number>;
  distinct_algorithms: string[];
  tamper_checks: TamperCheckStat[];
  capped_hooks: CappedHookStat[];
  capped_hooks_names: Set<string>;
  tool_notes: ToolNoteStat[];
}

export const KNOWN_DEFAULT_HOOKS = [
  'cipher',
  'mac',
  'digest',
  'keygen',
  'native_crypto',
  'root_check',
  'debugger_check',
  'emulator_check',
  'ssl_pinning',
] as const;

/**
 * Extracts session metadata and health flags from events and filename.
 */
export function extractSessionMeta(
  fileName: string,
  events: ParsedEvent[],
): SessionMeta {
  let pkg = 'unknown';
  let deviceId = 'unknown';
  let mode = 'unknown';
  let framework = 'unknown';
  let toolVersion = 'unknown';
  let fridaVersion = 'unknown';
  let limits: SessionLimits | undefined;
  let logRawKeys: boolean | undefined;
  let enabledHooks: string[] | undefined;
  let startTime: string | undefined;
  let endTime: string | undefined;
  let endReason: string | undefined;
  let eventsWritten: number | undefined;

  let hasSessionStart = false;
  let hasSessionEnd = false;

  // Infer package from filename pattern <package>_<YYYYMMDD-HHMMSS>.jsonl
  const fileMatch = fileName.match(/^([a-zA-Z0-9._]+)_\d{8}-\d{6}\.jsonl$/);
  if (fileMatch) {
    pkg = fileMatch[1];
  }

  const sessionIds = new Set<string>();

  for (const event of events) {
    if (event.session_id) {
      sessionIds.add(event.session_id);
    }

    if (event.hook === 'session.start') {
      hasSessionStart = true;
      startTime = event.timestamp;
      const args = (event.args ?? {}) as Record<string, unknown>;
      if (typeof args.package === 'string') pkg = args.package;
      if (typeof args.device_id === 'string') deviceId = args.device_id;
      if (typeof args.mode === 'string') mode = args.mode;
      if (typeof args.framework === 'string') framework = args.framework;
      if (typeof args.tool_version === 'string') toolVersion = args.tool_version;
      if (typeof args.frida_version === 'string') fridaVersion = args.frida_version;
      if (typeof args.log_raw_keys === 'boolean') logRawKeys = args.log_raw_keys;
      if (Array.isArray(args.enabled_hooks)) {
        enabledHooks = args.enabled_hooks.filter((h): h is string => typeof h === 'string');
      }
      if (typeof args.limits === 'object' && args.limits !== null) {
        const lim = args.limits as Record<string, unknown>;
        if (typeof lim.max_events_per_hook === 'number' && typeof lim.max_logged_bytes === 'number') {
          limits = {
            max_events_per_hook: lim.max_events_per_hook,
            max_logged_bytes: lim.max_logged_bytes,
          };
        }
      }
    } else if (event.hook === 'session.end') {
      hasSessionEnd = true;
      endTime = event.timestamp;
      const args = (event.args ?? {}) as Record<string, unknown>;
      if (typeof args.reason === 'string') endReason = args.reason;
      if (typeof args.events_written === 'number') eventsWritten = args.events_written;
    }
  }

  const nonSessionCount = events.filter((e) => !e.hook.startsWith('session.')).length;

  // Interrupted flag: end reason is interrupted OR start exists without end
  const interrupted = hasSessionStart
    ? endReason === 'interrupted' || !hasSessionEnd
    : false;

  // Damaged flag: events_written exists and disagrees with count of non-session events
  const damaged = eventsWritten !== undefined ? eventsWritten !== nonSessionCount : false;

  const multipleSessions = sessionIds.size > 1;

  const disabled_hooks = enabledHooks
    ? KNOWN_DEFAULT_HOOKS.filter((h) => !enabledHooks?.includes(h))
    : [];

  return {
    package: pkg,
    device_id: deviceId,
    mode,
    framework,
    tool_version: toolVersion,
    frida_version: fridaVersion,
    limits,
    log_raw_keys: logRawKeys,
    enabled_hooks: enabledHooks,
    disabled_hooks,
    start_time: startTime,
    end_time: endTime,
    end_reason: endReason,
    events_written: eventsWritten,
    interrupted,
    damaged,
    multipleSessions,
  };
}

/**
 * Pure function deriving statistical metrics from parsed event records.
 * Matches backend report generator calculations directly.
 */
export function deriveStats(events: ParsedEvent[]): SessionStats {
  const nonSessionEvents = events.filter((e) => !e.hook.startsWith('session.'));
  const total_events = nonSessionEvents.length;

  const counts_by_category: Record<string, number> = {};
  const counts_by_hook: Record<string, number> = {};
  const crypto_hooks: Record<string, number> = {};

  const distinctAlgosSet = new Set<string>();
  const tamperCountsMap = new Map<string, { hook: string; key: string; val: string; count: number }>();
  const capped_hooks: CappedHookStat[] = [];
  const capped_hooks_names = new Set<string>();
  const tool_notes: ToolNoteStat[] = [];

  for (const event of events) {
    const hook = event.hook;
    const args = (event.args ?? {}) as Record<string, unknown>;

    if (hook.startsWith('session.')) {
      if (hook === 'session.suppressed') {
        const target = typeof args.target_hook === 'string' ? args.target_hook : '';
        const limit = typeof args.limit === 'number' ? args.limit : 0;
        if (target) {
          capped_hooks.push({ hook: target, limit });
          capped_hooks_names.add(target);
        }
      } else if (hook === 'session.note') {
        const level =
          args.level === 'warning' || args.level === 'error' || args.level === 'info'
            ? args.level
            : 'info';
        const code = typeof args.code === 'string' ? args.code : 'notice';
        const message = typeof args.message === 'string' ? args.message : '';
        tool_notes.push({ level, code, message });
      }
      continue;
    }

    const cat = category(hook);
    counts_by_category[cat] = (counts_by_category[cat] ?? 0) + 1;
    counts_by_hook[hook] = (counts_by_hook[hook] ?? 0) + 1;

    if (cat === 'crypto') {
      crypto_hooks[hook] = (crypto_hooks[hook] ?? 0) + 1;
      const algo = args.transformation || args.algorithm;
      if (typeof algo === 'string' && algo.trim().length > 0) {
        distinctAlgosSet.add(algo.trim());
      }
    } else if (cat === 'tamper') {
      let key = 'type';
      let val = 'check';

      if (hook === 'tamper.root_check' || hook === 'tamper.debugger_check') {
        key = 'technique';
        val = typeof args.technique === 'string' ? args.technique : 'check';
      } else if (hook === 'tamper.emulator_check') {
        key = 'field';
        val = typeof args.field === 'string' ? args.field : 'property';
      } else if (hook === 'tamper.ssl_pinning') {
        key = 'mechanism';
        val = typeof args.mechanism === 'string' ? args.mechanism : 'custom';
      }

      const mapKey = `${hook}:${key}:${val}`;
      const existing = tamperCountsMap.get(mapKey);
      if (existing) {
        existing.count++;
      } else {
        tamperCountsMap.set(mapKey, { hook, key, val, count: 1 });
      }
    }
  }

  const tamper_checks: TamperCheckStat[] = [];
  for (const item of tamperCountsMap.values()) {
    tamper_checks.push({
      hook: item.hook,
      [item.key]: item.val,
      count: item.count,
    } as TamperCheckStat);
  }

  const distinct_algorithms = Array.from(distinctAlgosSet).sort();

  return {
    total_events,
    counts_by_category,
    counts_by_hook,
    crypto_hooks,
    distinct_algorithms,
    tamper_checks,
    capped_hooks,
    capped_hooks_names,
    tool_notes,
  };
}
