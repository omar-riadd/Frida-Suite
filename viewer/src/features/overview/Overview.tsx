import React, { useMemo } from 'react';
import { Badge } from '../../components/Badge';
import { EmptyState } from '../../components/EmptyState';
import { Icon } from '../../components/Icon';
import { Panel } from '../../components/Panel';
import { StatCard } from '../../components/StatCard';
import { useSessionStore } from '../../state/session-context';

export const Overview: React.FC = () => {
  const { state, setTab, setFilter, clearFilters } = useSessionStore();
  const session = state.session;

  const algoCounts = useMemo(() => {
    if (!session) return new Map<string, number>();
    const map = new Map<string, number>();
    for (const event of session.events) {
      if (event.args && typeof event.args === 'object') {
        const args = event.args as Record<string, unknown>;
        const algo = args.transformation || args.algorithm;
        if (typeof algo === 'string' && algo.trim().length > 0) {
          map.set(algo.trim(), (map.get(algo.trim()) ?? 0) + 1);
        }
      }
    }
    return map;
  }, [session]);

  if (!session) {
    return null;
  }

  const { meta, stats, errors } = session;
  const isFrameworkNonDalvik =
    meta.framework !== 'dalvik' && meta.framework !== 'unknown';

  const handleSelectCategory = (cat: string) => {
    setFilter({ categories: [cat], hooks: [], text: '' });
    setTab('timeline');
  };

  const handleSelectTotal = () => {
    clearFilters();
    setTab('timeline');
  };

  const handleSelectAlgo = (algo: string) => {
    setFilter({ text: algo, categories: ['crypto'], hooks: [] });
    setTab('timeline');
  };

  const handleSelectTamperCheck = (hook: string) => {
    setFilter({ hooks: [hook], categories: ['tamper'], text: '' });
    setTab('timeline');
  };

  return (
    <div
      id="tabpanel-overview"
      role="tabpanel"
      aria-labelledby="tab-overview"
      className="flex flex-col gap-6"
    >
      {/* Integrity & Runtime Warnings */}
      <div className="flex flex-col gap-3">
        {isFrameworkNonDalvik && (
          <Panel variant="warning" className="flex items-start gap-3">
            <Icon name="warning" size={18} className="text-[var(--color-tamper)] shrink-0 mt-0.5" />
            <div>
              <h3 className="text-sm font-semibold text-[var(--color-tamper)]">
                Non-Dalvik Runtime Framework
              </h3>
              <p className="text-xs text-[var(--color-text)] mt-1">
                Target framework is detected as <strong>{meta.framework}</strong>. Java-based ART
                hooks will not fire on this runtime.
              </p>
            </div>
          </Panel>
        )}

        {meta.interrupted && (
          <Panel variant="warning" className="flex items-start gap-3">
            <Icon name="warning" size={18} className="text-[var(--color-tamper)] shrink-0 mt-0.5" />
            <div>
              <h3 className="text-sm font-semibold text-[var(--color-tamper)]">
                Interrupted Session
              </h3>
              <p className="text-xs text-[var(--color-text)] mt-1">
                The session was stopped before complete exit (
                {meta.end_reason ?? 'session.end missing'}). Some events may be absent.
              </p>
            </div>
          </Panel>
        )}

        {meta.damaged && (
          <Panel variant="warning" className="flex items-start gap-3">
            <Icon name="warning" size={18} className="text-[var(--color-danger)] shrink-0 mt-0.5" />
            <div>
              <h3 className="text-sm font-semibold text-[var(--color-danger)]">
                Damaged Log Integrity
              </h3>
              <p className="text-xs text-[var(--color-text)] mt-1">
                Recorded events ({stats.total_events}) do not match the expected count declared in
                session.end ({meta.events_written}).
              </p>
            </div>
          </Panel>
        )}

        {meta.multipleSessions && (
          <Panel variant="warning" className="flex items-start gap-3">
            <Icon name="warning" size={18} className="text-[var(--color-tamper)] shrink-0 mt-0.5" />
            <div>
              <h3 className="text-sm font-semibold text-[var(--color-tamper)]">
                Multiple Session IDs Detected
              </h3>
              <p className="text-xs text-[var(--color-text)] mt-1">
                Events in this log originate from more than one instrumented session.
              </p>
            </div>
          </Panel>
        )}

        {errors.length > 0 && (
          <Panel variant="default" className="flex items-start gap-3 border-[var(--color-tamper)]">
            <Icon name="warning" size={18} className="text-[var(--color-tamper)] shrink-0 mt-0.5" />
            <div>
              <h3 className="text-sm font-semibold text-[var(--color-tamper)]">
                Malformed Lines Skipped
              </h3>
              <p className="text-xs text-[var(--color-text-muted)] mt-1">
                {errors.length} malformed lines were encountered and skipped during parsing.
              </p>
            </div>
          </Panel>
        )}
      </div>

      {/* Empty State when no events occurred */}
      {stats.total_events === 0 ? (
        <div className="flex flex-col gap-6">
          <Panel variant="default" className="p-8">
            <EmptyState
              variant="no-events"
              title="No events recorded"
              description="This session completed with zero non-lifecycle events."
            />
          </Panel>

          {stats.tool_notes.length > 0 && (
            <Panel variant="default" className="flex flex-col gap-3">
              <h3 className="text-sm font-semibold text-[var(--color-text)] border-b border-[var(--color-border)] pb-2 flex items-center justify-between">
                <span>Tool Notices & Runtime Notes</span>
                <span className="text-xs font-mono text-[var(--color-text-muted)]">
                  {stats.tool_notes.length} notes
                </span>
              </h3>
              <div className="flex flex-col gap-2.5">
                {stats.tool_notes.map((note, idx) => (
                  <div
                    key={idx}
                    className="p-2.5 rounded bg-[var(--color-surface-2)] border border-[var(--color-border)] flex items-start gap-2.5"
                  >
                    <Badge
                      variant={
                        note.level === 'warning'
                          ? 'warning'
                          : note.level === 'error'
                            ? 'danger'
                            : 'other'
                      }
                      className="text-[10px] uppercase"
                    >
                      {note.level}
                    </Badge>
                    <div className="flex flex-col gap-0.5">
                      <span className="font-mono text-xs font-semibold text-[var(--color-text)]">
                        {note.code}
                      </span>
                      <p className="text-xs text-[var(--color-text-muted)] leading-relaxed">
                        {note.message}
                      </p>
                    </div>
                  </div>
                ))}
              </div>
            </Panel>
          )}
        </div>
      ) : (
        <>
          {/* Stat Cards */}
          <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
            <StatCard
              title="Crypto Calls"
              value={stats.counts_by_category.crypto ?? 0}
              badgeVariant="crypto"
              subtitle="Ciphers, MACs, Digests, KeyGens"
              onClick={() => handleSelectCategory('crypto')}
            />
            <StatCard
              title="Tamper Checks"
              value={stats.counts_by_category.tamper ?? 0}
              badgeVariant="tamper"
              subtitle="Root, Debugger, Emulator, Pinning"
              onClick={() => handleSelectCategory('tamper')}
            />
            <StatCard
              title="Total Events"
              value={stats.total_events}
              subtitle="Click to browse in timeline"
              onClick={handleSelectTotal}
            />
          </div>

          {/* Tables Section: Cryptographic Algorithms & Anti-Tamper Checks */}
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
            {/* Algorithms Table */}
            <Panel variant="default" className="flex flex-col gap-3">
              <div className="flex items-center justify-between border-b border-[var(--color-border)] pb-2">
                <h3 className="text-sm font-semibold text-[var(--color-text)] flex items-center gap-2">
                  <Badge variant="crypto">CRYPTO</Badge>
                  Algorithms Observed ({stats.distinct_algorithms.length})
                </h3>
              </div>

              {stats.distinct_algorithms.length === 0 ? (
                <p className="text-xs text-[var(--color-text-muted)] py-4 text-center">
                  No cryptographic algorithms observed.
                </p>
              ) : (
                <div className="overflow-x-auto">
                  <table className="w-full text-xs text-left border-collapse">
                    <thead>
                      <tr className="border-b border-[var(--color-border)] text-[var(--color-text-muted)]">
                        <th className="py-2 px-2 font-mono">Algorithm / Transformation</th>
                        <th className="py-2 px-2 text-right font-mono">Calls</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-[var(--color-border)] font-mono">
                      {stats.distinct_algorithms.map((algo) => {
                        const count = algoCounts.get(algo) ?? 0;
                        return (
                          // Plain table row (keeps row/cell semantics for screen readers); the
                          // keyboard/AT control is the real <button> in the first cell. The row
                          // click is a mouse convenience only.
                          <tr
                            key={algo}
                            onClick={() => handleSelectAlgo(algo)}
                            className="cursor-pointer hover:bg-[var(--color-surface-2)] focus-within:bg-[var(--color-surface-2)] transition-colors duration-120 group"
                          >
                            <td className="py-2 px-2 text-[var(--color-text)] truncate max-w-[260px] group-hover:text-[var(--color-crypto)]">
                              <button
                                type="button"
                                aria-label={`Filter timeline by algorithm ${algo}`}
                                title={`Filter timeline for ${algo}`}
                                onClick={(e) => {
                                  e.stopPropagation();
                                  handleSelectAlgo(algo);
                                }}
                                className="w-full text-left truncate font-mono cursor-pointer rounded-sm focus:outline-none focus-visible:ring-1 focus-visible:ring-[var(--color-focus)]"
                              >
                                {algo}
                              </button>
                            </td>
                            <td className="py-2 px-2 text-right text-[var(--color-text-muted)]">
                              {count}
                            </td>
                          </tr>
                        );
                      })}
                    </tbody>
                  </table>
                </div>
              )}
            </Panel>

            {/* Anti-Tamper Checks Table */}
            <Panel variant="default" className="flex flex-col gap-3">
              <div className="flex items-center justify-between border-b border-[var(--color-border)] pb-2">
                <h3 className="text-sm font-semibold text-[var(--color-text)] flex items-center gap-2">
                  <Badge variant="tamper">TAMPER</Badge>
                  Defenses & Checks Observed ({stats.tamper_checks.length})
                </h3>
              </div>

              {stats.tamper_checks.length === 0 ? (
                <p className="text-xs text-[var(--color-text-muted)] py-4 text-center">
                  No anti-tamper or RASP checks observed.
                </p>
              ) : (
                <div className="overflow-x-auto">
                  <table className="w-full text-xs text-left border-collapse">
                    <thead>
                      <tr className="border-b border-[var(--color-border)] text-[var(--color-text-muted)]">
                        <th className="py-2 px-2 font-mono">Check</th>
                        <th className="py-2 px-2 font-mono">Technique / Mechanism</th>
                        <th className="py-2 px-2 text-right font-mono">Calls</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-[var(--color-border)] font-mono">
                      {stats.tamper_checks.map((item, idx) => {
                        const shortHook = item.hook.replace(/^tamper\./, '');
                        const detail =
                          item.technique || item.mechanism || item.field || item.type || 'check';
                        return (
                          <tr
                            key={`${item.hook}-${idx}`}
                            onClick={() => handleSelectTamperCheck(item.hook)}
                            className="cursor-pointer hover:bg-[var(--color-surface-2)] focus-within:bg-[var(--color-surface-2)] transition-colors duration-120 group"
                          >
                            <td className="py-2 px-2 text-[var(--color-text)] truncate max-w-[140px] group-hover:text-[var(--color-tamper)]">
                              <button
                                type="button"
                                aria-label={`Filter timeline by check ${shortHook} (${detail})`}
                                title={`Filter timeline for ${item.hook}`}
                                onClick={(e) => {
                                  e.stopPropagation();
                                  handleSelectTamperCheck(item.hook);
                                }}
                                className="w-full text-left truncate font-mono cursor-pointer rounded-sm focus:outline-none focus-visible:ring-1 focus-visible:ring-[var(--color-focus)]"
                              >
                                {shortHook}
                              </button>
                            </td>
                            <td className="py-2 px-2 text-[var(--color-text-muted)] truncate max-w-[180px]">
                              {detail}
                            </td>
                            <td className="py-2 px-2 text-right text-[var(--color-text-muted)]">
                              {item.count}
                            </td>
                          </tr>
                        );
                      })}
                    </tbody>
                  </table>
                </div>
              )}
            </Panel>
          </div>

          {/* Capped Hooks Notice */}
          {stats.capped_hooks.length > 0 && (
            <Panel variant="warning" className="flex flex-col gap-2">
              <h3 className="text-sm font-semibold text-[var(--color-tamper)] flex items-center gap-2">
                <Icon name="warning" size={16} /> Capped Hooks (Limit Reached)
              </h3>
              <p className="text-xs text-[var(--color-text)]">
                The following hooks exceeded the configured logging limit and were suppressed to
                prevent log flooding. Hook counts reflect the cap:
              </p>
              <div className="flex flex-wrap gap-2 mt-1">
                {stats.capped_hooks.map((c) => (
                  <span
                    key={c.hook}
                    className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded bg-[var(--color-surface)] border border-[var(--color-border)] text-xs font-mono"
                  >
                    <span className="text-[var(--color-text)]">{c.hook}</span>
                    <Badge variant="warning">{c.limit}+</Badge>
                  </span>
                ))}
              </div>
            </Panel>
          )}

          {/* Session Configuration & Tool Notes */}
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
            {/* Session Configuration */}
            <Panel variant="default" className="flex flex-col gap-3">
              <h3 className="text-sm font-semibold text-[var(--color-text)] border-b border-[var(--color-border)] pb-2">
                Session Configuration
              </h3>
              <dl className="grid grid-cols-2 gap-y-2 gap-x-4 text-xs font-mono">
                <dt className="text-[var(--color-text-muted)]">Target Package:</dt>
                <dd className="text-[var(--color-text)] truncate" title={meta.package}>
                  {meta.package}
                </dd>

                <dt className="text-[var(--color-text-muted)]">Target Device:</dt>
                <dd className="text-[var(--color-text)] truncate" title={meta.device_id}>
                  {meta.device_id}
                </dd>

                <dt className="text-[var(--color-text-muted)]">Attach Mode:</dt>
                <dd className="text-[var(--color-text)]">{meta.mode}</dd>

                <dt className="text-[var(--color-text-muted)]">Framework:</dt>
                <dd className="text-[var(--color-text)]">{meta.framework}</dd>

                <dt className="text-[var(--color-text-muted)]">Tool / Frida Version:</dt>
                <dd className="text-[var(--color-text)]">
                  {meta.tool_version} / {meta.frida_version}
                </dd>

                <dt className="text-[var(--color-text-muted)]">Raw Key Material:</dt>
                <dd className="text-[var(--color-text)]">
                  {meta.log_raw_keys ? 'Logged' : 'Masked (log_raw_keys: false)'}
                </dd>

                {meta.limits && (
                  <>
                    <dt className="text-[var(--color-text-muted)]">Hook Limit / Max Bytes:</dt>
                    <dd className="text-[var(--color-text)]">
                      {meta.limits.max_events_per_hook} / {meta.limits.max_logged_bytes}B
                    </dd>
                  </>
                )}

                <dt className="text-[var(--color-text-muted)]">Disabled Hooks:</dt>
                <dd className="text-[var(--color-text)] col-span-2">
                  {meta.disabled_hooks.length > 0 ? (
                    <span className="text-[var(--color-tamper)]">
                      {meta.disabled_hooks.join(', ')}
                    </span>
                  ) : (
                    <span className="text-[var(--color-text-muted)]">
                      None (all default hooks enabled)
                    </span>
                  )}
                </dd>
              </dl>
            </Panel>

            {/* Tool Notes Panel */}
            <Panel variant="default" className="flex flex-col gap-3">
              <h3 className="text-sm font-semibold text-[var(--color-text)] border-b border-[var(--color-border)] pb-2 flex items-center justify-between">
                <span>Tool Notices & Runtime Notes</span>
                <span className="text-xs font-mono text-[var(--color-text-muted)]">
                  {stats.tool_notes.length} notes
                </span>
              </h3>

              {stats.tool_notes.length === 0 ? (
                <p className="text-xs text-[var(--color-text-muted)] py-4 text-center">
                  No runtime notices or limitations recorded.
                </p>
              ) : (
                <div
                  role="region"
                  aria-label="Tool notices"
                  tabIndex={0}
                  className="flex flex-col gap-2.5 max-h-56 overflow-y-auto pr-1 focus:outline-none focus-visible:ring-1 focus-visible:ring-[var(--color-focus)]"
                >
                  {stats.tool_notes.map((note, idx) => (
                    <div
                      key={idx}
                      className="p-2.5 rounded bg-[var(--color-surface-2)] border border-[var(--color-border)] flex items-start gap-2.5"
                    >
                      <Badge
                        variant={
                          note.level === 'warning'
                            ? 'warning'
                            : note.level === 'error'
                              ? 'danger'
                              : 'other'
                        }
                        className="text-[10px] uppercase"
                      >
                        {note.level}
                      </Badge>
                      <div className="flex flex-col gap-0.5">
                        <span className="font-mono text-xs font-semibold text-[var(--color-text)]">
                          {note.code}
                        </span>
                        <p className="text-xs text-[var(--color-text-muted)] leading-relaxed">
                          {note.message}
                        </p>
                      </div>
                    </div>
                  ))}
                </div>
              )}
            </Panel>
          </div>
        </>
      )}
    </div>
  );
};
