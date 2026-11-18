"""Native libc root-check hooks in hooks/antitamper.js, run under the fake Frida runtime."""

from hookrt import make_config, run_hook

# Fake libc exports + a pointer type exposing what the hook reads.
RUNTIME = r"""{
  Process: {
    _tid: 1,
    getModuleByName(name) { return { name, findExportByName: (sym) => ({ sym }) }; },
    getCurrentThreadId() { return this._tid; },
  },
}"""

SCENARIO = r"""
rt.load(SOURCE);
const byName = {};
for (const a of rt.attached) byName[a.ptr.sym] = a.callbacks;
const cstr = (s) => ({ isNull: () => false, readCString: () => s });
const ret = (v) => ({ toInt32: () => v, isNull: () => v === 0 });
function call(sym, path, rv, tid) {
  rt.context.Process._tid = tid || 1;
  const ctx = { context: {} };
  byName[sym].onEnter.call(ctx, [cstr(path), cstr(path)]);
  return ctx;
}
function leave(sym, ctx, rv, tid) {
  rt.context.Process._tid = tid || 1;
  byName[sym].onLeave.call(ctx, ret(rv));
}
"""


def _run(body):
    cfg = make_config(antitamper={"root": True, "root_exec": False, "debugger": False,
                                  "emulator": False, "ssl_pinning": False})
    return run_hook("antitamper.js", cfg, SCENARIO + body, RUNTIME)


def test_root_paths_match_binaries_and_modern_root_managers():
    out = _run(r"""
      const paths = ["/system/xbin/su", "/sbin/magisk", "/data/adb/ksud", "/data/adb/ap/bin/apd",
                     "/data/adb/modules/zygisk_lsposed", "/sdcard/subtitles/movie.srt", "/system/bin/sh",
                     "/data/data/com.app/files/super.txt"];
      for (const p of paths) leave("access", call("access", p), 0);
      result = rt.sent.filter((e) => e.hook === "tamper.root_check").map((e) => e.args.path);
    """)
    assert out == ["/system/xbin/su", "/sbin/magisk", "/data/adb/ksud", "/data/adb/ap/bin/apd",
                   "/data/adb/modules/zygisk_lsposed"]


def test_concurrent_checks_on_other_threads_are_not_dropped():
    """The old global `reporting` flag silenced every thread while one was sending."""
    out = _run(r"""
      const ctxA = call("access", "/system/xbin/su", 0, 1);
      const ctxB = call("stat", "/system/bin/su", 0, 2);
      // Thread 1 is mid-report when thread 2 leaves its own check.
      const realSend = rt.context.send;
      rt.context.send = (msg) => { leave("stat", ctxB, 0, 2); realSend(msg); };
      leave("access", ctxA, 0, 1);
      rt.context.send = realSend;
      result = rt.sent.filter((e) => e.hook === "tamper.root_check").map((e) => [e.method, e.args.returned]);
    """)
    assert sorted(out) == [["access", True], ["stat", True]]


def test_reentrant_check_on_same_thread_is_suppressed():
    out = _run(r"""
      const outer = call("access", "/system/xbin/su", 0, 1);
      const realSend = rt.context.send;
      rt.context.send = (msg) => {
        // Sending opens a file on the same thread: must not recurse into another report.
        leave("open", call("open", "/system/xbin/su", 3, 1), 3, 1);
        realSend(msg);
      };
      leave("access", outer, 0, 1);
      rt.context.send = realSend;
      result = rt.sent.filter((e) => e.hook === "tamper.root_check").length;
    """)
    assert out == 1
