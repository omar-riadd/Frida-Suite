"""hooks/crypto_native.js under the fake runtime, modelling the Frida 17 Module API.

Frida 17 has no static Module.findExportByName(); exports resolve through the Module
instance. The previous test mocked the static API, which hid that the hooks never
installed on a real device.
"""

from hookrt import make_config, run_hook

RUNTIME = r"""{
  Process: {
    _modules: [
      { name: "libc.so", findExportByName: () => null },
      { name: "libcrypto.so", findExportByName: (s) => ({ addr: "0x10:" + s, toString() { return this.addr; } }) },
      // Same implementation re-exported under another name: must be hooked once.
      { name: "libssl.so", findExportByName: (s) => (s === "EVP_AEAD_CTX_seal" ? { addr: "0x10:" + s, toString() { return this.addr; } } : null) },
    ],
    _observer: null,
    enumerateModules() { return this._modules; },
    attachModuleObserver(cb) { this._observer = cb; },
  },
}"""

PRELUDE = r"""
const mem = (bytes) => ({ isNull: () => false, readByteArray: (n) => new Uint8Array(bytes.slice(0, n)).buffer,
                         readPointer: () => ({ toUInt32: () => bytes.length }) });
const n = (v) => ({ toUInt32: () => v, toInt32: () => v });
const byFn = (name) => rt.attached.find((a) => String(a.ptr).endsWith(name)).callbacks;
"""


def _run(body, cfg=None, runtime=RUNTIME):
    return run_hook("crypto_native.js", cfg or make_config(crypto={"native": True}), PRELUDE + body, runtime)


def test_hooks_resolve_via_module_instance_and_dedupe_addresses():
    out = _run(r"""
      rt.load(SOURCE);
      result = { attached: rt.attached.map((a) => String(a.ptr)), notes: rt.sent.map((e) => e.args.code) };
    """)
    assert sorted(out["attached"]) == sorted([
        "0x10:EVP_EncryptUpdate", "0x10:EVP_DecryptUpdate", "0x10:EVP_AEAD_CTX_seal", "0x10:EVP_AEAD_CTX_open",
    ])
    assert out["notes"] == ["native_crypto_hooked"]


def test_evp_update_reports_input_bytes():
    out = _run(r"""
      rt.load(SOURCE);
      byFn("EVP_EncryptUpdate").onEnter([null, null, null, mem([0xde, 0xad, 0xbe, 0xef]), n(4)]);
      result = rt.sent.find((e) => e.hook === "crypto.native_evp_update");
    """)
    assert out["class"] == "libcrypto.so"
    assert out["args"] == {"function": "EVP_EncryptUpdate", "library": "libcrypto.so", "len": 4, "data_hex": "deadbeef"}


def test_aead_seal_reports_nonce_input_and_output():
    out = _run(r"""
      rt.load(SOURCE);
      const cb = byFn("EVP_AEAD_CTX_seal");
      const ctx = {};
      const outBuf = mem([0xc1, 0xc2, 0xc3, 0x7a, 0x7b]);
      cb.onEnter.call(ctx, [null, outBuf, outBuf, n(64), mem(new Array(12).fill(1)), n(12), mem([0x68, 0x69, 0x21]), n(3), null, n(5)]);
      cb.onLeave.call(ctx, n(1));
      result = rt.sent.find((e) => e.hook === "crypto.native_aead").args;
    """)
    assert out["direction"] == "seal"
    assert out["nonce_hex"] == "01" * 12
    assert out["data_hex"] == "686921"
    assert out["ad_len"] == 5
    assert out["ok"] is True
    assert out["output_len"] == 5
    assert out["output_hex"] == "c1c2c37a7b"


def test_late_loaded_library_is_hooked_by_module_observer():
    runtime = r"""{
      Process: {
        _observer: null,
        enumerateModules() { return [{ name: "libc.so", findExportByName: () => null }]; },
        attachModuleObserver(cb) { this._observer = cb; },
      },
    }"""
    out = _run(r"""
      rt.load(SOURCE);
      const before = rt.attached.length;
      rt.context.Process._observer.onAdded({ name: "libappcrypto.so", findExportByName: (s) => ({ toString: () => "0x99:" + s }) });
      result = { before, after: rt.attached.length, notes: rt.sent.map((e) => [e.args.code, e.args.message]) };
    """, runtime=runtime)
    assert out["before"] == 0
    assert out["after"] == 4
    assert out["notes"][0][0] == "native_crypto_absent"
    assert "will hook them if a library loads later" in out["notes"][0][1]
    assert out["notes"][1][0] == "native_crypto_hooked"
    assert "libappcrypto.so" in out["notes"][1][1]


def test_disabled_native_toggle_installs_nothing():
    out = _run("rt.load(SOURCE); result = { attached: rt.attached.length, sent: rt.sent.length };",
               make_config(crypto={"native": False}))
    assert out == {"attached": 0, "sent": 0}
