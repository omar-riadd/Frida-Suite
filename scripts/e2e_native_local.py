"""End-to-end check of hooks/crypto_native.js on the *real* Frida runtime, no phone needed.

Spawns a local Python process, injects the exact script core.hook_loader builds for a session,
and only afterwards makes that process load OpenSSL's libcrypto and call EVP_EncryptUpdate on
a known plaintext. Passing proves that (1) exports resolve through the Frida 17 Module API and
(2) libraries loaded after injection are hooked through Process.attachModuleObserver.

Usage:  python scripts/e2e_native_local.py      (exit code 0 = pass)
Needs a CPython build that ships libcrypto (python.org Windows builds do; on Linux/macOS pass
the library path as argv[1], e.g. /usr/lib/x86_64-linux-gnu/libcrypto.so.3).
"""

import json
import subprocess
import sys
import tempfile
import textwrap
import time
from pathlib import Path

import frida

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from core.config import Config, LimitsConfig  # noqa: E402
from core.hook_loader import load_hook_script  # noqa: E402

PLAINTEXT = b"frida-suite-e2e!"


def default_libcrypto() -> str:
    for name in ("libcrypto-3-x64.dll", "libcrypto-3.dll", "libcrypto-1_1.dll"):
        candidate = Path(sys.base_prefix) / "DLLs" / name
        if candidate.is_file():
            return str(candidate)
    raise SystemExit("libcrypto not found next to this Python; pass its path as the first argument")


CHILD = textwrap.dedent(
    """
    import ctypes, os, sys, time
    go, lib_path, plaintext = sys.argv[1], sys.argv[2], sys.argv[3].encode()
    while not os.path.exists(go):
        time.sleep(0.05)
    lib = ctypes.CDLL(lib_path)                       # loaded only now, after injection
    lib.EVP_CIPHER_CTX_new.restype = ctypes.c_void_p
    lib.EVP_aes_128_cbc.restype = ctypes.c_void_p
    lib.EVP_EncryptInit_ex.argtypes = [ctypes.c_void_p] * 5
    lib.EVP_EncryptUpdate.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.POINTER(ctypes.c_int), ctypes.c_char_p, ctypes.c_int]
    ctx = lib.EVP_CIPHER_CTX_new()
    key, iv = b"k" * 16, b"i" * 16
    assert lib.EVP_EncryptInit_ex(ctx, lib.EVP_aes_128_cbc(), None, key, iv) == 1
    out, outl = ctypes.create_string_buffer(64), ctypes.c_int(0)
    assert lib.EVP_EncryptUpdate(ctx, out, ctypes.byref(outl), plaintext, len(plaintext)) == 1
    time.sleep(1.0)
    """
)


def main() -> int:
    lib_path = sys.argv[1] if len(sys.argv) > 1 else default_libcrypto()
    config = Config(hooks={"crypto": {"native": True}}, limits=LimitsConfig(max_stack_frames=0))
    source = load_hook_script("crypto_native.js", config)
    messages = []

    with tempfile.TemporaryDirectory() as tmp:
        go_file = Path(tmp) / "go"
        child_py = Path(tmp) / "child.py"
        child_py.write_text(CHILD, encoding="utf-8")
        # A Windows venv python.exe is a launcher that re-spawns the base interpreter, so attaching
        # to its PID would miss the process doing the crypto; run the base interpreter directly.
        interpreter = getattr(sys, "_base_executable", sys.executable)
        child = subprocess.Popen([interpreter, "-I", str(child_py), str(go_file), lib_path, PLAINTEXT.decode()])
        try:
            time.sleep(0.5)
            session = frida.attach(child.pid)
            script = session.create_script(source)
            script.on("message", lambda m, _d: messages.append(m.get("payload", m)))
            script.load()
            go_file.write_text("go")
            child.wait(timeout=20)
            time.sleep(0.2)
        finally:
            if child.poll() is None:
                child.kill()

    notes = [m["args"]["code"] for m in messages if isinstance(m, dict) and m.get("hook") == "session.note"]
    updates = [m for m in messages if isinstance(m, dict) and m.get("hook") == "crypto.native_evp_update"]
    print("notes:", notes)
    print("events:", json.dumps([u["args"] for u in updates], indent=2))

    ok = (
        "native_crypto_hooked" in notes
        and any(u["args"].get("data_hex") == PLAINTEXT.hex() and u["args"].get("len") == len(PLAINTEXT) for u in updates)
    )
    print("PASS" if ok else "FAIL")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
