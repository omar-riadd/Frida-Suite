"""Hook script loader with configuration injection for frida-suite."""

import json
import logging
from pathlib import Path
from typing import List, Optional
from core.config import Config, load_config

log = logging.getLogger(__name__)


class HookLoaderError(Exception):
    """Raised when a hook script file cannot be found or loaded."""
    pass


def get_hooks_dir() -> Path:
    """Return the absolute path to the hooks/ directory."""
    try:
        import hooks
        hooks_dir = Path(hooks.__file__).resolve().parent
        if hooks_dir.is_dir() and (hooks_dir / "crypto.js").is_file():
            return hooks_dir
    except (ImportError, AttributeError):
        pass
    return Path(__file__).resolve().parent.parent / "hooks"


def get_hook_script_path(filename: str) -> Path:
    """Return path to a specific hook file in hooks/."""
    path = get_hooks_dir() / filename
    if not path.is_file():
        raise HookLoaderError(f"Hook script not found: {path}")
    return path


def _get_java_bridge_code() -> str:
    """Load Frida 17+ Java bridge from frida_tools if available."""
    try:
        import frida_tools
        bridge_path = Path(frida_tools.__file__).resolve().parent / "bridges" / "java.js"
        if bridge_path.is_file():
            raw = bridge_path.read_text(encoding="utf-8")
            return (
                "if (typeof Java === 'undefined' && typeof Script !== 'undefined') {\n"
                "  (function () {\n"
                f"    {raw}\n"
                "    Object.defineProperty(globalThis, 'Java', {\n"
                "      enumerable: true,\n"
                "      configurable: true,\n"
                "      value: bridge\n"
                "    });\n"
                "  })();\n"
                "}\n\n"
            )
    except Exception as exc:
        log.warning("Frida Java bridge could not be loaded from frida-tools: %s", exc)
    return ""


COMMON_HELPERS = "_common.js"

# Java crypto toggles served by hooks/crypto.js (crypto.native lives in crypto_native.js).
JAVA_CRYPTO_KEYS = ("cipher", "mac", "digest", "keygen", "kdf", "signature", "keystore", "random")


def _read(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8")
    except Exception as exc:
        raise HookLoaderError(f"Failed to read hook script {path}: {exc}") from exc


def load_hook_script(filename: str, config: Optional[Config] = None) -> str:
    """Build the full source for one hook: CONFIG header, Java bridge, shared helpers, hook body."""
    script_path = get_hook_script_path(filename)
    cfg = config or load_config()

    js_code = _read(script_path)
    common_code = _read(get_hook_script_path(COMMON_HELPERS))

    config_json = json.dumps(cfg.to_dict(), indent=2)
    config_header = f"var CONFIG = {config_json};\n\n"
    bridge_header = _get_java_bridge_code() if "Java." in js_code else ""

    return config_header + bridge_header + common_code + "\n" + js_code


def load_enabled_hook_scripts(config: Optional[Config] = None) -> List[tuple[str, str]]:
    """Determine and load all active hook scripts based on configuration."""
    cfg = config or load_config()
    loaded_scripts: List[tuple[str, str]] = []

    # Check Java crypto hooks: if any Java crypto hook is enabled, load crypto.js
    crypto_hooks = cfg.hooks.get("crypto", {})
    if any(crypto_hooks.get(k, False) for k in JAVA_CRYPTO_KEYS):
        crypto_path = get_hooks_dir() / "crypto.js"
        if crypto_path.is_file():
            source = load_hook_script("crypto.js", cfg)
            loaded_scripts.append(("crypto.js", source))

    # Check native crypto hooks: if crypto.native is enabled, load crypto_native.js
    if crypto_hooks.get("native", False):
        native_path = get_hooks_dir() / "crypto_native.js"
        if native_path.is_file():
            source = load_hook_script("crypto_native.js", cfg)
            loaded_scripts.append(("crypto_native.js", source))

    # Check antitamper hooks: if any antitamper hook is enabled, load antitamper.js
    tamper_hooks = cfg.hooks.get("antitamper", {})
    if any(tamper_hooks.values()):
        tamper_path = get_hooks_dir() / "antitamper.js"
        if tamper_path.is_file():
            source = load_hook_script("antitamper.js", cfg)
            loaded_scripts.append(("antitamper.js", source))

    return loaded_scripts
