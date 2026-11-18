"""Configuration loader and schema validator for frida-suite."""

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional
import yaml


class ConfigError(Exception):
    """Raised when configuration file is invalid or cannot be parsed."""
    pass


HOOK_METADATA: Dict[str, Dict[str, str]] = {
    "crypto": {
        "cipher": "Intercept javax.crypto.Cipher (transformations, keys, IVs, plain/ciphertext)",
        "mac": "Intercept javax.crypto.Mac (HMAC operations, keys, and outputs)",
        "digest": "Intercept java.security.MessageDigest (hashing operations and digests)",
        "keygen": "Intercept javax.crypto.KeyGenerator (key generation parameters)",
        "kdf": "Intercept javax.crypto.SecretKeyFactory (PBKDF2 iterations, salt, key length)",
        "signature": "Intercept java.security.Signature and KeyPairGenerator (sign/verify, key sizes)",
        "keystore": "Intercept java.security.KeyStore and KeyGenParameterSpec (Android Keystore usage)",
        "random": "Intercept java.security.SecureRandom explicit seeding (setSeed, seeded constructors)",
        "native": "Intercept native BoringSSL/OpenSSL EVP_* and EVP_AEAD_* functions",
    },
    "antitamper": {
        "root": "Detect root checks (su binary, file paths, build tags, exec commands)",
        "root_exec": "Detect root-related command execution via Runtime.exec (isolated toggle)",
        "debugger": "Detect debugger checks (Debug.isDebuggerConnected, ptrace)",
        "emulator": "Detect emulator checks (build properties, system fingerprints)",
        "ssl_pinning": "Detect SSL pinning (TrustManager overrides, OkHttp CertificatePinner)",
    },
}


@dataclass
class LimitsConfig:
    max_events_per_hook: int = 500
    max_logged_bytes: int = 512
    # Java stack frames captured per event; 0 disables stack capture (much faster on hot hooks).
    max_stack_frames: int = 32


@dataclass
class SecurityConfig:
    log_raw_keys: bool = False


@dataclass
class Config:
    hooks: Dict[str, Dict[str, bool]] = field(default_factory=dict)
    limits: LimitsConfig = field(default_factory=LimitsConfig)
    security: SecurityConfig = field(default_factory=SecurityConfig)

    def is_hook_enabled(self, category: str, hook_name: str) -> bool:
        """Check if a specific hook in a category is enabled."""
        return self.hooks.get(category, {}).get(hook_name, False)

    def get_enabled_hooks(self) -> List[str]:
        """Return list of enabled hook identifiers in category.hook format."""
        enabled = []
        for category, hook_dict in self.hooks.items():
            for hook_name, is_on in hook_dict.items():
                if is_on:
                    enabled.append(f"{category}.{hook_name}")
        return sorted(enabled)

    def list_hooks(self) -> List[Dict[str, Any]]:
        """Return structured list of all known hooks and their enabled status."""
        hook_list = []
        for category, hook_dict in HOOK_METADATA.items():
            for hook_name, description in hook_dict.items():
                is_on = self.is_hook_enabled(category, hook_name)
                hook_list.append({
                    "name": hook_name,
                    "category": category,
                    "key": f"{category}.{hook_name}",
                    "enabled": is_on,
                    "description": description,
                })
        return hook_list

    def to_dict(self) -> Dict[str, Any]:
        """Export config as a dictionary."""
        return {
            "hooks": self.hooks,
            "limits": {
                "max_events_per_hook": self.limits.max_events_per_hook,
                "max_logged_bytes": self.limits.max_logged_bytes,
                "max_stack_frames": self.limits.max_stack_frames,
            },
            "security": {
                "log_raw_keys": self.security.log_raw_keys,
            },
        }


def get_default_config_path() -> Path:
    """Return default config path relative to repository root."""
    try:
        import config
        cfg_dir = Path(config.__file__).resolve().parent
        candidate = cfg_dir / "default.yaml"
        if candidate.is_file():
            return candidate
    except (ImportError, AttributeError):
        pass
    return Path(__file__).resolve().parent.parent / "config" / "default.yaml"


def validate_config_data(data: Any) -> None:
    """Validate parsed YAML dictionary against the expected schema."""
    if not isinstance(data, dict):
        raise ConfigError("Config root must be a YAML mapping/dictionary.")

    allowed_sections = {"hooks", "limits", "security"}
    unknown_sections = set(data.keys()) - allowed_sections
    if unknown_sections:
        raise ConfigError(f"Unknown section(s) in configuration: {', '.join(sorted(unknown_sections))}")

    # Validate hooks
    if "hooks" in data:
        hooks_data = data["hooks"]
        if not isinstance(hooks_data, dict):
            raise ConfigError("'hooks' section must be a mapping of categories.")

        allowed_categories = set(HOOK_METADATA.keys())
        unknown_categories = set(hooks_data.keys()) - allowed_categories
        if unknown_categories:
            raise ConfigError(f"Unknown hook category: {', '.join(sorted(unknown_categories))}")

        for cat, hooks in hooks_data.items():
            if not isinstance(hooks, dict):
                raise ConfigError(f"Category '{cat}' must be a mapping of hook names to booleans.")
            allowed_hooks = set(HOOK_METADATA[cat].keys())
            unknown_hooks = set(hooks.keys()) - allowed_hooks
            if unknown_hooks:
                raise ConfigError(f"Unknown hook(s) in category '{cat}': {', '.join(sorted(unknown_hooks))}")
            for h_name, h_val in hooks.items():
                if not isinstance(h_val, bool):
                    raise ConfigError(f"Value for hook '{cat}.{h_name}' must be a boolean (true/false).")

    # Validate limits
    if "limits" in data:
        limits_data = data["limits"]
        if not isinstance(limits_data, dict):
            raise ConfigError("'limits' section must be a mapping.")
        allowed_limits = {"max_events_per_hook", "max_logged_bytes", "max_stack_frames"}
        unknown_limits = set(limits_data.keys()) - allowed_limits
        if unknown_limits:
            raise ConfigError(f"Unknown limits setting: {', '.join(sorted(unknown_limits))}")
        for k in ("max_events_per_hook", "max_logged_bytes"):
            if k in limits_data:
                val = limits_data[k]
                if not isinstance(val, int) or isinstance(val, bool) or val <= 0:
                    raise ConfigError(f"'{k}' must be a positive integer, got {val!r}.")
        if "max_stack_frames" in limits_data:
            val = limits_data["max_stack_frames"]
            if not isinstance(val, int) or isinstance(val, bool) or val < 0:
                raise ConfigError(f"'max_stack_frames' must be a non-negative integer, got {val!r}.")

    # Validate security
    if "security" in data:
        sec_data = data["security"]
        if not isinstance(sec_data, dict):
            raise ConfigError("'security' section must be a mapping.")
        allowed_sec = {"log_raw_keys"}
        unknown_sec = set(sec_data.keys()) - allowed_sec
        if unknown_sec:
            raise ConfigError(f"Unknown security setting: {', '.join(sorted(unknown_sec))}")
        if "log_raw_keys" in sec_data and not isinstance(sec_data["log_raw_keys"], bool):
            raise ConfigError("'log_raw_keys' must be a boolean (true/false).")


def load_config(path: Optional[str | Path] = None) -> Config:
    """Load and validate configuration from YAML file."""
    config_file = Path(path) if path else get_default_config_path()

    if not config_file.is_file():
        raise ConfigError(f"Config file not found: {config_file}")

    try:
        content = config_file.read_text(encoding="utf-8")
        data = yaml.safe_load(content)
    except yaml.YAMLError as exc:
        raise ConfigError(f"YAML parsing error in {config_file}: {exc}") from exc
    except Exception as exc:
        raise ConfigError(f"Failed to read config file {config_file}: {exc}") from exc

    if data is None:
        data = {}

    validate_config_data(data)

    # Populate hooks with defaults for any missing known hooks
    resolved_hooks: Dict[str, Dict[str, bool]] = {}
    for cat, hooks in HOOK_METADATA.items():
        resolved_hooks[cat] = {}
        for hook_name in hooks.keys():
            val = data.get("hooks", {}).get(cat, {}).get(hook_name, True)
            resolved_hooks[cat][hook_name] = bool(val)

    # Populate limits
    limits_dict = data.get("limits", {})
    limits_cfg = LimitsConfig(
        max_events_per_hook=int(limits_dict.get("max_events_per_hook", 500)),
        max_logged_bytes=int(limits_dict.get("max_logged_bytes", 512)),
        max_stack_frames=int(limits_dict.get("max_stack_frames", 32)),
    )

    # Populate security
    sec_dict = data.get("security", {})
    sec_cfg = SecurityConfig(
        log_raw_keys=bool(sec_dict.get("log_raw_keys", False)),
    )

    return Config(
        hooks=resolved_hooks,
        limits=limits_cfg,
        security=sec_cfg,
    )
