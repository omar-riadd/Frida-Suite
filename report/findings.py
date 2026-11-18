"""Turn session logs into rated security findings mapped to OWASP MASVS v2 and CWE.

The hooks only observe; this module is where observations become conclusions:
ECB mode, broken ciphers, static or all-zero IVs, hard-coded keys, weak KDF
parameters, short keys, RSA padding, predictable seeding, and the app's
resilience/pinning controls. Every finding carries evidence that points back to
the exact JSONL line, timestamp and the first app-owned stack frame.

Several sessions of the same app can be analysed together: a key fingerprint
that survives an app restart is strong proof the key is baked into the app.
"""

from __future__ import annotations

import json
import re
from collections import defaultdict
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, Iterator, List, Optional, Sequence, Tuple

SEVERITIES = ("critical", "high", "medium", "low", "info")
SEVERITY_RANK = {name: rank for rank, name in enumerate(SEVERITIES)}

# Stack frames from these packages belong to the platform, not the app under test.
FRAMEWORK_PREFIXES = (
    "java.", "javax.", "android.", "androidx.", "com.android.internal.", "com.android.org.",
    "com.android.okhttp.", "com.android.server.", "dalvik.", "sun.", "libcore.",
    "org.apache.harmony.", "com.google.android.gms.", "kotlin.", "kotlinx.", "org.conscrypt.",
    "com.android.org.conscrypt.", "okhttp3.", "okio.", "retrofit2.",
)

# Native backtrace frames look like "0xe6fc8645 libc.so!access+0x25" (or a bare address).
_NATIVE_FRAME = re.compile(r"^0x[0-9a-fA-F]+(?:\s+(?P<module>[^!\s]+)!)?")
# Platform libraries and ART images: a frame inside them is never the app's own code.
_PLATFORM_NATIVE = re.compile(
    r"^(libc|libm|libdl|libart|libartbase|libjavacore|libopenjdk|libopenjdkjvm|libandroid_runtime|"
    r"libbase|libutils|libbinder|libcrypto|libssl|libz|linker(64)?)\.so$|\.(oat|art|odex|vdex)$"
)


def _is_platform_frame(frame: str) -> bool:
    if frame.startswith(FRAMEWORK_PREFIXES):
        return True
    native = _NATIVE_FRAME.match(frame)
    if native:
        module = native.group("module")
        return module is None or bool(_PLATFORM_NATIVE.search(module))
    return False


BLOCK_CIPHERS = {"AES", "AES_128", "AES_192", "AES_256", "DES", "DESEDE", "TRIPLEDES", "BLOWFISH", "RC2"}
BROKEN_CIPHERS = {"DES", "DESEDE", "TRIPLEDES", "3DES", "RC4", "ARCFOUR", "BLOWFISH", "RC2"}
WEAK_DIGESTS = {"MD2", "MD4", "MD5", "SHA-1", "SHA1", "SHA"}
IV_MODES = {"CBC", "CTR", "GCM", "CFB", "CFB8", "OFB", "CCM", "CTS"}
# OWASP Password Storage Cheat Sheet (2023+) minimum PBKDF2 iterations by PRF.
PBKDF2_RECOMMENDED = {"SHA1": 1_300_000, "SHA256": 600_000, "SHA512": 210_000}
PBKDF2_FLOOR = 10_000


@dataclass
class Record:
    """One JSONL event plus where it came from."""

    session: str
    line: int
    event: Dict[str, Any]
    package: Optional[str] = None

    @property
    def hook(self) -> str:
        return str(self.event.get("hook", ""))

    @property
    def args(self) -> Dict[str, Any]:
        args = self.event.get("args")
        return args if isinstance(args, dict) else {}


@dataclass
class Evidence:
    session: str
    line: int
    timestamp: Optional[str]
    hook: str
    detail: str
    app_frame: Optional[str] = None


@dataclass
class Finding:
    rule_id: str
    title: str
    severity: str
    category: str
    masvs: str
    cwe: Optional[str]
    description: str
    recommendation: str
    evidence: List[Evidence] = field(default_factory=list)

    @property
    def occurrences(self) -> int:
        return len(self.evidence)

    def to_dict(self) -> Dict[str, Any]:
        data = asdict(self)
        data["occurrences"] = self.occurrences
        return data


# --------------------------------------------------------------------------- loading


def iter_records(path: str | Path) -> Iterator[Record]:
    """Yield every parseable JSON object in a session log, keeping its 1-based line number."""
    path = Path(path)
    package: Optional[str] = None
    with path.open("r", encoding="utf-8", errors="replace") as handle:
        for line_no, line in enumerate(handle, start=1):
            line = line.strip()
            if not line:
                continue
            try:
                event = json.loads(line)
            except json.JSONDecodeError:
                continue
            if not isinstance(event, dict):
                continue
            if event.get("hook") == "session.start" and isinstance(event.get("args"), dict):
                package = event["args"].get("package") or package
            yield Record(session=str(path), line=line_no, event=event, package=package)


def app_frame(event: Dict[str, Any], package: Optional[str] = None) -> Optional[str]:
    """First stack frame that belongs to the app: the target package if known, else non-platform code."""
    frames = [str(f).strip() for f in (event.get("stack_trace") or []) if str(f).strip()]
    if package:
        for frame in frames:
            if frame.startswith(package + "."):
                return frame
    for frame in frames:
        if not _is_platform_frame(frame):
            return frame
    return None


def _evidence(rec: Record, detail: str) -> Evidence:
    return Evidence(
        session=rec.session,
        line=rec.line,
        timestamp=rec.event.get("timestamp"),
        hook=rec.hook,
        detail=detail,
        app_frame=app_frame(rec.event, rec.package),
    )


# --------------------------------------------------------------------------- helpers


def split_transformation(transformation: Optional[str]) -> Tuple[str, Optional[str], Optional[str]]:
    """'AES/CBC/PKCS5Padding' -> ('AES', 'CBC', 'PKCS5PADDING'). Missing parts are None."""
    parts = [p.strip().upper() for p in str(transformation or "").split("/")]
    algo = parts[0] if parts and parts[0] else ""
    mode = parts[1] if len(parts) > 1 and parts[1] else None
    padding = parts[2] if len(parts) > 2 and parts[2] else None
    return algo, mode, padding


def _bytes_from_hex(value: Any) -> Optional[bytes]:
    if not isinstance(value, str) or not value or value == "[redacted]":
        return None
    try:
        return bytes.fromhex(value)
    except ValueError:
        return None


def _key_length(args: Dict[str, Any]) -> Any:
    if isinstance(args.get("key_length"), int):
        return args["key_length"]
    raw = _bytes_from_hex(args.get("key_hex"))
    return len(raw) if raw else "?"


def key_is_printable(args: Dict[str, Any]) -> bool:
    if args.get("key_printable") is True:
        return True
    raw = _bytes_from_hex(args.get("key_hex"))
    return bool(raw) and all(0x20 <= b <= 0x7E for b in raw)


def key_identity(args: Dict[str, Any]) -> Optional[str]:
    """Stable identifier for a key: the hook's fingerprint, else the raw key hex."""
    if args.get("key_fingerprint"):
        return f"fp:{args['key_fingerprint']}"
    raw = _bytes_from_hex(args.get("key_hex"))
    return f"hex:{raw.hex()}" if raw else None


def _cipher_records(records: Sequence[Record]) -> Iterable[Record]:
    return (r for r in records if r.hook in ("crypto.cipher_getinstance", "crypto.cipher_init"))


class _Builder:
    """Collects evidence per (rule, group) so repeated calls become one finding."""

    def __init__(self) -> None:
        self._findings: Dict[Tuple[str, str], Finding] = {}

    def add(self, key: str, template: Callable[[], Finding], evidence: Evidence) -> None:
        finding = self._findings.get(key)
        if finding is None:
            finding = template()
            self._findings[key] = finding
        finding.evidence.append(evidence)

    def findings(self) -> List[Finding]:
        return list(self._findings.values())


# --------------------------------------------------------------------------- rules


def rule_ecb_mode(records: Sequence[Record], out: _Builder) -> None:
    for rec in _cipher_records(records):
        transformation = rec.args.get("transformation")
        algo, mode, _ = split_transformation(transformation)
        if algo not in BLOCK_CIPHERS:
            continue
        if mode not in (None, "ECB"):
            continue
        implicit = mode is None
        out.add(
            f"ecb:{transformation}",
            lambda t=transformation, implicit=implicit: Finding(
                rule_id="FS-CRYPTO-001",
                title=f"Block cipher in ECB mode ({t})",
                severity="high",
                category="crypto",
                masvs="MASVS-CRYPTO-1",
                cwe="CWE-327",
                description=(
                    "ECB encrypts identical plaintext blocks to identical ciphertext blocks, leaking data "
                    "patterns and allowing block reordering."
                    + (" A bare algorithm name defaults to ECB on Android's providers." if implicit else "")
                ),
                recommendation="Use AES/GCM/NoPadding with a unique 12-byte nonce per message.",
            ),
            _evidence(rec, f"transformation={transformation}"),
        )


def rule_broken_cipher(records: Sequence[Record], out: _Builder) -> None:
    for rec in _cipher_records(records):
        transformation = rec.args.get("transformation")
        algo, _, _ = split_transformation(transformation)
        if algo not in BROKEN_CIPHERS and not algo.startswith("PBEWITHMD5"):
            continue
        out.add(
            f"broken:{algo}",
            lambda algo=algo: Finding(
                rule_id="FS-CRYPTO-002",
                title=f"Deprecated or broken cipher ({algo})",
                severity="high",
                category="crypto",
                masvs="MASVS-CRYPTO-1",
                cwe="CWE-327",
                description=f"{algo} is deprecated: small block or key sizes make it practical to attack.",
                recommendation="Replace with AES-256-GCM or ChaCha20-Poly1305.",
            ),
            _evidence(rec, f"transformation={transformation}"),
        )


def rule_weak_digest(records: Sequence[Record], out: _Builder) -> None:
    for rec in records:
        if rec.hook in ("crypto.digest_getinstance", "crypto.digest_digest"):
            algo = str(rec.args.get("algorithm") or "").upper()
            if algo in WEAK_DIGESTS:
                out.add(
                    f"digest:{algo}",
                    lambda algo=algo: Finding(
                        rule_id="FS-CRYPTO-003",
                        title=f"Weak hash function ({algo})",
                        severity="medium",
                        category="crypto",
                        masvs="MASVS-CRYPTO-1",
                        cwe="CWE-328",
                        description=(
                            f"{algo} is not collision resistant. It is unsafe for signatures, integrity checks "
                            "and password hashing; confirm whether this use is security relevant."
                        ),
                        recommendation="Use SHA-256 or better; for passwords use a KDF such as Argon2id or PBKDF2.",
                    ),
                    _evidence(rec, f"algorithm={algo}"),
                )
        elif rec.hook in ("crypto.signature_init",):
            algo = str(rec.args.get("algorithm") or "").upper()
            if algo.startswith(("MD5WITH", "SHA1WITH", "MD2WITH")):
                out.add(
                    f"sig:{algo}",
                    lambda algo=algo: Finding(
                        rule_id="FS-CRYPTO-003",
                        title=f"Signature with weak hash ({algo})",
                        severity="medium",
                        category="crypto",
                        masvs="MASVS-CRYPTO-1",
                        cwe="CWE-328",
                        description="Signatures over MD5/SHA-1 can be forged through hash collisions.",
                        recommendation="Use SHA256withECDSA or SHA256withRSA/PSS.",
                    ),
                    _evidence(rec, f"algorithm={algo}"),
                )


def rule_iv_misuse(records: Sequence[Record], out: _Builder) -> None:
    uses: Dict[Tuple[Optional[str], str], List[Record]] = defaultdict(list)
    for rec in records:
        if rec.hook != "crypto.cipher_init":
            continue
        args = rec.args
        _, mode, _ = split_transformation(args.get("transformation"))
        iv_hex = args.get("iv_hex")
        if mode not in IV_MODES or not isinstance(iv_hex, str) or not iv_hex:
            continue
        if args.get("iv_source") == "generated":
            continue
        raw = _bytes_from_hex(iv_hex)
        if raw is not None and not any(raw):
            out.add(
                "iv-zero",
                lambda mode=mode: Finding(
                    rule_id="FS-CRYPTO-004",
                    title="All-zero initialization vector",
                    severity="critical" if mode == "GCM" else "high",
                    category="crypto",
                    masvs="MASVS-CRYPTO-1",
                    cwe="CWE-329",
                    description=(
                        "The IV is all zeros, so it is constant across messages. In CBC this reveals shared "
                        "prefixes between plaintexts; in GCM/CTR it destroys confidentiality and integrity."
                    ),
                    recommendation="Generate a fresh random IV/nonce per encryption and store it with the ciphertext.",
                ),
                _evidence(rec, f"{args.get('transformation')} opmode={args.get('opmode')} iv={iv_hex}"),
            )
            continue
        if args.get("opmode") == "ENCRYPT":
            uses[(key_identity(args), iv_hex)].append(rec)

    for (key_id, iv_hex), recs in uses.items():
        if len(recs) < 2:
            continue
        _, mode, _ = split_transformation(recs[0].args.get("transformation"))
        for rec in recs:
            out.add(
                f"iv-reuse:{key_id}:{iv_hex}",
                lambda mode=mode, n=len(recs): Finding(
                    rule_id="FS-CRYPTO-005",
                    title="IV/nonce reused for encryption" + (" (GCM)" if mode == "GCM" else ""),
                    severity="critical" if mode in ("GCM", "CTR") else "high",
                    category="crypto",
                    masvs="MASVS-CRYPTO-1",
                    cwe="CWE-323",
                    description=(
                        f"The same IV was used for {n} encryptions"
                        + (" under the same key" if key_id else "")
                        + ". Nonce reuse in GCM/CTR leaks the XOR of plaintexts and lets an attacker forge tags."
                    ),
                    recommendation="Never reuse a nonce with the same key; generate it randomly per message.",
                ),
                _evidence(rec, f"{rec.args.get('transformation')} iv={iv_hex}"),
            )


def rule_hardcoded_key(records: Sequence[Record], out: _Builder) -> None:
    for rec in records:
        if rec.hook not in ("crypto.cipher_init", "crypto.mac_init"):
            continue
        if not key_is_printable(rec.args):
            continue
        out.add(
            "printable-key",
            lambda: Finding(
                rule_id="FS-CRYPTO-006",
                title="Hard-coded key: key bytes are printable text",
                severity="high",
                category="crypto",
                masvs="MASVS-CRYPTO-2",
                cwe="CWE-321",
                description=(
                    "Every byte of the key is printable ASCII, which practically only happens when a string "
                    "literal is used as the key. Anyone with the APK can recover it."
                ),
                recommendation=(
                    "Generate keys at runtime inside the Android Keystore (KeyGenParameterSpec) and never "
                    "embed key material in code or resources."
                ),
            ),
            _evidence(rec, f"{rec.args.get('transformation') or rec.args.get('algorithm')} "
                           f"{_key_length(rec.args)}-byte key"),
        )


def rule_key_reused_across_sessions(records: Sequence[Record], out: _Builder) -> None:
    sessions_by_key: Dict[str, Dict[str, Record]] = defaultdict(dict)
    for rec in records:
        if rec.hook not in ("crypto.cipher_init", "crypto.mac_init"):
            continue
        key_id = key_identity(rec.args)
        session_id = rec.event.get("session_id") or rec.session
        if key_id and session_id not in sessions_by_key[key_id]:
            sessions_by_key[key_id][session_id] = rec
    for key_id, per_session in sessions_by_key.items():
        if len(per_session) < 2:
            continue
        for rec in per_session.values():
            out.add(
                f"cross-session:{key_id}",
                lambda n=len(per_session): Finding(
                    rule_id="FS-CRYPTO-007",
                    title="Same key used across separate app launches",
                    severity="high",
                    category="crypto",
                    masvs="MASVS-CRYPTO-2",
                    cwe="CWE-321",
                    description=(
                        f"An identical key appeared in {n} independent sessions. Unless it was deliberately "
                        "persisted (e.g. in the Keystore), the key is static and shipped with the app."
                    ),
                    recommendation="Derive or generate per-install keys in the Android Keystore.",
                ),
                _evidence(rec, f"key {key_id.split(':', 1)[1][:16]} in session {rec.event.get('session_id', '?')[:8]}"),
            )


def rule_short_keys(records: Sequence[Record], out: _Builder) -> None:
    def flag(rec: Record, what: str, bits: int, minimum: int, severity: str) -> None:
        out.add(
            f"short:{what}:{bits}",
            lambda: Finding(
                rule_id="FS-CRYPTO-008",
                title=f"Insufficient key length ({what} {bits}-bit)",
                severity=severity,
                category="crypto",
                masvs="MASVS-CRYPTO-1",
                cwe="CWE-326",
                description=f"{what} keys shorter than {minimum} bits do not meet current guidance (NIST SP 800-57).",
                recommendation=f"Use at least {minimum}-bit {what} keys.",
            ),
            _evidence(rec, f"{what} key of {bits} bits"),
        )

    for rec in records:
        args = rec.args
        if rec.hook == "crypto.cipher_init":
            algo, _, _ = split_transformation(args.get("transformation") or args.get("key_algorithm"))
            length = args.get("key_length")
            if algo.startswith("AES") and isinstance(length, int) and 0 < length < 16:
                flag(rec, "AES", length * 8, 128, "high")
        elif rec.hook == "crypto.keygen_generatekey":
            algo = str(args.get("algorithm") or "").upper()
            size = args.get("key_size")
            if algo.startswith("AES") and isinstance(size, int) and 0 < size < 128:
                flag(rec, "AES", size, 128, "high")
        elif rec.hook == "crypto.keypair_generate":
            algo = str(args.get("algorithm") or "").upper()
            bits = args.get("key_bits")
            if not isinstance(bits, int) or bits <= 0:
                continue
            if algo == "RSA" and bits < 2048:
                flag(rec, "RSA", bits, 2048, "high")
            elif algo in ("EC", "ECDSA") and bits < 224:
                flag(rec, "EC", bits, 224, "medium")
        elif rec.hook == "crypto.kdf_generatesecret":
            bits = args.get("key_length_bits")
            if isinstance(bits, int) and 0 < bits < 128:
                flag(rec, "derived", bits, 128, "medium")


def rule_weak_kdf(records: Sequence[Record], out: _Builder) -> None:
    for rec in records:
        if rec.hook != "crypto.kdf_generatesecret":
            continue
        args = rec.args
        algo = str(args.get("algorithm") or "").upper()
        iterations = args.get("iteration_count")
        salt_len = args.get("salt_len")
        if "PBKDF2" in algo and isinstance(iterations, int):
            prf = "SHA512" if "SHA512" in algo else "SHA256" if "SHA256" in algo else "SHA1"
            recommended = PBKDF2_RECOMMENDED[prf]
            if iterations < recommended:
                severity = "high" if iterations < PBKDF2_FLOOR else "low"
                out.add(
                    f"kdf-iter:{algo}:{severity}",
                    lambda algo=algo, recommended=recommended, severity=severity: Finding(
                        rule_id="FS-CRYPTO-009",
                        title=f"Low PBKDF2 iteration count ({algo})",
                        severity=severity,
                        category="crypto",
                        masvs="MASVS-CRYPTO-1",
                        cwe="CWE-916",
                        description=(
                            "Too few iterations make offline guessing of the password (and the derived key) cheap."
                        ),
                        recommendation=(
                            f"Use at least {recommended:,} iterations for {algo} (OWASP Password Storage "
                            "Cheat Sheet), or a memory-hard KDF such as Argon2id."
                        ),
                    ),
                    _evidence(rec, f"{algo} iterations={iterations}"),
                )
        if isinstance(salt_len, int) and salt_len < 16:
            out.add(
                "kdf-salt",
                lambda: Finding(
                    rule_id="FS-CRYPTO-010",
                    title="Short KDF salt",
                    severity="medium",
                    category="crypto",
                    masvs="MASVS-CRYPTO-1",
                    cwe="CWE-759",
                    description="Salts under 16 bytes increase the chance of reuse and enable precomputation.",
                    recommendation="Use a random salt of at least 16 bytes per password.",
                ),
                _evidence(rec, f"{algo} salt_len={salt_len}"),
            )


def rule_rsa_padding(records: Sequence[Record], out: _Builder) -> None:
    for rec in _cipher_records(records):
        transformation = rec.args.get("transformation")
        algo, _, padding = split_transformation(transformation)
        if algo != "RSA":
            continue
        if padding == "NOPADDING":
            severity, title = "high", "Textbook RSA (no padding)"
        elif padding is None or padding.startswith("PKCS1"):
            severity, title = "medium", "RSA with PKCS#1 v1.5 encryption padding"
        else:
            continue
        out.add(
            f"rsa:{transformation}",
            lambda severity=severity, title=title: Finding(
                rule_id="FS-CRYPTO-011",
                title=title,
                severity=severity,
                category="crypto",
                masvs="MASVS-CRYPTO-1",
                cwe="CWE-780",
                description=(
                    "PKCS#1 v1.5 encryption is exposed to padding-oracle (Bleichenbacher) attacks and "
                    "unpadded RSA is deterministic and malleable."
                ),
                recommendation="Use RSA/ECB/OAEPWithSHA-256AndMGF1Padding, or hybrid encryption with ECDH.",
            ),
            _evidence(rec, f"transformation={transformation}"),
        )


def rule_seeded_random(records: Sequence[Record], out: _Builder) -> None:
    for rec in records:
        if rec.hook != "crypto.securerandom_seed":
            continue
        out.add(
            "seeded-random",
            lambda: Finding(
                rule_id="FS-CRYPTO-012",
                title="SecureRandom seeded explicitly",
                severity="medium",
                category="crypto",
                masvs="MASVS-CRYPTO-1",
                cwe="CWE-337",
                description=(
                    "Explicit seeding can make SecureRandom output predictable (notably SHA1PRNG on older "
                    "Android versions) when the seed is constant or guessable."
                ),
                recommendation="Use new SecureRandom() without a seed and let the platform seed it.",
            ),
            _evidence(rec, f"{rec.args.get('method')} seed_len={rec.args.get('seed_len')}"),
        )


def rule_custom_trust_manager(records: Sequence[Record], out: _Builder) -> None:
    for rec in records:
        if rec.hook == "tamper.ssl_pinning" and rec.args.get("mechanism") == "custom_trustmanager":
            out.add(
                "custom-tm",
                lambda: Finding(
                    rule_id="FS-NET-001",
                    title="Custom X509TrustManager in use",
                    severity="medium",
                    category="network",
                    masvs="MASVS-NETWORK-1",
                    cwe="CWE-295",
                    description=(
                        "The app validates server certificates with its own TrustManager. These are frequently "
                        "implemented as accept-all; confirm checkServerTrusted() rejects untrusted chains."
                    ),
                    recommendation=(
                        "Prefer the platform TrustManager plus network_security_config.xml pinning; test with "
                        "an intercepting proxy using an untrusted CA."
                    ),
                ),
                _evidence(rec, f"hostname={rec.args.get('hostname', '?')}"),
            )


def _enabled_hooks(records: Sequence[Record]) -> Optional[set]:
    enabled: Optional[set] = None
    for rec in records:
        if rec.hook == "session.start":
            hooks = rec.args.get("enabled_hooks")
            if isinstance(hooks, list):
                enabled = (enabled or set()) | {str(h) for h in hooks}
    return enabled


def rule_observed_controls(records: Sequence[Record], out: _Builder) -> None:
    """Resilience and pinning controls the app exercised (or did not) during the session."""
    groups = {
        "tamper.root_check": ("FS-RES-001", "Root detection observed", "MASVS-RESILIENCE-1", "antitamper.root"),
        "tamper.emulator_check": ("FS-RES-002", "Emulator detection observed", "MASVS-RESILIENCE-1", "antitamper.emulator"),
        "tamper.debugger_check": ("FS-RES-003", "Debugger detection observed", "MASVS-RESILIENCE-4", "antitamper.debugger"),
    }
    seen = set()
    for rec in records:
        if rec.hook in groups:
            rule_id, title, masvs, _ = groups[rec.hook]
            seen.add(rec.hook)
            args = rec.args
            detail = args.get("path") or args.get("command") or args.get("field") or args.get("technique") or "check"
            out.add(
                rule_id,
                lambda rule_id=rule_id, title=title, masvs=masvs: Finding(
                    rule_id=rule_id,
                    title=title,
                    severity="info",
                    category="resilience",
                    masvs=masvs,
                    cwe=None,
                    description=(
                        "The app performs this check. Note which checks run only in Java or only through libc: "
                        "single-layer checks are easy to bypass with instrumentation."
                    ),
                    recommendation="Layer checks (Java + native + server-side attestation such as Play Integrity).",
                ),
                _evidence(rec, f"{detail} -> {args.get('returned', '?')}"),
            )
        elif rec.hook == "tamper.ssl_pinning" and rec.args.get("mechanism") != "custom_trustmanager":
            seen.add(rec.hook)
            out.add(
                "FS-NET-002",
                lambda: Finding(
                    rule_id="FS-NET-002",
                    title="Certificate pinning observed",
                    severity="info",
                    category="network",
                    masvs="MASVS-NETWORK-2",
                    cwe=None,
                    description="The app pins server certificates or public keys.",
                    recommendation="Keep backup pins and a rotation plan so pin changes do not break clients.",
                ),
                _evidence(rec, f"{rec.args.get('mechanism')} host={rec.args.get('hostname', '?')}"),
            )

    enabled = _enabled_hooks(records)
    if enabled is None:
        return
    starts = [r for r in records if r.hook == "session.start"]
    absent = {
        "tamper.root_check": ("FS-RES-004", "No root detection observed", "MASVS-RESILIENCE-1", "antitamper.root"),
        "tamper.ssl_pinning": ("FS-NET-003", "No certificate pinning observed", "MASVS-NETWORK-2", "antitamper.ssl_pinning"),
    }
    for hook, (rule_id, title, masvs, toggle) in absent.items():
        if hook in seen or toggle not in enabled:
            continue
        out.add(
            rule_id,
            lambda rule_id=rule_id, title=title, masvs=masvs: Finding(
                rule_id=rule_id,
                title=title,
                severity="low",
                category="network" if rule_id.startswith("FS-NET") else "resilience",
                masvs=masvs,
                cwe=None,
                description=(
                    "The hook was active but never fired. This only covers code paths exercised during the "
                    "session; drive the relevant features (login, sync) before concluding the control is absent."
                ),
                recommendation=(
                    "Add certificate/public-key pinning for first-party APIs."
                    if rule_id.startswith("FS-NET")
                    else "Detect rooted/instrumented environments, ideally backed by Play Integrity attestation."
                ),
            ),
            _evidence(starts[0], f"{toggle} enabled, no events"),
        )


def rule_keystore_strength(records: Sequence[Record], out: _Builder) -> None:
    for rec in records:
        args = rec.args
        uses_keystore = args.get("key_source") == "android_keystore" or (
            rec.hook == "crypto.keystore_getinstance" and str(args.get("type")) == "AndroidKeyStore"
        )
        if not uses_keystore:
            continue
        out.add(
            "FS-CRYPTO-100",
            lambda: Finding(
                rule_id="FS-CRYPTO-100",
                title="Android Keystore used for key storage",
                severity="info",
                category="crypto",
                masvs="MASVS-CRYPTO-2",
                cwe=None,
                description="Some keys live in the Android Keystore, so their material is not exposed to the app process.",
                recommendation="Require user authentication and StrongBox where the threat model calls for it.",
            ),
            _evidence(rec, rec.hook),
        )


RULES: List[Callable[[Sequence[Record], _Builder], None]] = [
    rule_ecb_mode,
    rule_broken_cipher,
    rule_weak_digest,
    rule_iv_misuse,
    rule_hardcoded_key,
    rule_key_reused_across_sessions,
    rule_short_keys,
    rule_weak_kdf,
    rule_rsa_padding,
    rule_seeded_random,
    rule_custom_trust_manager,
    rule_observed_controls,
    rule_keystore_strength,
]


# --------------------------------------------------------------------------- entry points


def analyze_records(records: Sequence[Record]) -> List[Finding]:
    builder = _Builder()
    for rule in RULES:
        rule(records, builder)
    findings = builder.findings()
    findings.sort(key=lambda f: (SEVERITY_RANK[f.severity], f.rule_id, f.title))
    return findings


def analyze_sessions(paths: Iterable[str | Path]) -> List[Finding]:
    records: List[Record] = []
    for path in paths:
        records.extend(iter_records(path))
    return analyze_records(records)


def severity_counts(findings: Iterable[Finding]) -> Dict[str, int]:
    counts = {s: 0 for s in SEVERITIES}
    for f in findings:
        counts[f.severity] += 1
    return counts


def meets_threshold(findings: Iterable[Finding], fail_on: str) -> bool:
    """True when any finding is at or above `fail_on` severity (for CI gating)."""
    limit = SEVERITY_RANK[fail_on]
    return any(SEVERITY_RANK[f.severity] <= limit for f in findings)
