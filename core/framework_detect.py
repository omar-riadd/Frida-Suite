"""Pre-flight framework detection for target Android apps."""

from typing import Any, Iterable, List

FRAMEWORK_DALVIK = "dalvik"
FRAMEWORK_FLUTTER = "flutter"
FRAMEWORK_REACT_NATIVE = "react_native"
FRAMEWORK_XAMARIN = "xamarin"
FRAMEWORK_UNKNOWN = "unknown"

KNOWN_FRAMEWORKS = (
    FRAMEWORK_DALVIK,
    FRAMEWORK_FLUTTER,
    FRAMEWORK_REACT_NATIVE,
    FRAMEWORK_XAMARIN,
    FRAMEWORK_UNKNOWN,
)

FLUTTER_INDICATORS = ("libflutter.so",)
XAMARIN_INDICATORS = ("libmonodroid.so", "assemblies/", "libmonosgen-2.0.so")
REACT_NATIVE_INDICATORS = ("libreactnativejni.so", "libreactnative.so", "libhermes.so", "index.android.bundle")
DALVIK_INDICATORS = ("libart.so", "libandroid_runtime.so", "libjavacore.so")


def detect_framework_from_modules(module_names: Iterable[str]) -> str:
    """Analyze module names/paths and determine the runtime framework."""
    names = [name.lower() for name in module_names]

    # Check non-Dalvik frameworks first
    for name in names:
        for indicator in FLUTTER_INDICATORS:
            if indicator in name:
                return FRAMEWORK_FLUTTER

    for name in names:
        for indicator in REACT_NATIVE_INDICATORS:
            if indicator in name:
                return FRAMEWORK_REACT_NATIVE

    for name in names:
        for indicator in XAMARIN_INDICATORS:
            if indicator in name:
                return FRAMEWORK_XAMARIN

    # Check for Dalvik / ART runtime
    for name in names:
        for indicator in DALVIK_INDICATORS:
            if indicator in name:
                return FRAMEWORK_DALVIK

    return FRAMEWORK_UNKNOWN


def detect_framework(session: Any) -> str:
    """Detect application framework from a running Frida session."""
    if session is None:
        return FRAMEWORK_UNKNOWN

    try:
        modules = session.enumerate_modules()
        module_names: List[str] = []
        for mod in modules:
            if hasattr(mod, "name") and mod.name:
                module_names.append(mod.name)
            if hasattr(mod, "path") and mod.path:
                module_names.append(mod.path)
        return detect_framework_from_modules(module_names)
    except Exception:
        return FRAMEWORK_UNKNOWN
