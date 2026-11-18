"""Single source of truth for the tool version (read from the installed package metadata)."""

from importlib.metadata import PackageNotFoundError, version

try:
    __version__ = version("frida-suite")
except PackageNotFoundError:  # running from a source tree without `pip install -e .`
    __version__ = "0.0.0+source"
