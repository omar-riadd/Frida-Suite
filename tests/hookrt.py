"""Run hook scripts under Node with the fake Frida runtime in tests/js/fake_frida.js.

The source executed is exactly what core.hook_loader builds for a live session
(CONFIG header + Java bridge guard + _common.js + hook body).
"""

import json
import subprocess
import tempfile
from pathlib import Path
from typing import Any, Dict, Optional

from core.config import Config, LimitsConfig, SecurityConfig
from core.hook_loader import load_hook_script

HARNESS = Path(__file__).resolve().parent / "js" / "fake_frida.js"


def make_config(
    crypto: Optional[Dict[str, bool]] = None,
    antitamper: Optional[Dict[str, bool]] = None,
    log_raw_keys: bool = False,
    max_logged_bytes: int = 512,
    max_events_per_hook: int = 500,
    max_stack_frames: int = 0,
) -> Config:
    hooks: Dict[str, Dict[str, bool]] = {}
    if crypto is not None:
        hooks["crypto"] = crypto
    if antitamper is not None:
        hooks["antitamper"] = antitamper
    return Config(
        hooks=hooks,
        limits=LimitsConfig(
            max_events_per_hook=max_events_per_hook,
            max_logged_bytes=max_logged_bytes,
            max_stack_frames=max_stack_frames,
        ),
        security=SecurityConfig(log_raw_keys=log_raw_keys),
    )


def run_hook(hook_file: str, config: Config, scenario: str, runtime_options: str = "{}") -> Any:
    """Load `hook_file` into a fake runtime and run `scenario` (JS that assigns `result`)."""
    source = load_hook_script(hook_file, config)
    with tempfile.TemporaryDirectory() as tmp:
        src_path = Path(tmp) / "source.js"
        src_path.write_text(source, encoding="utf-8")
        program = f"""
const {{ createRuntime, jbytes }} = require({json.dumps(str(HARNESS))});
const fs = require("fs");
const SOURCE = fs.readFileSync({json.dumps(str(src_path))}, "utf8");
const rt = createRuntime({runtime_options});
let result = null;
{scenario}
process.stdout.write(JSON.stringify(result));
"""
        proc = subprocess.run(["node", "-e", program], capture_output=True, text=True)
    if proc.returncode != 0:
        raise AssertionError(f"node scenario failed:\n{proc.stderr}")
    return json.loads(proc.stdout)
