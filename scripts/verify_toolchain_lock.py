#!/usr/bin/env python3
from __future__ import annotations

import json
import pathlib
import re
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parents[1]
LOCK_FILE = ROOT / "tools" / "toolchain.lock.json"


def run_command(command: list[str]) -> str:
    completed = subprocess.run(command, capture_output=True, text=True, check=False)
    output = (completed.stdout or completed.stderr).strip()
    if completed.returncode != 0:
        raise RuntimeError(f"Command failed ({' '.join(command)}): {output}")
    return output


def main() -> int:
    if not LOCK_FILE.exists():
        print(f"Toolchain lock file missing: {LOCK_FILE}")
        return 1

    lock_data = json.loads(LOCK_FILE.read_text(encoding="utf-8"))
    tools = lock_data.get("tools", {})
    if not isinstance(tools, dict):
        print("Toolchain lock file is invalid: 'tools' must be an object")
        return 1

    errors: list[str] = []
    for tool_name, tool_cfg in tools.items():
        if not isinstance(tool_cfg, dict):
            errors.append(f"{tool_name}: tool config must be an object")
            continue

        tool_path = tool_cfg.get("path")
        version_regex = tool_cfg.get("version_regex")
        version_cmd = tool_cfg.get("version_cmd")

        if not isinstance(tool_path, str) or not tool_path:
            errors.append(f"{tool_name}: missing path")
            continue
        if not pathlib.Path(tool_path).exists():
            errors.append(f"{tool_name}: path does not exist ({tool_path})")
            continue
        if not isinstance(version_regex, str) or not version_regex:
            errors.append(f"{tool_name}: missing version_regex")
            continue
        if not isinstance(version_cmd, list) or not version_cmd:
            errors.append(f"{tool_name}: missing version_cmd")
            continue

        try:
            version_output = run_command(version_cmd).splitlines()[0].strip()
        except Exception as exc:
            errors.append(f"{tool_name}: unable to get version ({exc})")
            continue

        if not re.match(version_regex, version_output):
            errors.append(
                f"{tool_name}: version mismatch (got '{version_output}', expected /{version_regex}/)"
            )

    if errors:
        print("Toolchain lock verification failed:")
        for issue in errors:
            print(f" - {issue}")
        return 1

    print("Toolchain lock verification passed")
    print(f" - tools checked: {len(tools)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
