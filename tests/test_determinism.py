from __future__ import annotations

import json
import os
import re
import subprocess
import sys
from pathlib import Path
from typing import Any


REPO_ROOT = Path(__file__).resolve().parents[1]
SAMPLE_APK = REPO_ROOT / "sample.apk"


def _run_scan(output_dir: Path) -> tuple[dict[str, Any], dict[str, Any]]:
    env = os.environ.copy()
    env["PYTHONPATH"] = str(REPO_ROOT / "src")
    env["MAESTROID_STRICT_TOOLS"] = "0"

    command = [
        sys.executable,
        "-m",
        "maestroid.cli",
        str(SAMPLE_APK),
        "--output-dir",
        str(output_dir),
    ]
    completed = subprocess.run(
        command,
        cwd=REPO_ROOT,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert completed.returncode == 0, (
        "Scan execution failed\n"
        f"STDOUT:\n{completed.stdout}\n"
        f"STDERR:\n{completed.stderr}"
    )

    findings = json.loads((output_dir / "findings.json").read_text(encoding="utf-8"))
    manifest = json.loads((output_dir / "run_manifest.json").read_text(encoding="utf-8"))
    return findings, manifest


def _canonicalize_payload(payload: Any) -> Any:
    volatile_keys = {
        "run_id",
        "started_at",
        "ended_at",
        "created_at",
        "artifact_id",
        "digest",
        "path",
    }

    if isinstance(payload, dict):
        canonical: dict[str, Any] = {}
        for key in sorted(payload.keys()):
            if key in volatile_keys:
                continue
            canonical[key] = _canonicalize_payload(payload[key])
        return canonical

    if isinstance(payload, list):
        canonical_items = [_canonicalize_payload(item) for item in payload]
        if all(isinstance(item, dict) and "finding_id" in item for item in canonical_items):
            return sorted(canonical_items, key=lambda item: str(item["finding_id"]))
        return canonical_items

    if isinstance(payload, str):
        normalized = re.sub(r"/tmp/maestroid-[^/\s]+", "/tmp/maestroid-<run>", payload)
        normalized = re.sub(r"/tmp/pytest-of-[^/\s]+", "/tmp/pytest-of-<run>", normalized)
        return normalized

    return payload


def test_deterministic_replay_sample_apk(tmp_path: Path) -> None:
    findings_one, manifest_one = _run_scan(tmp_path / "run1")
    findings_two, manifest_two = _run_scan(tmp_path / "run2")

    assert _canonicalize_payload(findings_one) == _canonicalize_payload(findings_two)
    assert _canonicalize_payload(manifest_one) == _canonicalize_payload(manifest_two)
