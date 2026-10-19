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


def _run_scan(output_dir: Path, *, enable_dataflow: bool = False) -> tuple[dict[str, Any], dict[str, Any]]:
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
    if enable_dataflow:
        command.append("--enable-dataflow")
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


def _make_fake_jadx(fake_jadx_path: Path) -> None:
    fake_jadx_path.write_text(
        "#!/usr/bin/env bash\n"
        "if [[ \"$1\" == \"--version\" ]]; then\n"
        "  echo 'dev'\n"
        "  exit 0\n"
        "fi\n"
        "echo 'fake jadx execution blocked'\n"
        "exit 1\n",
        encoding="utf-8",
    )
    fake_jadx_path.chmod(0o755)


def _run_strict_scan_expect_fail(output_dir: Path, fake_jadx_path: Path) -> dict[str, Any]:
    env = os.environ.copy()
    env["PYTHONPATH"] = str(REPO_ROOT / "src")
    env["MAESTROID_STRICT_TOOLS"] = "1"
    env["JADX_BIN"] = str(fake_jadx_path)

    command = [
        sys.executable,
        "-m",
        "maestroid.cli",
        str(SAMPLE_APK),
        "--strict-tools",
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
    assert completed.returncode != 0, "Strict mode should fail for jadx dev version"

    manifest_path = output_dir / "run_manifest.json"
    assert manifest_path.exists(), "Failure runs must still emit run_manifest.json"
    return json.loads(manifest_path.read_text(encoding="utf-8"))


def test_deterministic_replay_sample_apk(tmp_path: Path) -> None:
    findings_one, manifest_one = _run_scan(tmp_path / "run1")
    findings_two, manifest_two = _run_scan(tmp_path / "run2")

    assert manifest_one["dataflow_enabled"] is False
    assert _canonicalize_payload(findings_one) == _canonicalize_payload(findings_two)
    assert _canonicalize_payload(manifest_one) == _canonicalize_payload(manifest_two)


def test_deterministic_replay_sample_apk_with_dataflow(tmp_path: Path) -> None:
    findings_one, manifest_one = _run_scan(tmp_path / "run1-dataflow", enable_dataflow=True)
    findings_two, manifest_two = _run_scan(tmp_path / "run2-dataflow", enable_dataflow=True)

    assert manifest_one["dataflow_enabled"] is True
    assert _canonicalize_payload(findings_one) == _canonicalize_payload(findings_two)
    assert _canonicalize_payload(manifest_one) == _canonicalize_payload(manifest_two)


def test_deterministic_strict_mode_failure_manifest(tmp_path: Path) -> None:
    fake_jadx = tmp_path / "fake-jadx"
    _make_fake_jadx(fake_jadx)

    manifest_one = _run_strict_scan_expect_fail(tmp_path / "strict1", fake_jadx)
    manifest_two = _run_strict_scan_expect_fail(tmp_path / "strict2", fake_jadx)

    assert manifest_one.get("strict_tools") is True
    assert manifest_one.get("terminal_state") == "failed"
    assert "failure_reason" in manifest_one
    assert manifest_one.get("tooling", {}).get("jadx", {}).get("version") == "dev"

    assert _canonicalize_payload(manifest_one) == _canonicalize_payload(manifest_two)
