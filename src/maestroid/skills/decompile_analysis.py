from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
from pathlib import Path

from maestroid.analysis.source_layout import SOURCES_DIR, class_name_for_path, display_name_for_path
from maestroid.models import DecompileAnalysisPayload, SkillResult
from maestroid.skills.base import Skill, SkillMeta

TOOLCHAIN_LOCK = Path(__file__).resolve().parents[3] / "tools" / "toolchain.lock.json"
DEFAULT_TIMEOUT_SECONDS = 1800
TIMEOUT_ENV = "MAESTROID_JADX_TIMEOUT_SECONDS"
MAX_REPORTED_FAILED_NODES = 50

# jadx >= 1.5.1 exit codes (jadx-cli JadxCLI): 0 done, 1 bad arguments or crash,
# 2 load failed (no classes), 3 output written but some classes or methods failed.
EXIT_OK = 0
EXIT_COMPLETED_WITH_ERRORS = 3

_ERROR_COUNT = re.compile(r"finished with errors, count: (\d+)")
_LOAD_ERROR_COUNT = re.compile(r"Loading finished with errors! Count: (\d+)")
_FAILED_NODE = re.compile(r"^ERROR -\s+(Method|Class|Field): (.+)$")

# jadx reads <input>.jobf next to the APK by default, which renames classes; "ignore" neither reads nor writes it.
# "--log-level error" prints the per-node errors report that the default progress level hides.
JADX_DECOMPILE_FLAGS = ("--show-bad-code", "--no-imports", "--deobf", "--deobf-cfg-file-mode", "ignore", "--log-level", "error")


class DecompileAnalysisSkill(Skill):
    meta = SkillMeta(name="decompile-analysis")

    def __init__(self, apk_path: Path) -> None:
        self.apk_path = apk_path

    def run(self, context) -> SkillResult:
        source_root = Path(context.workspace) / "decompiled"
        source_root.mkdir(parents=True, exist_ok=True)

        jadx_bin = self._resolve_jadx_bin()
        jadx_version = self._get_jadx_version(jadx_bin)
        expected_version = _expected_jadx_version()
        version_matches = _version_matches(jadx_version, expected_version)
        tooling: dict = {
            "binary": jadx_bin,
            "version": jadx_version,
            "expected_version_regex": expected_version,
            "version_matches_lock": version_matches,
            "command": None,
            "executed": False,
        }

        if context.strict_tools and jadx_bin is not None:
            violation = None
            if jadx_version and "dev" in jadx_version.lower():
                violation = "JADX_DEV_VERSION"
            elif version_matches is False:
                violation = "JADX_VERSION_MISMATCH"
            if violation:
                tooling["policy_violation"] = violation
                payload: DecompileAnalysisPayload = {
                    "decompiler": "jadx",
                    "status": "failed_policy",
                    "source_root": str(source_root),
                    "source_index": [],
                    "notes": f"Strict tool policy rejected jadx {jadx_version} ({violation}); expected {expected_version}.",
                    "tooling": {"jadx": tooling},
                }
                return SkillResult(status="failed", structured_payload=payload, meta=self._meta("jadx-strict-policy"))

        outcome = "jadx-missing"
        returncode: int | None = None
        output = ""
        if jadx_bin is not None:
            timeout = _timeout_seconds()
            command = [jadx_bin, *JADX_DECOMPILE_FLAGS, "-d", str(source_root), str(self.apk_path)]
            tooling.update({"command": command, "timeout_seconds": timeout})
            try:
                completed = subprocess.run(
                    command, capture_output=True, text=True, errors="replace", timeout=timeout, check=False
                )
                returncode = completed.returncode
                output = (completed.stdout or "") + (completed.stderr or "")
                outcome = "exited"
            except subprocess.TimeoutExpired as exc:
                outcome = "timed_out"
                output = _decode(exc.stdout) + _decode(exc.stderr)
            except (OSError, subprocess.SubprocessError) as exc:
                outcome = "launch_failed"
                output = str(exc)

        source_index = self._build_source_index(source_root)
        report = _parse_jadx_output(output)
        status, skill_status, notes = _classify(outcome, returncode, len(source_index), report)
        if source_index and not any(class_name_for_path(entry["file_path"]) for entry in source_index):
            # Class names assume jadx's sources/ layout (analysis.source_layout); say so if it is missing.
            notes += f" No source files are under {SOURCES_DIR}/, so files are named by path and attributed unknown."
        tooling.update(
            {
                "exit_code": returncode,
                "executed": status in {"executed", "executed_with_errors"},
                "timed_out": outcome == "timed_out",
                "java_files": len(source_index),
                **report,
            }
        )
        payload = {
            "decompiler": "jadx",
            "status": status,
            "source_root": str(source_root),
            "source_index": source_index,
            "notes": notes,
            "tooling": {"jadx": tooling},
        }
        return SkillResult(status=skill_status, structured_payload=payload, meta=self._meta(f"jadx-{status}"))

    def _resolve_jadx_bin(self) -> str | None:
        configured = os.getenv("JADX_BIN")
        if configured:
            configured_path = Path(configured)
            if configured_path.exists():
                return configured
            resolved = shutil.which(configured)
            if resolved:
                return resolved
        return shutil.which("jadx")

    def _get_jadx_version(self, jadx_bin: str | None) -> str | None:
        if not jadx_bin:
            return None
        try:
            completed = subprocess.run(
                [jadx_bin, "--version"],
                capture_output=True,
                text=True,
                timeout=15,
                check=False,
            )
            output = (completed.stdout or completed.stderr).strip()
            return output.splitlines()[-1].strip() if output else None
        except (OSError, subprocess.SubprocessError):
            return None

    def _build_source_index(self, source_root: Path) -> list[dict[str, str]]:
        if not source_root.exists():
            return []
        indexed_files = sorted(
            [
                path
                for path in source_root.rglob("*")
                if path.is_file() and path.suffix in {".java", ".kt"}
            ]
        )
        source_index = []
        for file_path in indexed_files:
            relative = file_path.relative_to(source_root)
            source_index.append(
                {
                    "class_name": display_name_for_path(relative),
                    "file_path": str(relative),
                }
            )
        return source_index


def _classify(outcome: str, returncode: int | None, java_files: int, report: dict) -> tuple[str, str, str]:
    """Payload status, skill status and notes for one jadx invocation."""
    if outcome == "jadx-missing":
        return "partial", "partial", "Jadx unavailable; no decompiled sources."
    if outcome == "launch_failed":
        return "partial", "partial", "Jadx could not be started; no decompiled sources."
    if outcome == "timed_out":
        return "timed_out", "partial", f"Jadx timed out; {java_files} source files may be an incomplete subset."
    if returncode in {EXIT_OK, EXIT_COMPLETED_WITH_ERRORS}:
        if java_files == 0:
            # jadx decodes resources and exits successfully when it finds no classes to decompile.
            return "no_sources", "partial", "Jadx finished but produced no source files (no decodable classes)."
        if returncode == EXIT_COMPLETED_WITH_ERRORS:
            return (
                "executed_with_errors",
                "success",
                f"Jadx completed; {report['errors_count']} classes or methods failed to decompile.",
            )
        return "executed", "success", "Jadx completed successfully."
    return "partial", "partial", f"Jadx failed (exit code {returncode}); index may be incomplete."


def _parse_jadx_output(output: str) -> dict:
    # Progress output overwrites itself with carriage returns; split on them to recover log records.
    lines = [line.strip() for line in re.split(r"[\r\n]+", output) if line.strip()]
    errors = _ERROR_COUNT.search(output)
    load_errors = _LOAD_ERROR_COUNT.search(output)
    failed_nodes = [f"{match.group(1)}: {match.group(2).strip()}" for line in lines if (match := _FAILED_NODE.match(line))]
    return {
        "errors_count": int(errors.group(1)) if errors else 0,
        "load_errors_count": int(load_errors.group(1)) if load_errors else 0,
        "failed_nodes": failed_nodes[:MAX_REPORTED_FAILED_NODES],
        "failed_nodes_truncated": len(failed_nodes) > MAX_REPORTED_FAILED_NODES,
    }


def _expected_jadx_version() -> str | None:
    try:
        lock = json.loads(TOOLCHAIN_LOCK.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    regex = lock.get("tools", {}).get("jadx", {}).get("version_regex")
    return regex if isinstance(regex, str) else None


def _version_matches(version: str | None, expected_regex: str | None) -> bool | None:
    if version is None or expected_regex is None:
        return None
    return re.match(expected_regex, version) is not None


def _timeout_seconds() -> int:
    raw = os.getenv(TIMEOUT_ENV, "").strip()
    try:
        value = int(raw)
    except ValueError:
        return DEFAULT_TIMEOUT_SECONDS
    return value if value > 0 else DEFAULT_TIMEOUT_SECONDS


def _decode(data: bytes | str | None) -> str:
    if data is None:
        return ""
    return data.decode("utf-8", errors="replace") if isinstance(data, bytes) else data
