from __future__ import annotations

import shutil
import subprocess
import os
from pathlib import Path

from maestroid.models import DecompileAnalysisPayload, SkillResult
from maestroid.skills.base import Skill, SkillMeta


class DecompileAnalysisSkill(Skill):
    meta = SkillMeta(name="decompile-analysis")

    def __init__(self, apk_path: Path) -> None:
        self.apk_path = apk_path

    def run(self, context) -> SkillResult:
        source_root = Path(context.workspace) / "decompiled"
        source_root.mkdir(parents=True, exist_ok=True)

        command_signature = "jadx-missing"
        status = "partial"
        jadx_bin = self._resolve_jadx_bin()
        command: list[str] | None = None
        jadx_version = self._get_jadx_version(jadx_bin)

        if context.strict_tools and jadx_version and "dev" in jadx_version.lower():
            payload: DecompileAnalysisPayload = {
                "decompiler": "jadx",
                "status": "failed_policy",
                "source_root": str(source_root),
                "source_index": [],
                "notes": "Strict tool policy rejected jadx dev build.",
                "tooling": {
                    "jadx": {
                        "binary": jadx_bin,
                        "version": jadx_version,
                        "command": None,
                        "executed": False,
                        "policy_violation": "JADX_DEV_VERSION",
                    }
                },
            }
            return SkillResult(
                status="failed",
                structured_payload=payload,
                meta=self._meta("jadx-strict-policy"),
            )

        if jadx_bin is not None:
            command = [
                jadx_bin,
                "--show-bad-code",
                "--no-imports",
                "--deobf",
                "-d",
                str(source_root),
                str(self.apk_path),
            ]
            command_signature = "jadx-cli"
            try:
                completed = subprocess.run(
                    command,
                    capture_output=True,
                    text=True,
                    timeout=300,
                    check=False,
                )
                if completed.returncode == 0:
                    status = "success"
                else:
                    status = "partial"
            except subprocess.SubprocessError:
                status = "partial"

        source_index = self._build_source_index(source_root)
        payload: DecompileAnalysisPayload = {
            "decompiler": "jadx",
            "status": "executed" if status == "success" else "partial",
            "source_root": str(source_root),
            "source_index": source_index,
            "notes": "Jadx unavailable or failed; index may be incomplete." if status != "success" else "Jadx completed successfully.",
            "tooling": {
                "jadx": {
                    "binary": jadx_bin,
                    "version": jadx_version,
                    "command": command,
                    "executed": status == "success",
                }
            },
        }
        return SkillResult(
            status=status,
            structured_payload=payload,
            meta=self._meta(command_signature),
        )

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
            return output.splitlines()[0] if output else None
        except subprocess.SubprocessError:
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
            class_name = ".".join(relative.with_suffix("").parts)
            source_index.append(
                {
                    "class_name": class_name,
                    "file_path": str(relative),
                }
            )
        return source_index
