from __future__ import annotations

import re
import shutil
import subprocess
import zipfile
import os
from pathlib import Path

from maestroid.models import ApkUnpackPayload, SkillResult
from maestroid.skills.base import Skill, SkillMeta


class ApkUnpackSkill(Skill):
    meta = SkillMeta(name="apk-unpack")

    def __init__(self, apk_path: Path) -> None:
        self.apk_path = apk_path

    def run(self, context) -> SkillResult:
        package_name = self.apk_path.stem
        file_count = 0
        with zipfile.ZipFile(self.apk_path, "r") as archive:
            file_count = len(archive.namelist())

        aapt_bin = self._resolve_bin("AAPT_BIN", ["aapt", "aapt2", "apkanalyzer"])
        apksigner_bin = self._resolve_bin("APKSIGNER_BIN", ["apksigner"])

        badging_command = self._build_badging_command(aapt_bin)
        badging = self._run_optional_command([badging_command] if badging_command else [])
        signing_command = [apksigner_bin, "verify", "--print-certs", str(self.apk_path)] if apksigner_bin else None
        signing, signature_verification = self._verify_signature(signing_command)

        package_name = self._extract_package_name(badging) or package_name
        version_name = self._extract_value(badging, r"versionName='([^']+)'") or "unknown"
        version_code = self._extract_value(badging, r"versionCode='([^']+)'") or "unknown"
        # aapt prints sdkVersion:'24', aapt2 prints minSdkVersion:'24', each at the start of a line.
        min_sdk = int(self._extract_value(badging, r"(?m)^(?:sdkVersion|minSdkVersion):'(\d+)'") or 0)
        target_sdk = int(self._extract_value(badging, r"targetSdkVersion:'(\d+)'") or 0)
        debuggable = "application-debuggable" in badging if badging else None
        # Which fields badging supplied; the rest are fallbacks that maestroid.analysis.app_identity replaces with
        # the binary manifest's values when it has them.
        extracted = {
            "package_name": self._extract_package_name(badging) is not None,
            "version_name": version_name != "unknown",
            "version_code": version_code != "unknown",
            "min_sdk": min_sdk > 0,
            "target_sdk": target_sdk > 0,
            # apkanalyzer's summary has no debuggable flag; only aapt badging says application-debuggable or not.
            "debuggable": bool(badging) and "package: name=" in badging,
        }
        field_sources = {
            field: "badging" if found else ("file-name" if field == "package_name" else "unknown")
            for field, found in sorted(extracted.items())
        }

        payload: ApkUnpackPayload = {
            "package_name": package_name,
            "version_name": version_name,
            "version_code": version_code,
            "min_sdk": min_sdk,
            "target_sdk": target_sdk,
            "debuggable": debuggable,
            "allow_backup": None,
            "signing": self._extract_signing(signing),
            "signature_verification": signature_verification,
            "field_sources": field_sources,
            "archive_file_count": file_count,
            "tooling": {
                "aapt": {
                    "binary": aapt_bin,
                    "command": badging_command,
                    "executed": bool(badging),
                },
                "apksigner": {
                    "binary": apksigner_bin,
                    "command": signing_command,
                    "executed": bool(signing),
                },
            },
        }

        status = "success" if badging else "partial"
        signature_parts = ["zipfile-inspect"]
        if badging:
            signature_parts.append("manifest-badging")
        if signing:
            signature_parts.append("apksigner-certs")

        return SkillResult(
            status=status,
            structured_payload=payload,
            meta=self._meta("+".join(signature_parts)),
        )

    def _resolve_bin(self, env_name: str, fallback_names: list[str]) -> str | None:
        configured = os.getenv(env_name)
        if configured:
            configured_path = Path(configured)
            if configured_path.exists():
                return configured
            resolved = shutil.which(configured)
            if resolved:
                return resolved
        for name in fallback_names:
            resolved = shutil.which(name)
            if resolved:
                return resolved
        return None

    def _build_badging_command(self, aapt_bin: str | None) -> list[str] | None:
        if not aapt_bin:
            return None
        binary_name = Path(aapt_bin).name
        if binary_name == "apkanalyzer":
            return [aapt_bin, "apk", "summary", str(self.apk_path)]
        return [aapt_bin, "dump", "badging", str(self.apk_path)]

    def _run_optional_command(self, candidates: list[list[str]]) -> str:
        for command in candidates:
            executable = command[0]
            if shutil.which(executable) is None:
                continue
            try:
                completed = subprocess.run(
                    command,
                    capture_output=True,
                    text=True,
                    timeout=30,
                    check=False,
                )
                if completed.returncode == 0:
                    return completed.stdout
            except subprocess.SubprocessError:
                continue
        return ""

    def _verify_signature(self, command: list[str] | None) -> tuple[str, str]:
        """apksigner's output and what it established: verified, does_not_verify (a fact about the APK, e.g. unsigned),
        unavailable (no apksigner) or failed (it could not run: no Java, a crash, a timeout)."""
        if command is None or shutil.which(command[0]) is None:
            return "", "unavailable"
        try:
            completed = subprocess.run(command, capture_output=True, text=True, timeout=30, check=False)
        except (OSError, subprocess.SubprocessError):
            return "", "failed"
        if completed.returncode == 0:
            return completed.stdout, "verified"
        # apksigner exits 1 and prints DOES NOT VERIFY first when it read the APK and rejected its signature.
        first_line = ((completed.stdout or "") + (completed.stderr or "")).lstrip().split("\n", 1)[0].strip()
        return "", "does_not_verify" if first_line == "DOES NOT VERIFY" else "failed"

    def _extract_value(self, text: str, pattern: str) -> str | None:
        if not text:
            return None
        match = re.search(pattern, text)
        if match:
            return match.group(1)
        return None

    def _extract_package_name(self, badging: str) -> str | None:
        package_match = self._extract_value(badging, r"package: name='([^']+)'")
        if package_match:
            return package_match
        summary_match = self._extract_value(badging, r"^([a-zA-Z0-9_.]+)\s+versionCode",)
        return summary_match

    def _extract_signing(self, text: str) -> dict[str, str]:
        cert_subject = self._extract_value(text, r"certificate DN:\s*(.+)") or "unknown"
        cert_issuer = self._extract_value(text, r"Signer #\d+ certificate issuer DN:\s*(.+)") or "unknown"
        cert_sha256 = self._extract_value(text, r"certificate SHA-256 digest:\s*([A-Fa-f0-9:]+)")
        if cert_sha256:
            cert_sha256 = cert_sha256.replace(":", "").lower()
        if not cert_sha256 or len(cert_sha256) != 64:
            cert_sha256 = "0" * 64
        return {
            "cert_subject": cert_subject,
            "cert_issuer": cert_issuer,
            "cert_sha256": cert_sha256,
        }
