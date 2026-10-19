from __future__ import annotations

import importlib
import importlib.metadata
import json
import re
import shutil
import subprocess
from pathlib import Path
from typing import cast

from maestroid.analysis import AnalysisBundle
from maestroid.analysis.ownership import default_library_list
from maestroid.analysis.source_layout import display_name_for_path
from maestroid.detectors import DetectorFamily, DetectorRuntime, build_secrets_registry
from maestroid.detectors.contracts import SecretPatternMatch
from maestroid.models import SecretMatch, SecretsScanPayload, SkillResult
from maestroid.skills.base import Skill, SkillMeta


class SecretsScanSkill(Skill):
    meta = SkillMeta(name="secrets-scan")

    def __init__(
        self,
        enable_obfuscan: bool = False,
        obfuscan_command: tuple[str, ...] | None = None,
    ) -> None:
        self.enable_obfuscan = enable_obfuscan
        self.obfuscan_command = obfuscan_command

    def run(self, context) -> SkillResult:
        source_root = Path(context.payloads.get("decompile-analysis", {}).get("source_root", ""))
        bundle = AnalysisBundle.from_context(context)
        runtime = DetectorRuntime(build_secrets_registry())
        execution = runtime.run_family(bundle, DetectorFamily.SECRETS)
        matches: list[SecretMatch] = [self._to_secret_match(match) for match in execution.matches]
        tooling: dict[str, dict] = {"ownership_library_list": default_library_list().provenance()}

        if self.enable_obfuscan and source_root.exists():
            obfuscan_matches, obfuscan_tooling = self._run_obfuscan(source_root, context)
            matches.extend(obfuscan_matches)
            tooling["obfuscan"] = obfuscan_tooling

        matches = self._dedupe_matches(matches)

        payload: SecretsScanPayload = {
            "matches": matches,
            "ruleset": "baseline-secrets-v2",
            "notes": "Deterministic regex-based secrets scanner with optional apk-obfuscan enrichment.",
            "tooling": tooling,
        }
        return SkillResult(
            status="success" if bundle.text_inventory.files else "partial",
            produced_artifact_refs=["artifact:secrets-scan:raw"],
            structured_payload=payload,
            meta=self._meta("secrets-scan-regex+obfuscan-v1"),
        )

    def _to_secret_match(self, match: SecretPatternMatch) -> SecretMatch:
        location = match["primary_location"]
        return {
            "title": match["title"],
            "description": match["description"],
            "severity": match["severity"],
            "confidence": match["confidence"],
            "rule_id": match["rule_id"],
            "file_path": location["file_path"],
            "class_name": location["class_name"],
            "line_number": location["line_start"],
            "snippet": match["snippet"],
            "owasp": cast(dict[str, list[str]], match["owasp"]),
            "remediation_summary": match["remediation_summary"],
            "remediation_steps": list(match["remediation_steps"]),
            "artifact_id": match["artifact_id"],
            "engine_version": match["engine_version"],
            "evidence_summary": match["evidence_summary"],
        }

    def _run_obfuscan(self, source_root: Path, context) -> tuple[list[SecretMatch], dict]:
        module_findings, module_tooling = self._run_obfuscan_module(source_root, context)
        if module_tooling is not None:
            return module_findings, module_tooling

        command = list(self.obfuscan_command) if self.obfuscan_command else [
            "apk-obfuscan",
            "scan",
            "--path",
            str(source_root),
            "--format",
            "json",
        ]
        executable = command[0] if command else "apk-obfuscan"
        resolved = shutil.which(executable)
        if not resolved:
            return [], {
                "binary": executable,
                "command": command,
                "executed": False,
                "status": "missing",
                "notes": "apk-obfuscan not found on PATH",
            }

        command[0] = resolved
        try:
            completed = subprocess.run(
                command,
                capture_output=True,
                text=True,
                timeout=180,
                check=False,
            )
        except subprocess.SubprocessError as exc:
            return [], {
                "binary": resolved,
                "command": command,
                "executed": True,
                "status": "error",
                "notes": str(exc),
            }

        output = (completed.stdout or "").strip()
        if completed.returncode not in {0, 1}:
            return [], {
                "binary": resolved,
                "command": command,
                "executed": True,
                "status": "failed",
                "returncode": completed.returncode,
                "notes": (completed.stderr or "").strip()[:500],
            }

        parsed = self._parse_obfuscan_payload(output)
        matches = [self._obfuscan_to_match(context, item) for item in parsed]
        return matches, {
            "binary": resolved,
            "command": command,
            "executed": True,
            "status": "success",
            "integration": "cli",
            "returncode": completed.returncode,
            "raw_findings": len(parsed),
            "normalized_findings": len(matches),
        }

    def _run_obfuscan_module(self, source_root: Path, context) -> tuple[list[SecretMatch], dict | None]:
        module_names = ["apk_obfuscan", "obfuscan"]
        for module_name in module_names:
            try:
                module = importlib.import_module(module_name)
            except ModuleNotFoundError:
                continue
            except Exception as exc:
                return [], {
                    "module": module_name,
                    "executed": False,
                    "status": "error",
                    "integration": "python-module",
                    "notes": str(exc),
                }

            try:
                payload = self._execute_obfuscan_module(module, source_root)
                parsed = self._parse_obfuscan_payload(payload)
                matches = [self._obfuscan_to_match(context, item) for item in parsed]
                module_version = self._resolve_module_version(module_name, module)
                return matches, {
                    "module": module_name,
                    "module_version": module_version,
                    "module_file": getattr(module, "__file__", None),
                    "executed": True,
                    "status": "success",
                    "integration": "python-module",
                    "raw_findings": len(parsed),
                    "normalized_findings": len(matches),
                }
            except Exception as exc:
                return [], {
                    "module": module_name,
                    "executed": True,
                    "status": "error",
                    "integration": "python-module",
                    "notes": str(exc),
                }

        return [], None

    def _resolve_module_version(self, module_name: str, module) -> str | None:
        module_version = getattr(module, "__version__", None)
        if isinstance(module_version, str) and module_version.strip():
            return module_version.strip()
        try:
            return importlib.metadata.version(module_name)
        except importlib.metadata.PackageNotFoundError:
            return None
        except Exception:
            return None

    def _execute_obfuscan_module(self, module, source_root: Path):
        candidate_functions = ["scan", "scan_path", "run", "run_scan", "analyze"]
        for function_name in candidate_functions:
            function = getattr(module, function_name, None)
            if not callable(function):
                continue

            call_patterns = [
                lambda: function(str(source_root), format="json"),
                lambda: function(path=str(source_root), format="json"),
                lambda: function(str(source_root)),
                lambda: function(path=str(source_root)),
                lambda: function(source_root),
            ]
            for call in call_patterns:
                try:
                    return call()
                except TypeError:
                    continue

        scanner_class = getattr(module, "Scanner", None)
        if scanner_class is not None:
            scanner = scanner_class()
            for method_name in ["scan", "scan_path", "run"]:
                method = getattr(scanner, method_name, None)
                if not callable(method):
                    continue
                for call in [
                    lambda: method(str(source_root), format="json"),
                    lambda: method(path=str(source_root), format="json"),
                    lambda: method(str(source_root)),
                    lambda: method(path=str(source_root)),
                ]:
                    try:
                        return call()
                    except TypeError:
                        continue

        raise RuntimeError("No compatible scan function found in apk-obfuscan module")

    def _parse_obfuscan_payload(self, payload) -> list[dict]:
        if payload is None:
            return []

        if isinstance(payload, str):
            if not payload.strip():
                return []
            try:
                payload = json.loads(payload)
            except json.JSONDecodeError:
                return []

        if isinstance(payload, list):
            return [item for item in payload if isinstance(item, dict)]
        if isinstance(payload, dict):
            for key in ["results", "findings", "secrets", "matches"]:
                value = payload.get(key)
                if isinstance(value, list):
                    return [item for item in value if isinstance(item, dict)]
        return []

    def _obfuscan_to_match(self, context, item: dict) -> SecretMatch:
        rel_path = str(item.get("file") or item.get("path") or "unknown")
        line_number = int(item.get("line") or item.get("line_start") or 1)
        secret_type = str(item.get("type") or item.get("secret_type") or "potential-secret")
        snippet = str(item.get("snippet") or item.get("match") or item.get("value") or "")[:300]
        confidence = self._normalize_confidence(item.get("confidence"))
        severity = "high" if confidence >= 0.85 else "medium" if confidence >= 0.65 else "low"

        class_name = display_name_for_path(rel_path) if rel_path != "unknown" else "unknown"
        return {
            "title": f"Potential hardcoded secret ({secret_type})",
            "description": f"apk-obfuscan detected potential secret of type {secret_type}.",
            "severity": severity,
            "confidence": confidence,
            "rule_id": f"OBS-SECRET-{secret_type.upper().replace('-', '_')}",
            "file_path": rel_path,
            "class_name": class_name,
            "line_number": line_number,
            "snippet": snippet,
            "owasp": {
                "masvs": ["MASVS-STORAGE"],
                "maswe": ["MASWE-0005"],
                "mobile_top10": ["M2"],
                "cwe": ["CWE-798"],
            },
            "remediation_summary": "Move secrets out of client code and rotate any exposed credentials.",
            "remediation_steps": [
                "Remove hardcoded secret from app code/resources.",
                "Retrieve credentials from a secure backend at runtime.",
                "Rotate potentially exposed tokens or keys.",
            ],
            "artifact_id": "artifact:obfuscan-secrets:raw",
            "engine_version": "0.2.0",
            "evidence_summary": f"apk-obfuscan matched {secret_type} pattern.",
        }

    def _normalize_confidence(self, value) -> float:
        if isinstance(value, (int, float)):
            return float(min(1.0, max(0.1, value)))
        if isinstance(value, str):
            lowered = value.lower().strip()
            if lowered in {"high", "strong"}:
                return 0.9
            if lowered in {"medium", "med", "moderate"}:
                return 0.75
            if lowered in {"low", "weak"}:
                return 0.55
            try:
                parsed = float(lowered)
                return float(min(1.0, max(0.1, parsed)))
            except ValueError:
                return 0.75
        return 0.75

    def _dedupe_matches(self, matches: list[SecretMatch]) -> list[SecretMatch]:
        deduped: dict[tuple[str, str, int], SecretMatch] = {}
        for match in matches:
            key = (
                str(match.get("title", "")),
                str(match.get("file_path", "")),
                int(match.get("line_number", 1)),
            )
            existing = deduped.get(key)
            if existing is None:
                deduped[key] = match
                continue
            if float(match.get("confidence", 0.0)) > float(existing.get("confidence", 0.0)):
                deduped[key] = match
        return sorted(
            deduped.values(),
            key=lambda item: (
                str(item.get("file_path", "")),
                int(item.get("line_number", 1)),
                str(item.get("title", "")),
            ),
        )

