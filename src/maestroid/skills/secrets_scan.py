from __future__ import annotations

import hashlib
import importlib
import importlib.metadata
import json
import re
import shutil
import subprocess
from pathlib import Path

from maestroid.models import SkillResult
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
        findings = []
        tooling: dict[str, dict] = {}

        secret_rules = [
            {
                "rule_id": "MST-SECRET-001",
                "title": "Potential hardcoded credential",
                "pattern": re.compile(r"(?i)(api[_-]?key|secret|token|password)\s*[:=]\s*['\"][^'\"]{8,}['\"]"),
                "severity": "high",
                "confidence": 0.82,
                "cwe": ["CWE-798"],
            },
            {
                "rule_id": "MST-SECRET-002",
                "title": "Potential AWS access key",
                "pattern": re.compile(r"AKIA[0-9A-Z]{16}"),
                "severity": "high",
                "confidence": 0.95,
                "cwe": ["CWE-798"],
            },
            {
                "rule_id": "MST-SECRET-003",
                "title": "Potential private key material",
                "pattern": re.compile(r"-----BEGIN (RSA|EC|DSA|OPENSSH) PRIVATE KEY-----"),
                "severity": "critical",
                "confidence": 0.98,
                "cwe": ["CWE-321"],
            },
        ]

        source_files = []
        if source_root.exists():
            source_files = sorted(
                [path for path in source_root.rglob("*") if path.is_file() and path.suffix in {".java", ".kt", ".xml", ".txt", ".properties"}]
            )

        for source_file in source_files:
            rel_path = str(source_file.relative_to(source_root))
            class_name = ".".join(source_file.relative_to(source_root).with_suffix("").parts)
            lines = source_file.read_text(encoding="utf-8", errors="ignore").splitlines()
            for line_number, line in enumerate(lines, start=1):
                for rule in secret_rules:
                    if not rule["pattern"].search(line):
                        continue
                    findings.append(
                        self._build_finding(
                            context=context,
                            rule=rule,
                            rel_path=rel_path,
                            class_name=class_name,
                            line_number=line_number,
                            snippet=line.strip()[:300],
                        )
                    )

        if self.enable_obfuscan and source_root.exists():
            obfuscan_findings, obfuscan_tooling = self._run_obfuscan(source_root, context)
            findings.extend(obfuscan_findings)
            tooling["obfuscan"] = obfuscan_tooling

        findings = self._dedupe_findings(findings)

        payload = {
            "findings": findings,
            "ruleset": "baseline-secrets-v2",
            "notes": "Deterministic regex-based secrets scanner with optional apk-obfuscan enrichment.",
            "tooling": tooling,
        }
        return SkillResult(
            status="success" if source_files else "partial",
            structured_payload=payload,
            meta=self._meta("secrets-scan-regex+obfuscan-v1"),
        )

    def _run_obfuscan(self, source_root: Path, context) -> tuple[list[dict], dict]:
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
        findings = [self._obfuscan_to_finding(context, item) for item in parsed]
        return findings, {
            "binary": resolved,
            "command": command,
            "executed": True,
            "status": "success",
            "integration": "cli",
            "returncode": completed.returncode,
            "raw_findings": len(parsed),
            "normalized_findings": len(findings),
        }

    def _run_obfuscan_module(self, source_root: Path, context) -> tuple[list[dict], dict | None]:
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
                findings = [self._obfuscan_to_finding(context, item) for item in parsed]
                module_version = self._resolve_module_version(module_name, module)
                return findings, {
                    "module": module_name,
                    "module_version": module_version,
                    "module_file": getattr(module, "__file__", None),
                    "executed": True,
                    "status": "success",
                    "integration": "python-module",
                    "raw_findings": len(parsed),
                    "normalized_findings": len(findings),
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

    def _obfuscan_to_finding(self, context, item: dict) -> dict:
        rel_path = str(item.get("file") or item.get("path") or "unknown")
        line_number = int(item.get("line") or item.get("line_start") or 1)
        secret_type = str(item.get("type") or item.get("secret_type") or "potential-secret")
        snippet = str(item.get("snippet") or item.get("match") or item.get("value") or "")[:300]
        confidence = self._normalize_confidence(item.get("confidence"))
        severity = "high" if confidence >= 0.85 else "medium" if confidence >= 0.65 else "low"

        class_name = ".".join(Path(rel_path).with_suffix("").parts) if rel_path != "unknown" else "unknown"
        seed = f"OBS-{secret_type}:{rel_path}:{line_number}:{snippet}"
        finding_id = f"secret-{hashlib.sha1(seed.encode('utf-8')).hexdigest()[:12]}"

        return {
            "finding_id": finding_id,
            "title": f"Potential hardcoded secret ({secret_type})",
            "description": f"apk-obfuscan detected potential secret of type {secret_type}.",
            "category": "hardcoded-secrets",
            "severity": severity,
            "confidence": confidence,
            "risk_score": 0.0,
            "detector": {
                "tool": "secrets-scan",
                "rule_id": f"OBS-SECRET-{secret_type.upper().replace('-', '_')}",
                "deterministic": True,
                "engine_version": "0.2.0",
            },
            "component": {
                "name": class_name,
                "type": "code",
            },
            "location": {
                "file_path": rel_path,
                "class_name": class_name,
                "method_name": "unknown",
                "line_start": line_number,
                "line_end": line_number,
            },
            "evidence": {
                "summary": f"apk-obfuscan matched {secret_type} pattern.",
                "code_snippet": snippet,
                "artifact_refs": ["artifact:obfuscan-secrets:raw"],
            },
            "owasp": {
                "masvs": ["MASVS-STORAGE"],
                "maswe": ["MASWE-0005"],
                "mobile_top10": ["M2"],
                "cwe": ["CWE-798"],
            },
            "llm_assist": {
                "used": False,
                "operations": [],
                "notes": "",
            },
            "remediation": {
                "summary": "Move secrets out of client code and rotate any exposed credentials.",
                "steps": [
                    "Remove hardcoded secret from app code/resources.",
                    "Retrieve credentials from a secure backend at runtime.",
                    "Rotate potentially exposed tokens or keys.",
                ],
                "references": ["https://mas.owasp.org/"],
            },
            "provenance": {
                "run_id": context.run_id,
                "skill": "secrets-scan",
                "artifact_id": "artifact:obfuscan-secrets:raw",
                "parent_artifacts": [],
            },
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

    def _dedupe_findings(self, findings: list[dict]) -> list[dict]:
        deduped: dict[tuple[str, str, int], dict] = {}
        for finding in findings:
            location = finding.get("location", {})
            key = (
                str(finding.get("title", "")),
                str(location.get("file_path", "")),
                int(location.get("line_start", 1)),
            )
            existing = deduped.get(key)
            if existing is None:
                deduped[key] = finding
                continue
            if float(finding.get("confidence", 0.0)) > float(existing.get("confidence", 0.0)):
                deduped[key] = finding
        return sorted(
            deduped.values(),
            key=lambda item: (
                str(item.get("location", {}).get("file_path", "")),
                int(item.get("location", {}).get("line_start", 1)),
                str(item.get("title", "")),
            ),
        )

    def _build_finding(
        self,
        context,
        rule: dict,
        rel_path: str,
        class_name: str,
        line_number: int,
        snippet: str,
    ) -> dict:
        seed = f"{rule['rule_id']}:{rel_path}:{line_number}:{snippet}"
        finding_id = f"secret-{hashlib.sha1(seed.encode('utf-8')).hexdigest()[:12]}"
        return {
            "finding_id": finding_id,
            "title": rule["title"],
            "description": rule["title"],
            "category": "hardcoded-secrets",
            "severity": rule["severity"],
            "confidence": rule["confidence"],
            "risk_score": 0.0,
            "detector": {
                "tool": "secrets-scan",
                "rule_id": rule["rule_id"],
                "deterministic": True,
                "engine_version": "0.2.0",
            },
            "component": {
                "name": class_name,
                "type": "code",
            },
            "location": {
                "file_path": rel_path,
                "class_name": class_name,
                "method_name": "unknown",
                "line_start": line_number,
                "line_end": line_number,
            },
            "evidence": {
                "summary": f"Pattern matched for {rule['rule_id']}.",
                "code_snippet": snippet,
                "artifact_refs": ["artifact:secrets-scan:raw"],
            },
            "owasp": {
                "masvs": ["MASVS-STORAGE"],
                "maswe": ["MASWE-0005"],
                "mobile_top10": ["M2"],
                "cwe": rule["cwe"],
            },
            "llm_assist": {
                "used": False,
                "operations": [],
                "notes": "",
            },
            "remediation": {
                "summary": "Move secrets to a secure backend or runtime provisioning mechanism.",
                "steps": [
                    "Remove hardcoded secret from source/bundle.",
                    "Rotate potentially exposed credentials.",
                ],
                "references": ["https://mas.owasp.org/"],
            },
            "provenance": {
                "run_id": context.run_id,
                "skill": "secrets-scan",
                "artifact_id": "artifact:secrets-scan:raw",
                "parent_artifacts": [],
            },
        }
