from __future__ import annotations

import hashlib
import re
from pathlib import Path

from maestroid.models import SkillResult
from maestroid.skills.base import Skill, SkillMeta


class SecretsScanSkill(Skill):
    meta = SkillMeta(name="secrets-scan")

    def run(self, context) -> SkillResult:
        source_root = Path(context.payloads.get("decompile-analysis", {}).get("source_root", ""))
        findings = []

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

        payload = {
            "findings": findings,
            "ruleset": "baseline-secrets-v2",
            "notes": "Deterministic regex-based secrets scanner.",
        }
        return SkillResult(
            status="success" if source_files else "partial",
            structured_payload=payload,
            meta=self._meta("secrets-scan-regex-v1"),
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
