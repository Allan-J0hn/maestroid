from __future__ import annotations

import hashlib
import re
from pathlib import Path

from maestroid.models import SkillResult
from maestroid.skills.base import Skill, SkillMeta


class RuleEngineSkill(Skill):
    meta = SkillMeta(name="rule-engine")

    def run(self, context) -> SkillResult:
        rules = [
            {
                "rule_id": "MST-WEBVIEW-001",
                "title": "WebView JavaScript enabled",
                "pattern": re.compile(r"setJavaScriptEnabled\s*\(\s*true\s*\)"),
                "category": "webview",
                "severity": "medium",
                "confidence": 0.85,
                "owasp": {"masvs": ["MASVS-PLATFORM"], "maswe": ["MASWE-0030"], "mobile_top10": ["M1"], "cwe": ["CWE-79"]},
                "remediation": "Disable JavaScript unless strictly required and constrain content sources.",
            },
            {
                "rule_id": "MST-WEBVIEW-002",
                "title": "addJavascriptInterface usage",
                "pattern": re.compile(r"addJavascriptInterface\s*\("),
                "category": "webview",
                "severity": "high",
                "confidence": 0.9,
                "owasp": {"masvs": ["MASVS-PLATFORM"], "maswe": ["MASWE-0031"], "mobile_top10": ["M1"], "cwe": ["CWE-749"]},
                "remediation": "Avoid exposing Java interfaces to untrusted WebView content.",
            },
            {
                "rule_id": "MST-CRYPTO-001",
                "title": "Weak cryptographic algorithm usage",
                "pattern": re.compile(r"MessageDigest\.getInstance\s*\(\s*\"(MD5|SHA-1)\"\s*\)"),
                "category": "crypto",
                "severity": "high",
                "confidence": 0.92,
                "owasp": {"masvs": ["MASVS-CRYPTO"], "maswe": ["MASWE-0013"], "mobile_top10": ["M5"], "cwe": ["CWE-327"]},
                "remediation": "Use SHA-256 or stronger approved algorithms.",
            },
            {
                "rule_id": "MST-RANDOM-001",
                "title": "Potential weak random number usage",
                "pattern": re.compile(r"new\s+Random\s*\("),
                "category": "crypto",
                "severity": "medium",
                "confidence": 0.72,
                "owasp": {"masvs": ["MASVS-CRYPTO"], "maswe": ["MASWE-0011"], "mobile_top10": ["M5"], "cwe": ["CWE-338"]},
                "remediation": "Use SecureRandom for security-sensitive values.",
            },
            {
                "rule_id": "MST-FILE-001",
                "title": "Insecure file mode usage",
                "pattern": re.compile(r"MODE_WORLD_(READABLE|WRITABLE)"),
                "category": "storage",
                "severity": "high",
                "confidence": 0.88,
                "owasp": {"masvs": ["MASVS-STORAGE"], "maswe": ["MASWE-0007"], "mobile_top10": ["M2"], "cwe": ["CWE-732"]},
                "remediation": "Use app-private storage and scoped permissions.",
            },
        ]

        findings = []
        source_root = Path(context.payloads.get("decompile-analysis", {}).get("source_root", ""))
        source_files = []
        if source_root.exists():
            source_files = sorted(
                [path for path in source_root.rglob("*") if path.is_file() and path.suffix in {".java", ".kt"}]
            )

        for source_file in source_files:
            rel_path = str(source_file.relative_to(source_root))
            class_name = ".".join(source_file.relative_to(source_root).with_suffix("").parts)
            lines = source_file.read_text(encoding="utf-8", errors="ignore").splitlines()
            for line_index, line in enumerate(lines, start=1):
                for rule in rules:
                    if not rule["pattern"].search(line):
                        continue
                    findings.append(
                        self._build_finding(
                            context=context,
                            rule=rule,
                            file_path=rel_path,
                            class_name=class_name,
                            line_number=line_index,
                            snippet=line.strip()[:300],
                        )
                    )

        findings.extend(self._manifest_findings(context))

        deduped = []
        seen = set()
        for finding in findings:
            key = (finding["detector"]["rule_id"], finding["location"]["file_path"], finding["location"]["line_start"])
            if key in seen:
                continue
            seen.add(key)
            deduped.append(finding)

        payload = {
            "findings": deduped,
            "ruleset": "baseline-mobile-static-v2",
        }
        return SkillResult(
            status="success" if source_files else "partial",
            structured_payload=payload,
            meta=self._meta("rule-engine-regex-v1"),
        )

    def _manifest_findings(self, context) -> list[dict]:
        findings = []
        manifest = context.payloads.get("manifest-analysis", {})
        cleartext = manifest.get("cleartext_traffic_permitted")
        if cleartext is True:
            findings.append(
                self._build_finding(
                    context=context,
                    rule={
                        "rule_id": "MST-NET-001",
                        "title": "Cleartext traffic permitted",
                        "category": "network-security",
                        "severity": "medium",
                        "confidence": 0.9,
                        "owasp": {"masvs": ["MASVS-NETWORK"], "maswe": ["MASWE-0050"], "mobile_top10": ["M5"], "cwe": ["CWE-319"]},
                        "remediation": "Disable cleartext traffic and use TLS for all endpoints.",
                    },
                    file_path="AndroidManifest.xml",
                    class_name="Application",
                    line_number=1,
                    snippet="android:usesCleartextTraffic=\"true\"",
                )
            )

        for component in manifest.get("exported_components", []):
            if component.get("exported") and not component.get("permission"):
                findings.append(
                    self._build_finding(
                        context=context,
                        rule={
                            "rule_id": "MST-EXPORT-001",
                            "title": "Exported component without permission",
                            "category": "component-exposure",
                            "severity": "high",
                            "confidence": 0.86,
                            "owasp": {"masvs": ["MASVS-PLATFORM"], "maswe": ["MASWE-0064"], "mobile_top10": ["M1"], "cwe": ["CWE-926"]},
                            "remediation": "Set explicit permission or disable export unless required.",
                        },
                        file_path="AndroidManifest.xml",
                        class_name=component.get("name", "unknown"),
                        line_number=1,
                        snippet=str(component),
                        component_name=component.get("name"),
                    )
                )
        return findings

    def _build_finding(
        self,
        context,
        rule: dict,
        file_path: str,
        class_name: str,
        line_number: int,
        snippet: str,
        component_name: str | None = None,
    ) -> dict:
        finding_seed = f"{rule['rule_id']}:{file_path}:{line_number}:{snippet}"
        finding_id = f"rule-{hashlib.sha1(finding_seed.encode('utf-8')).hexdigest()[:12]}"
        return {
            "finding_id": finding_id,
            "title": rule["title"],
            "description": rule["title"],
            "category": rule["category"],
            "severity": rule["severity"],
            "confidence": rule["confidence"],
            "risk_score": 0.0,
            "detector": {
                "tool": "rule-engine",
                "rule_id": rule["rule_id"],
                "deterministic": True,
                "engine_version": "0.2.0",
            },
            "component": {
                "name": component_name or class_name,
                "type": "code" if file_path != "AndroidManifest.xml" else "manifest",
            },
            "location": {
                "file_path": file_path,
                "class_name": class_name,
                "method_name": "unknown",
                "line_start": line_number,
                "line_end": line_number,
            },
            "evidence": {
                "summary": f"Pattern matched for {rule['rule_id']}.",
                "code_snippet": snippet,
                "artifact_refs": ["artifact:rule-engine:raw"],
            },
            "owasp": rule["owasp"],
            "llm_assist": {
                "used": False,
                "operations": [],
                "notes": "",
            },
            "remediation": {
                "summary": rule["remediation"],
                "steps": [rule["remediation"]],
                "references": ["https://mas.owasp.org/"],
            },
            "provenance": {
                "run_id": context.run_id,
                "skill": "rule-engine",
                "artifact_id": "artifact:rule-engine:raw",
                "parent_artifacts": [],
            },
        }
