from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path

from maestroid.models import SkillResult
from maestroid.skills.base import Skill, SkillMeta


class RuleEngineSkill(Skill):
    meta = SkillMeta(name="rule-engine")

    def run(self, context) -> SkillResult:
        loaded_pack = self._load_rule_pack()
        rules = loaded_pack["compiled_rules"]
        rules_by_id = loaded_pack["rules_by_id"]
        ruleset_name = f"{loaded_pack['pack_id']}@{loaded_pack['version']}"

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
                    if rule.get("scope") != "code":
                        continue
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

        findings.extend(self._manifest_findings(context, rules_by_id))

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
            "ruleset": ruleset_name,
        }
        return SkillResult(
            status="success" if source_files else "partial",
            structured_payload=payload,
            meta=self._meta("rule-engine-pack-v1"),
        )

    def _load_rule_pack(self) -> dict:
        repo_root = Path(__file__).resolve().parents[3]
        pack_path = repo_root / "rules" / "rule-pack-v1.json"
        pack = json.loads(pack_path.read_text(encoding="utf-8"))
        raw_rules = pack.get("rules", [])
        compiled_rules = []
        rules_by_id = {}

        for raw_rule in raw_rules:
            rule = dict(raw_rule)
            scope = rule.get("scope", "code")
            if scope == "code":
                flags = 0
                for flag_name in rule.get("flags", []):
                    if flag_name == "IGNORECASE":
                        flags |= re.IGNORECASE
                rule["pattern"] = re.compile(rule["pattern"], flags)
            compiled_rules.append(rule)
            rules_by_id[rule["rule_id"]] = rule

        return {
            "pack_id": pack.get("pack_id", "rule-pack"),
            "version": pack.get("version", "unknown"),
            "compiled_rules": compiled_rules,
            "rules_by_id": rules_by_id,
        }

    def _manifest_findings(self, context, rules_by_id: dict[str, dict]) -> list[dict]:
        findings = []
        manifest = context.payloads.get("manifest-analysis", {})
        cleartext = manifest.get("cleartext_traffic_permitted")
        cleartext_rule = rules_by_id.get("MST-NET-001")
        export_rule = rules_by_id.get("MST-EXPORT-001")
        if cleartext is True:
            if cleartext_rule is None:
                return findings
            findings.append(
                self._build_finding(
                    context=context,
                    rule=cleartext_rule,
                    file_path="AndroidManifest.xml",
                    class_name="Application",
                    line_number=1,
                    snippet="android:usesCleartextTraffic=\"true\"",
                )
            )

        for component in manifest.get("exported_components", []):
            if component.get("exported") and not component.get("permission"):
                if export_rule is None:
                    continue
                findings.append(
                    self._build_finding(
                        context=context,
                        rule=export_rule,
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
