from __future__ import annotations

from pathlib import Path
from typing import cast

from maestroid.analysis import AnalysisBundle
from maestroid.detectors import DetectorRuntime, build_rule_engine_registry, build_rule_engine_registry_from_pack, load_rule_family_packs
from maestroid.detectors.contracts import ApiMisuseMatch, ManifestPolicyMatch, PatternRuleMatch
from maestroid.models import RuleEnginePayload, RuleMatch, SkillResult
from maestroid.skills.base import Skill, SkillMeta


class RuleEngineSkill(Skill):
    meta = SkillMeta(name="rule-engine")

    def __init__(
        self,
        rule_pack_path: Path | None = None,
        static_rule_families: tuple[str, ...] | None = None,
    ) -> None:
        self.rule_pack_path = rule_pack_path
        self.static_rule_families = static_rule_families

    def run(self, context) -> SkillResult:
        registry, loaded_pack = self._build_runtime_registry()
        ruleset_name = f"{loaded_pack['pack_id']}@{loaded_pack['version']}"
        bundle = AnalysisBundle.from_context(context)
        runtime = DetectorRuntime(registry)
        executions = runtime.run_all(bundle)

        matches: list[RuleMatch] = []
        for execution in executions:
            for raw_match in execution.matches:
                matches.append(self._to_rule_match(raw_match))

        deduped = []
        seen = set()
        for match in matches:
            # Manifest matches all sit at AndroidManifest.xml:1, so the class name tells components apart.
            key = (match["rule_id"], match["file_path"], match["line_number"], match["class_name"])
            if key in seen:
                continue
            seen.add(key)
            deduped.append(match)

        payload: RuleEnginePayload = {
            "matches": deduped,
            "ruleset": ruleset_name,
        }
        return SkillResult(
            status="success" if bundle.code_index.files else "partial",
            produced_artifact_refs=["artifact:rule-engine:raw"],
            structured_payload=payload,
            meta=self._meta("rule-engine-pack-v1"),
        )

    def _build_runtime_registry(self):
        if self.static_rule_families:
            loaded_pack = load_rule_family_packs(self.static_rule_families)
            return build_rule_engine_registry_from_pack(loaded_pack)
        return build_rule_engine_registry(self.rule_pack_path)

    def _to_rule_match(self, raw_match: PatternRuleMatch | ManifestPolicyMatch | ApiMisuseMatch) -> RuleMatch:
        location = raw_match["primary_location"]
        return {
            "title": raw_match["title"],
            "category": raw_match["category"],
            "severity": raw_match["severity"],
            "confidence": raw_match["confidence"],
            "rule_id": raw_match["rule_id"],
            "engine_version": raw_match.get("engine_version", "0.2.0"),
            "file_path": location["file_path"],
            "class_name": location["class_name"],
            "method_name": location["method_name"],
            "line_number": location["line_start"],
            "snippet": raw_match.get("snippet", raw_match["summary"]),
            "component_name": raw_match.get("component_name"),
            "owasp": cast(dict[str, list[str]], raw_match["owasp"]),
            "remediation": raw_match["remediation"],
        }
