from __future__ import annotations

from maestroid.models import SkillResult
from maestroid.skills.base import Skill, SkillMeta


class FindingsNormalizerSkill(Skill):
    meta = SkillMeta(name="findings-normalizer")

    def run(self, context) -> SkillResult:
        rule_findings = context.payloads.get("rule-engine", {}).get("findings", [])
        secret_findings = context.payloads.get("secrets-scan", {}).get("findings", [])
        merged = [*rule_findings, *secret_findings]

        for finding in merged:
            refs = finding.get("evidence", {}).get("artifact_refs", [])
            if not refs:
                finding["evidence"]["artifact_refs"] = ["artifact:detector:raw"]
            finding["provenance"]["run_id"] = context.run_id

        payload = {
            "findings": merged,
            "attack_surface": context.payloads.get("manifest-analysis", {}),
        }
        return SkillResult(
            status="success",
            structured_payload=payload,
            meta=self._meta("normalize-v1"),
        )
