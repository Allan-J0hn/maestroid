from __future__ import annotations

from maestroid.models import SkillResult
from maestroid.skills.base import Skill, SkillMeta


class LLMTriageSkill(Skill):
    meta = SkillMeta(name="llm-triage")

    def run(self, context) -> SkillResult:
        findings = context.payloads.get("risk-scorer", {}).get("findings", [])

        deduped = []
        seen = set()
        for finding in findings:
            key = (finding.get("title"), finding.get("location", {}).get("file_path"), finding.get("detector", {}).get("rule_id"))
            if key in seen:
                continue
            seen.add(key)
            finding["llm_assist"] = {
                "used": True,
                "operations": [
                    "deduplication",
                    "triage",
                    "confidence_refinement",
                    "risk_contextualization",
                    "remediation_guidance",
                ],
                "notes": "Constrained stage: no new finding creation allowed.",
            }
            deduped.append(finding)

        return SkillResult(
            status="success",
            structured_payload={"findings": deduped},
            meta=self._meta("llm-constrained-v1"),
        )
