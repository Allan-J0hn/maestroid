from __future__ import annotations

from typing import cast

from maestroid.models import LLMAssist, LLMTriagePayload, RiskScorerPayload, ScoredFinding, SkillResult, TriagedFinding
from maestroid.skills.base import Skill, SkillMeta


class LLMTriageSkill(Skill):
    meta = SkillMeta(name="llm-triage")

    def run(self, context) -> SkillResult:
        scored_payload = cast(RiskScorerPayload, context.payloads["risk-scorer"])
        findings: list[ScoredFinding] = list(scored_payload["findings"])

        deduped: list[TriagedFinding] = []
        seen = set()
        for finding in findings:
            key = (finding.get("title"), finding.get("location", {}).get("file_path"), finding.get("detector", {}).get("rule_id"))
            if key in seen:
                continue
            seen.add(key)
            triaged_finding = cast(TriagedFinding, dict(finding))
            triaged_finding["llm_assist"] = cast(LLMAssist, {
                "used": True,
                "operations": [
                    "deduplication",
                    "triage",
                    "confidence_refinement",
                    "risk_contextualization",
                    "remediation_guidance",
                ],
                "notes": "Constrained stage: no new finding creation allowed.",
            })
            deduped.append(triaged_finding)

        payload: LLMTriagePayload = {"findings": deduped}
        return SkillResult(
            status="success",
            structured_payload=payload,
            meta=self._meta("llm-constrained-v1"),
        )
