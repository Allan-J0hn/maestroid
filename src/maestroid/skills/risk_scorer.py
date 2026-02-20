from __future__ import annotations

from maestroid.models import SkillResult
from maestroid.skills.base import Skill, SkillMeta


SEVERITY_TO_SCORE = {
    "info": 1.0,
    "low": 3.0,
    "medium": 5.5,
    "high": 8.0,
    "critical": 9.5,
}


class RiskScorerSkill(Skill):
    meta = SkillMeta(name="risk-scorer")

    def run(self, context) -> SkillResult:
        findings = context.payloads.get("findings-normalizer", {}).get("findings", [])
        for finding in findings:
            severity = finding.get("severity", "info")
            confidence = float(finding.get("confidence", 0.0))
            base = SEVERITY_TO_SCORE.get(severity, 1.0)
            finding["risk_score"] = round(base * max(0.1, confidence), 2)
        return SkillResult(
            status="success",
            structured_payload={"findings": findings},
            meta=self._meta("risk-score-v1"),
        )
