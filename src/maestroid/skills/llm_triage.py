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
            # finding_id hashes rule, file, line and evidence. A coarser key merges distinct
            # findings, e.g. every manifest finding shares file_path "AndroidManifest.xml".
            key = finding.get("finding_id")
            if key in seen:
                continue
            seen.add(key)
            triaged_finding = cast(TriagedFinding, dict(finding))
            # No LLM runs in this stage; deduplication is deterministic and not an LLM operation.
            triaged_finding["llm_assist"] = cast(LLMAssist, {"used": False, "operations": [], "notes": ""})
            deduped.append(triaged_finding)

        payload: LLMTriagePayload = {"findings": deduped}
        return SkillResult(
            status="success",
            produced_artifact_refs=["artifact:llm-triage:triaged"],
            structured_payload=payload,
            meta=self._meta("dedup-finding-id-v1"),
        )
