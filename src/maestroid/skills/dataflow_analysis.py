from __future__ import annotations

from maestroid.models import SkillResult
from maestroid.skills.base import Skill, SkillMeta


class DataflowAnalysisSkill(Skill):
    meta = SkillMeta(name="dataflow-analysis")

    def run(self, context) -> SkillResult:
        payload = {
            "flows": [],
            "sources": ["user_input", "intent", "external_storage", "ipc", "network_response"],
            "sinks": ["network", "logs", "files", "third_party_sdk"],
            "notes": "FlowDroid adapter not connected in scaffold mode.",
        }
        return SkillResult(
            status="partial",
            structured_payload=payload,
            meta=self._meta("flowdroid-stub"),
        )
