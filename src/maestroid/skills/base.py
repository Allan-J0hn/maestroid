from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Protocol

from maestroid.models import RunContext, SkillResult


@dataclass(frozen=True)
class SkillMeta:
    name: str
    version: str = "0.1.0"


class Skill:
    meta: SkillMeta

    def run(self, context: RunContext) -> SkillResult:
        raise NotImplementedError

    def _meta(self, command_signature: str) -> dict[str, str]:
        now = datetime.now(timezone.utc).isoformat()
        return {
            "tool_name": self.meta.name,
            "tool_version": self.meta.version,
            "command_signature": command_signature,
            "started_at": now,
            "ended_at": now,
        }


class RunnableSkill(Protocol):
    def run(self, context: RunContext) -> SkillResult:
        ...
