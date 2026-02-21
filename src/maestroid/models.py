from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


@dataclass
class Artifact:
    artifact_id: str
    name: str
    path: str
    digest: str


@dataclass
class SkillResult:
    status: str
    produced_artifact_refs: list[str] = field(default_factory=list)
    structured_payload: dict[str, Any] = field(default_factory=dict)
    meta: dict[str, Any] = field(default_factory=dict)


@dataclass
class RunContext:
    run_id: str
    apk_sha256: str
    workspace: str
    output_dir: str
    allow_network: bool
    enable_dataflow: bool
    strict_tools: bool
    exploitability_profile: str = "default"
    exploitability_policy_path: str = "rules/exploitability-policy-v1.json"
    artifacts: dict[str, Artifact] = field(default_factory=dict)
    payloads: dict[str, dict[str, Any]] = field(default_factory=dict)

