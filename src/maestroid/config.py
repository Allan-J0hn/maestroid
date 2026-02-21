from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class RunConfig:
    apk_path: Path
    output_dir: Path
    workflow_path: Path
    schema_path: Path
    exploitability_profile: str = "default"
    enable_dataflow: bool = False
    exploitability_policy_path: Path = Path("rules/exploitability-policy-v1.json")
    enable_obfuscan_secrets: bool = False
    obfuscan_command: tuple[str, ...] | None = None
    allow_network: bool = False
    strict_tools: bool = False

