from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class RunConfig:
    apk_path: Path
    output_dir: Path
    workflow_path: Path
    schema_path: Path
    rule_pack_path: Path | None = None
    static_rule_families: tuple[str, ...] | None = None
    exploitability_profile: str = "default"
    dataflow_source_sink_profile: str = "android-default"
    enable_dataflow: bool = False
    exploitability_policy_path: Path = Path("rules/exploitability-policy-v1.json")
    enable_obfuscan_secrets: bool = False
    obfuscan_command: tuple[str, ...] | None = None
    allow_network: bool = False
    strict_tools: bool = False
    keep_sources: bool = False

