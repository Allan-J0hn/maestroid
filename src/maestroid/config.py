from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class RunConfig:
    apk_path: Path
    output_dir: Path
    workflow_path: Path
    schema_path: Path
    enable_dataflow: bool = False
    allow_network: bool = False
    strict_tools: bool = False

