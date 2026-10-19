from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class DataflowPattern:
    pattern_id: str
    title: str
    pattern: re.Pattern[str]
    base_confidence: float


@dataclass(frozen=True)
class DataflowProfile:
    profile_id: str
    version: str
    profile_hash: str
    description: str
    profile_path: str
    source_patterns: tuple[DataflowPattern, ...]
    sink_patterns: tuple[DataflowPattern, ...]
    barrier_patterns: tuple[DataflowPattern, ...]
    unsupported_patterns: tuple[DataflowPattern, ...]
    limitations: tuple[str, ...]

    def source_ids(self) -> list[str]:
        return [pattern.pattern_id for pattern in self.source_patterns]

    def sink_ids(self) -> list[str]:
        return [pattern.pattern_id for pattern in self.sink_patterns]

    def summary(self) -> dict[str, object]:
        return {
            "profile_id": self.profile_id,
            "profile_version": self.version,
            "profile_hash": self.profile_hash,
            "source_count": len(self.source_patterns),
            "sink_count": len(self.sink_patterns),
            "profile_path": self.profile_path,
        }


def load_dataflow_profile(profile_id: str, profiles_dir: Path | None = None) -> DataflowProfile:
    resolved_dir = profiles_dir or (_repo_root() / "rules" / "dataflow-profiles")
    for path in sorted(resolved_dir.glob("*.json")):
        raw_text = path.read_text(encoding="utf-8")
        payload = json.loads(raw_text)
        if payload.get("profile_id") != profile_id:
            continue
        if "third_party_prefixes" in payload:
            raise ValueError(
                f"dataflow profile {path}: 'third_party_prefixes' is no longer supported; ownership uses the shared "
                "library prefix list (maestroid.analysis.ownership.DEFAULT_THIRD_PARTY_PREFIXES). Remove the key."
            )
        profile_hash = hashlib.sha256(raw_text.encode("utf-8")).hexdigest()
        return DataflowProfile(
            profile_id=str(payload["profile_id"]),
            version=str(payload["version"]),
            profile_hash=profile_hash,
            description=str(payload.get("description", "")),
            profile_path=_display_profile_path(path),
            source_patterns=_compile_patterns(payload.get("sources", []), section="sources"),
            sink_patterns=_compile_patterns(payload.get("sinks", []), section="sinks"),
            barrier_patterns=_compile_patterns(payload.get("barriers", []), section="barriers"),
            unsupported_patterns=_compile_patterns(payload.get("unsupported_signals", []), section="unsupported_signals"),
            limitations=tuple(str(item) for item in payload.get("limitations", [])),
        )
    raise ValueError(f"Unknown dataflow source/sink profile '{profile_id}'")


def _compile_patterns(raw_patterns: object, section: str) -> tuple[DataflowPattern, ...]:
    if not isinstance(raw_patterns, list):
        raise ValueError(f"dataflow profile section '{section}' must be a list")

    compiled: list[DataflowPattern] = []
    for index, item in enumerate(raw_patterns):
        if not isinstance(item, dict):
            raise ValueError(f"dataflow profile {section}[{index}] must be an object")
        pattern_id = str(item.get("id", "")).strip()
        title = str(item.get("title", pattern_id)).strip() or pattern_id
        pattern_text = str(item.get("pattern", "")).strip()
        if not pattern_id or not pattern_text:
            raise ValueError(f"dataflow profile {section}[{index}] must define id and pattern")
        flags = 0
        for raw_flag in item.get("flags", []):
            if raw_flag == "IGNORECASE":
                flags |= re.IGNORECASE
        compiled.append(
            DataflowPattern(
                pattern_id=pattern_id,
                title=title,
                pattern=re.compile(pattern_text, flags),
                base_confidence=float(item.get("base_confidence", 0.75)),
            )
        )
    return tuple(compiled)


def _repo_root() -> Path:
    return Path(__file__).resolve().parents[2]


def _display_profile_path(path: Path) -> str:
    repo_root = _repo_root()
    try:
        return str(path.relative_to(repo_root))
    except ValueError:
        return str(path)