from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

from maestroid.models import Artifact


def sha256_file(path: Path) -> str:
    hasher = hashlib.sha256()
    with path.open("rb") as file_obj:
        for chunk in iter(lambda: file_obj.read(1024 * 1024), b""):
            hasher.update(chunk)
    return hasher.hexdigest()


def sha256_text(content: str) -> str:
    return hashlib.sha256(content.encode("utf-8")).hexdigest()


def write_json_artifact(output_dir: Path, name: str, payload: dict[str, Any]) -> Artifact:
    output_dir.mkdir(parents=True, exist_ok=True)
    path = output_dir / name
    serialized = json.dumps(payload, indent=2, sort_keys=True)
    path.write_text(serialized + "\n", encoding="utf-8")
    digest = sha256_text(serialized)
    artifact_id = f"artifact:{name}:{digest[:12]}"
    return Artifact(artifact_id=artifact_id, name=name, path=str(path), digest=digest)


def write_text_artifact(output_dir: Path, name: str, content: str) -> Artifact:
    output_dir.mkdir(parents=True, exist_ok=True)
    path = output_dir / name
    path.write_text(content, encoding="utf-8")
    digest = sha256_text(content)
    artifact_id = f"artifact:{name}:{digest[:12]}"
    return Artifact(artifact_id=artifact_id, name=name, path=str(path), digest=digest)
