#!/usr/bin/env python3
from __future__ import annotations

import importlib
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
REGISTRY_PATH = ROOT / "openclaw/skills/registry.yaml"
PACKAGES_ROOT = ROOT / "openclaw/skills/packages"


def _load_registry() -> dict[str, Any]:
    text = REGISTRY_PATH.read_text(encoding="utf-8")
    try:
        yaml = importlib.import_module("yaml")
        loaded = yaml.safe_load(text)
        if not isinstance(loaded, dict):
            raise ValueError("Registry YAML root must be an object")
        return loaded
    except ModuleNotFoundError:
        skills: list[dict[str, str]] = []
        current: dict[str, str] | None = None
        for raw_line in text.splitlines():
            line = raw_line.strip()
            if line.startswith("- id:"):
                if current:
                    skills.append(current)
                current = {"id": line.split(":", 1)[1].strip()}
                continue
            if current is None:
                continue
            if line.startswith("version:"):
                current["version"] = line.split(":", 1)[1].strip()
        if current:
            skills.append(current)
        return {"skills": skills}


def _read_skill_manifest(path: Path) -> dict[str, str]:
    content = path.read_text(encoding="utf-8")
    data: dict[str, str] = {}
    for raw_line in content.splitlines():
        line = raw_line.strip()
        if line.startswith("id:"):
            data["id"] = line.split(":", 1)[1].strip()
        elif line.startswith("version:"):
            data["version"] = line.split(":", 1)[1].strip()
    return data


def main() -> int:
    if not REGISTRY_PATH.exists():
        print(f"ERROR: missing registry file {REGISTRY_PATH}")
        return 1
    if not PACKAGES_ROOT.exists():
        print(f"ERROR: missing packages root {PACKAGES_ROOT}")
        return 1

    registry = _load_registry()
    skills = registry.get("skills")
    if not isinstance(skills, list):
        print("ERROR: registry missing skills list")
        return 1

    errors: list[str] = []
    expected_ids: list[str] = []

    for item in skills:
        if not isinstance(item, dict):
            errors.append("Invalid skill entry in registry")
            continue
        skill_id = item.get("id")
        version = item.get("version")
        if not isinstance(skill_id, str) or not skill_id:
            errors.append("Skill id missing or invalid")
            continue
        if not isinstance(version, str) or not version:
            errors.append(f"Skill {skill_id}: version missing or invalid")
            continue

        expected_ids.append(skill_id)
        skill_dir = PACKAGES_ROOT / skill_id
        manifest_path = skill_dir / "skill.yaml"
        code_path = skill_dir / "skill.py"

        if not skill_dir.exists():
            errors.append(f"Skill package directory missing: {skill_dir.relative_to(ROOT)}")
            continue
        if not manifest_path.exists():
            errors.append(f"Missing skill manifest: {manifest_path.relative_to(ROOT)}")
        if not code_path.exists():
            errors.append(f"Missing skill entrypoint: {code_path.relative_to(ROOT)}")

        if manifest_path.exists():
            manifest = _read_skill_manifest(manifest_path)
            if manifest.get("id") != skill_id:
                errors.append(
                    f"Manifest id mismatch for {skill_id}: expected {skill_id}, got {manifest.get('id')}"
                )
            if manifest.get("version") != version:
                errors.append(
                    f"Manifest version mismatch for {skill_id}: expected {version}, got {manifest.get('version')}"
                )

    actual_dirs = sorted(
        [path.name for path in PACKAGES_ROOT.iterdir() if path.is_dir()]
    )
    unexpected = sorted(set(actual_dirs) - set(expected_ids))
    if unexpected:
        errors.append(f"Unexpected package directories not in registry: {unexpected}")

    if errors:
        print("Skill package validation failed:")
        for issue in errors:
            print(f" - {issue}")
        return 1

    print("Skill package validation passed")
    print(f" - Registry skills checked: {len(expected_ids)}")
    print(f" - Package directories: {len(actual_dirs)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
