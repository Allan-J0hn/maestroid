#!/usr/bin/env python3
from __future__ import annotations

import json
import os
import importlib
import sys
from importlib.util import find_spec
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
REGISTRY_PATH = ROOT / "openclaw/skills/registry.yaml"
SCHEMAS_DIR = ROOT / "schemas/skills"


def _load_registry(path: Path) -> dict[str, Any]:
    text = path.read_text(encoding="utf-8")
    try:
        import yaml  # type: ignore

        loaded = yaml.safe_load(text)
        if not isinstance(loaded, dict):
            raise ValueError("Registry YAML root must be an object")
        return loaded
    except ModuleNotFoundError:
        return _fallback_registry_parse(text)


def _fallback_registry_parse(text: str) -> dict[str, Any]:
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
        if line.startswith("input_schema:"):
            current["input_schema"] = line.split(":", 1)[1].strip()
        elif line.startswith("output_schema:"):
            current["output_schema"] = line.split(":", 1)[1].strip()
    if current:
        skills.append(current)
    return {"skills": skills}


def _collect_schema_refs(registry: dict[str, Any]) -> tuple[list[str], list[str], list[str]]:
    skills = registry.get("skills")
    if not isinstance(skills, list):
        return [], [], ["Registry is missing 'skills' array"]

    input_refs: list[str] = []
    output_refs: list[str] = []
    errors: list[str] = []

    for idx, skill in enumerate(skills):
        if not isinstance(skill, dict):
            errors.append(f"skills[{idx}] is not an object")
            continue
        skill_id = skill.get("id", f"skills[{idx}]")
        input_schema = skill.get("input_schema")
        output_schema = skill.get("output_schema")
        if not isinstance(input_schema, str):
            errors.append(f"{skill_id}: missing input_schema")
        else:
            input_refs.append(input_schema)
        if not isinstance(output_schema, str):
            errors.append(f"{skill_id}: missing output_schema")
        else:
            output_refs.append(output_schema)
    return input_refs, output_refs, errors


def _validate_json_parse(paths: list[Path]) -> list[str]:
    errors: list[str] = []
    for path in paths:
        try:
            json.loads(path.read_text(encoding="utf-8"))
        except Exception as exc:
            errors.append(f"Invalid JSON in {path.relative_to(ROOT)}: {exc}")
    return errors


def _validate_schema_structure(paths: list[Path]) -> list[str]:
    errors: list[str] = []
    require_jsonschema = os.getenv("MAESTROID_REQUIRE_JSONSCHEMA", "0") == "1"
    spec = find_spec("jsonschema")
    if spec is None:
        if require_jsonschema:
            return [
                "jsonschema package not installed but required by MAESTROID_REQUIRE_JSONSCHEMA=1"
            ]
        print("Warning: jsonschema package not installed; skipping schema-structure validation")
        return []

    validator_for = importlib.import_module("jsonschema.validators").validator_for

    for path in paths:
        schema = json.loads(path.read_text(encoding="utf-8"))
        try:
            cls = validator_for(schema)
            cls.check_schema(schema)
        except Exception as exc:
            errors.append(f"Invalid JSON Schema in {path.relative_to(ROOT)}: {exc}")
    return errors


def main() -> int:
    errors: list[str] = []

    if not REGISTRY_PATH.exists():
        print(f"ERROR: missing registry file {REGISTRY_PATH}")
        return 1

    if not SCHEMAS_DIR.exists():
        print(f"ERROR: missing schemas directory {SCHEMAS_DIR}")
        return 1

    registry = _load_registry(REGISTRY_PATH)
    input_refs, output_refs, ref_errors = _collect_schema_refs(registry)
    errors.extend(ref_errors)

    required_refs = sorted(set(input_refs + output_refs))
    required_paths = [ROOT / ref for ref in required_refs]

    missing_refs = [
        str(path.relative_to(ROOT))
        for path in required_paths
        if not path.exists()
    ]
    if missing_refs:
        errors.append(f"Missing schema files referenced by registry: {missing_refs}")

    all_schema_paths = sorted(SCHEMAS_DIR.glob("*.json"))
    if not all_schema_paths:
        errors.append("No schema files found under schemas/skills")

    errors.extend(_validate_json_parse(all_schema_paths))
    errors.extend(_validate_schema_structure(all_schema_paths))

    referenced_set = {str((ROOT / ref).resolve()) for ref in required_refs}
    unreferenced = [
        str(path.relative_to(ROOT))
        for path in all_schema_paths
        if str(path.resolve()) not in referenced_set and path.name != "_common.schema.json"
    ]
    if unreferenced:
        errors.append(f"Unreferenced schema files present: {sorted(unreferenced)}")

    if errors:
        print("OpenClaw contract validation failed:")
        for issue in errors:
            print(f" - {issue}")
        return 1

    print("OpenClaw contract validation passed")
    print(f" - Registry refs checked: {len(required_refs)}")
    print(f" - Schema files parsed: {len(all_schema_paths)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
