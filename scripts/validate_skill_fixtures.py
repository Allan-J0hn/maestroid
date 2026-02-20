#!/usr/bin/env python3
from __future__ import annotations

import json
import importlib
import warnings
from importlib.util import find_spec
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
REGISTRY_PATH = ROOT / "openclaw/skills/registry.yaml"
FIXTURES_PATH = ROOT / "testdata/skill-fixtures.json"
SCHEMAS_DIR = ROOT / "schemas/skills"


def _load_registry() -> dict[str, Any]:
    text = REGISTRY_PATH.read_text(encoding="utf-8")
    yaml = importlib.import_module("yaml")
    loaded = yaml.safe_load(text)
    if not isinstance(loaded, dict):
        raise ValueError("Registry YAML root must be an object")
    return loaded


def _registry_schema_refs(registry: dict[str, Any]) -> list[str]:
    refs: list[str] = []
    skills = registry.get("skills", [])
    if not isinstance(skills, list):
        raise ValueError("Registry skills must be a list")
    for skill in skills:
        if not isinstance(skill, dict):
            raise ValueError("Each skill entry must be an object")
        input_schema = skill.get("input_schema")
        output_schema = skill.get("output_schema")
        if not isinstance(input_schema, str) or not isinstance(output_schema, str):
            skill_id = skill.get("id", "unknown")
            raise ValueError(f"Skill {skill_id} missing input/output schema refs")
        refs.extend([input_schema, output_schema])
    return sorted(set(refs))


def _load_fixtures() -> dict[str, Any]:
    payload = json.loads(FIXTURES_PATH.read_text(encoding="utf-8"))
    fixtures = payload.get("fixtures")
    if not isinstance(fixtures, dict):
        raise ValueError("Fixture file must contain object key 'fixtures'")
    return fixtures


def _build_schema_store() -> dict[str, Any]:
    store: dict[str, Any] = {}
    for schema_path in sorted(SCHEMAS_DIR.glob("*.json")):
        schema = json.loads(schema_path.read_text(encoding="utf-8"))
        store[schema_path.resolve().as_uri()] = schema
        schema_id = schema.get("$id")
        if isinstance(schema_id, str):
            store[schema_id] = schema
    return store


def main() -> int:
    if find_spec("jsonschema") is None or find_spec("yaml") is None:
        print("ERROR: jsonschema and pyyaml are required for fixture validation")
        return 1

    jsonschema = importlib.import_module("jsonschema")
    warnings.filterwarnings("ignore", category=DeprecationWarning)

    registry = _load_registry()
    refs = _registry_schema_refs(registry)
    fixtures = _load_fixtures()
    schema_store = _build_schema_store()

    errors: list[str] = []

    missing_fixtures = [ref for ref in refs if ref not in fixtures]
    if missing_fixtures:
        errors.append(f"Missing fixtures for schema refs: {missing_fixtures}")

    extra_fixtures = [name for name in fixtures if name not in refs]
    if extra_fixtures:
        errors.append(f"Fixtures present but not referenced by registry: {sorted(extra_fixtures)}")

    for ref in refs:
        schema_path = ROOT / ref
        if not schema_path.exists():
            errors.append(f"Schema referenced in registry does not exist: {ref}")
            continue
        schema = json.loads(schema_path.read_text(encoding="utf-8"))
        instance = fixtures.get(ref)
        if instance is None:
            continue

        validator_cls = jsonschema.validators.validator_for(schema)
        resolver = jsonschema.RefResolver(
            base_uri=schema_path.resolve().as_uri(),
            referrer=schema,
            store=schema_store,
        )
        validator = validator_cls(schema, resolver=resolver)

        try:
            validator.validate(instance)
        except Exception as exc:
            errors.append(f"Fixture does not validate for {ref}: {exc}")

    if errors:
        print("Skill fixture validation failed:")
        for issue in errors:
            print(f" - {issue}")
        return 1

    print("Skill fixture validation passed")
    print(f" - Registry schema refs: {len(refs)}")
    print(f" - Fixture entries: {len(fixtures)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
