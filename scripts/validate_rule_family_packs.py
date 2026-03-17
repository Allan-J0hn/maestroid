#!/usr/bin/env python3
from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any

from maestroid.detectors.factories import generate_rule_pack_from_families

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_CANONICAL = ROOT / "rules/rule-pack-v1.json"
DEFAULT_MATRIX = ROOT / "rules/static-rule-families-v1.json"
DEFAULT_FAMILY_DIR = ROOT / "rules/families"


def _load_json(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


def _canonical_rules_by_id(path: Path) -> dict[str, dict[str, Any]]:
    payload = _load_json(path)
    rules = payload.get("rules", []) if isinstance(payload, dict) else []
    return {
        rule["rule_id"]: rule
        for rule in rules
        if isinstance(rule, dict) and isinstance(rule.get("rule_id"), str)
    }


def _family_matrix(path: Path) -> list[dict[str, Any]]:
    payload = _load_json(path)
    families = payload.get("families", []) if isinstance(payload, dict) else []
    return [family for family in families if isinstance(family, dict)]


def validate_rule_family_packs(
    canonical_path: Path = DEFAULT_CANONICAL,
    matrix_path: Path = DEFAULT_MATRIX,
    family_dir: Path = DEFAULT_FAMILY_DIR,
) -> list[str]:
    errors: list[str] = []
    canonical_rules = _canonical_rules_by_id(canonical_path)
    canonical_ids = set(canonical_rules.keys())
    families = _family_matrix(matrix_path)
    seen_rule_ids: set[str] = set()
    generated_pack = generate_rule_pack_from_families(matrix_path, family_dir)
    generated_rules = {
        rule["rule_id"]: rule
        for rule in generated_pack.get("rules", [])
        if isinstance(rule, dict) and isinstance(rule.get("rule_id"), str)
    }
    generated_ids = set(generated_rules.keys())

    for family in families:
        family_id = family.get("family_id")
        implemented = family.get("implemented_rule_ids", [])
        if not isinstance(family_id, str) or not family_id:
            errors.append("family matrix entry missing valid family_id")
            continue
        if not isinstance(implemented, list):
            errors.append(f"family '{family_id}' implemented_rule_ids must be a list")
            continue
        if not implemented:
            continue

        pack_path = family_dir / f"{family_id}-v1.json"
        if not pack_path.exists():
            errors.append(f"missing family pack file: {pack_path.relative_to(ROOT)}")
            continue

        pack = _load_json(pack_path)
        pack_rules = pack.get("rules", []) if isinstance(pack, dict) else []
        pack_rule_ids = []
        for rule in pack_rules:
            if not isinstance(rule, dict) or not isinstance(rule.get("rule_id"), str):
                errors.append(f"family pack '{pack_path.name}' contains invalid rule entry")
                continue
            rule_id = rule["rule_id"]
            pack_rule_ids.append(rule_id)
            generated_rule = generated_rules.get(rule_id)
            if generated_rule is None:
                errors.append(f"family pack '{pack_path.name}' references unknown generated rule '{rule_id}'")
                continue
            if rule != generated_rule:
                errors.append(f"family pack '{pack_path.name}' rule '{rule_id}' diverges from generated rule-pack view")

        expected_ids = [rule_id for rule_id in implemented if isinstance(rule_id, str) and rule_id in canonical_ids]
        if sorted(pack_rule_ids) != sorted(expected_ids):
            errors.append(
                f"family pack '{pack_path.name}' rule IDs {sorted(pack_rule_ids)} do not match matrix {sorted(expected_ids)}"
            )
        seen_rule_ids.update(expected_ids)

    if seen_rule_ids != generated_ids:
        missing = sorted(generated_ids.difference(seen_rule_ids))
        extra = sorted(seen_rule_ids.difference(generated_ids))
        if missing:
            errors.append(f"generated rules missing from family packs: {missing}")
        if extra:
            errors.append(f"family packs reference non-generated rules: {extra}")

    if canonical_ids != generated_ids:
        missing = sorted(generated_ids.difference(canonical_ids))
        extra = sorted(canonical_ids.difference(generated_ids))
        if missing:
            errors.append(f"canonical aggregate missing generated rules: {missing}")
        if extra:
            errors.append(f"canonical aggregate contains rules not generated from families: {extra}")
    else:
        for rule_id, generated_rule in generated_rules.items():
            canonical_rule = canonical_rules.get(rule_id)
            if canonical_rule != generated_rule:
                errors.append(f"canonical aggregate rule '{rule_id}' diverges from generated family source")

    return errors


def main() -> int:
    parser = argparse.ArgumentParser(description="Validate that family-scoped rule packs stay in sync with the canonical rule pack")
    parser.add_argument("--canonical", type=Path, default=DEFAULT_CANONICAL)
    parser.add_argument("--matrix", type=Path, default=DEFAULT_MATRIX)
    parser.add_argument("--family-dir", type=Path, default=DEFAULT_FAMILY_DIR)
    args = parser.parse_args()

    errors = validate_rule_family_packs(args.canonical, args.matrix, args.family_dir)
    if errors:
        for error in errors:
            print(error)
        return 1
    print("Rule family packs are in sync with the canonical rule pack.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())