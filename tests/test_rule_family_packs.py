from __future__ import annotations

import importlib.util
import json
from pathlib import Path


def _load_module():
    repo_root = Path(__file__).resolve().parents[1]
    module_path = repo_root / "scripts" / "validate_rule_family_packs.py"
    spec = importlib.util.spec_from_file_location("validate_rule_family_packs", module_path)
    if spec is None or spec.loader is None:
        raise RuntimeError("Unable to load validate_rule_family_packs module")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_rule_family_packs_match_canonical_pack() -> None:
    module = _load_module()
    repo_root = Path(__file__).resolve().parents[1]

    errors = module.validate_rule_family_packs(
        repo_root / "rules" / "rule-pack-v1.json",
        repo_root / "rules" / "static-rule-families-v1.json",
        repo_root / "rules" / "families",
    )

    assert errors == []


def test_generated_rule_pack_matches_canonical_file() -> None:
    repo_root = Path(__file__).resolve().parents[1]
    from maestroid.detectors.factories import generate_rule_pack_from_families

    generated = generate_rule_pack_from_families(
        repo_root / "rules" / "static-rule-families-v1.json",
        repo_root / "rules" / "families",
    )
    canonical = json.loads((repo_root / "rules" / "rule-pack-v1.json").read_text(encoding="utf-8"))

    assert generated == canonical