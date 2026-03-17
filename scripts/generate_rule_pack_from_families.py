#!/usr/bin/env python3
from __future__ import annotations

import argparse
import json
from pathlib import Path

from maestroid.detectors.factories import generate_rule_pack_from_families


ROOT = Path(__file__).resolve().parents[1]
DEFAULT_MATRIX = ROOT / "rules/static-rule-families-v1.json"
DEFAULT_FAMILY_DIR = ROOT / "rules/families"
DEFAULT_OUTPUT = ROOT / "rules/rule-pack-v1.json"


def main() -> int:
    parser = argparse.ArgumentParser(description="Generate the canonical rule-pack-v1.json from family-scoped rule packs")
    parser.add_argument("--matrix", type=Path, default=DEFAULT_MATRIX)
    parser.add_argument("--family-dir", type=Path, default=DEFAULT_FAMILY_DIR)
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    args = parser.parse_args()

    generated = generate_rule_pack_from_families(args.matrix, args.family_dir)
    args.output.write_text(json.dumps(generated, indent=2) + "\n", encoding="utf-8")
    print(f"Wrote canonical rule pack: {args.output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())