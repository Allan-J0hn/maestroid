# OpenClaw CI/CD Validation

## Contract Validation Gate

CI must run contract validation on every PR and main-branch push:
- Verify every `input_schema` and `output_schema` in `openclaw/skills/registry.yaml` exists.
- Verify every schema file in `schemas/skills` is valid JSON.
- Verify every schema file is structurally valid JSON Schema.
- Detect orphan schemas not referenced by the registry.
- Validate fixture payloads against every registry-referenced skill schema.
- Validate registry-to-package consistency for vendored OpenClaw skill packages.

## Command

Run locally:

python scripts/validate_openclaw_contracts.py
python scripts/validate_skill_fixtures.py
python scripts/validate_skill_packages.py

## GitHub Workflow

Workflow file:
- `.github/workflows/validate-openclaw-contracts.yml`

Required status check recommendation:
- `Validate OpenClaw Contracts / validate`
- `Validate OpenClaw Contracts / validate-fixtures`
- `Validate OpenClaw Contracts / validate-packages`

## Extension Guidance

When adding a new Skill:
1. Add skill entry in `openclaw/skills/registry.yaml`.
2. Add both schema files under `schemas/skills`.
3. Run validator locally.
4. Ensure PR passes the workflow gate.
5. Update `testdata/skill-fixtures.json` if required contract fields changed.
6. Add or update `openclaw/skills/packages/<skill_id>/skill.yaml` and `skill.py`.
