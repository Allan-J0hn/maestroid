# OpenClaw CI/CD Validation

This validation gate proves consistency of the OpenClaw design pack and packaged skill contracts.

It does not mean the repository is already executing APK scans through OpenClaw at runtime. The current value of this gate is to keep the target-state contract pack coherent and ready for staged adoption.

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

When deciding whether to add a new OpenClaw skill, prefer this order:
1. add or harden the deterministic maestroid runtime behavior first
2. add tests and evaluation coverage for the new behavior
3. then mirror that behavior into the OpenClaw design pack and validation assets
