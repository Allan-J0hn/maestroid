# OpenClaw CI/CD Validation

This validation gate proves consistency of the OpenClaw design pack and packaged skill contracts.

It does not mean the repository is already executing APK scans through OpenClaw at runtime. The current value of this gate is to keep the target-state contract pack coherent and ready for staged adoption.

## Contract Validation Gate

CI must run contract validation on every PR and main-branch push:
- Verify every `input_schema` and `output_schema` in `openclaw/skills/registry.yaml` exists.
- Verify every schema file in `schemas/skills` is valid JSON.
- Verify every schema file is structurally valid JSON Schema.
- Detect orphan schemas not referenced by the registry.
- Validate the fixture payloads in `testdata/skill-fixtures.json` against every registry-referenced skill schema (one fixture per schema ref, no extras).
- Validate registry-to-package consistency for vendored OpenClaw skill packages: every registry skill has `openclaw/skills/packages/<id>/` with `skill.yaml` (matching id and version) and `skill.py`, and no package directory is missing from the registry.

## Command

Run locally (needs `jsonschema` and `pyyaml`; CI sets `MAESTROID_REQUIRE_JSONSCHEMA=1` so the first script fails instead of skipping schema-structure checks when `jsonschema` is missing):

```bash
MAESTROID_REQUIRE_JSONSCHEMA=1 python scripts/validate_openclaw_contracts.py
python scripts/validate_skill_fixtures.py
python scripts/validate_skill_packages.py
```

`make ci-run-validate` triggers the GitHub workflow on a ref (`REF=...`); `make ci-list-validate` and `make ci-watch-validate` follow its runs.

## GitHub Workflow

Workflow file:
- `.github/workflows/validate-openclaw-contracts.yml`: three jobs on Python 3.12, run on pull requests, pushes to `main` and manual dispatch.

Required status check recommendation:
- `Validate OpenClaw Contracts / validate`
- `Validate OpenClaw Contracts / validate-fixtures`
- `Validate OpenClaw Contracts / validate-packages`

## Extension Guidance

When adding a new Skill:
1. Add skill entry in `openclaw/skills/registry.yaml`.
2. Add both schema files under `schemas/skills`.
3. Add an input and an output fixture to `testdata/skill-fixtures.json` (and update existing fixtures when required contract fields change).
4. Add or update `openclaw/skills/packages/<skill_id>/skill.yaml` and `skill.py`.
5. Run the three validators locally.
6. Ensure PR passes the workflow gate.

When deciding whether to add a new OpenClaw skill, prefer this order:
1. add or harden the deterministic maestroid runtime behavior first
2. add tests and evaluation coverage for the new behavior
3. then mirror that behavior into the OpenClaw design pack and validation assets
