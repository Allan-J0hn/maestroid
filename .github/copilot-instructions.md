# Maestroid Workspace Instructions

Maestroid is a deterministic, static-analysis-oriented Python project for Android APK analysis.

Core execution path:
- CLI -> workflow engine -> registered skills -> findings/report artifacts
- Keep proposals and code changes grounded in that path.
- Relevant references: [README.md](../README.md), [src/maestroid/cli.py](../src/maestroid/cli.py), [src/maestroid/workflow_engine.py](../src/maestroid/workflow_engine.py), [src/maestroid/contracts.py](../src/maestroid/contracts.py)

Project expectations:
- Prefer contract-first reasoning over ad hoc feature growth.
- Preserve deterministic behavior and artifact stability unless a change is explicitly limited to bounded LLM triage.
- Treat the OpenClaw design material as guidance for boundaries, role separation, and policy constraints, not as a mandate to build editor-time orchestration complexity.
- Keep implementation changes small and reviewable.
- Prefer structured outputs, explicit assumptions, and named validation steps.

When planning or reviewing changes:
- Identify impacted contracts, workflow states, schemas, rules, artifacts, and tests before proposing implementation details.
- Call out weak assumptions explicitly.
- Flag likely breakage in workflow ordering, skill input/output contracts, finding or report artifact shape, rule family behavior, benchmark manifests, evaluation harnesses, and determinism expectations.
- Keep Android detector ideas grounded in evidence quality, false positive risk, and benchmarkability.

Validation defaults:
- `make test`
- `make evaluate`
- `python scripts/validate_openclaw_contracts.py`

Review output preference:
- Assumptions
- Impacted areas
- Breakage risks
- Validation plan
- Recommendation