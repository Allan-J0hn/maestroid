# maestroid

Research-grade autonomous static security analysis framework for Android APKs.

This repository now includes a **Phase 1 runnable scaffold** with deterministic workflow orchestration, typed skill contracts, schema-validated findings output, and disclosure-safe reporting.

## Included Design Artifacts

- docs/maestroid-architecture.md
  - High-level architecture
  - Skill/module breakdown
  - Workflow and failure states
  - Security model for agent execution
  - MVP and scaling roadmap
  - Risk analysis and evaluation methodology
- schemas/findings.schema.json
  - Canonical evidence-backed findings schema
- workflows/maestroid.workflow.json
  - Deterministic agentic workflow graph

## OpenClaw Design Pack

- [docs/openclaw-maestroid-design.md](docs/openclaw-maestroid-design.md)
  - OpenClaw-first architecture, control/data plane split, bounded LLM model
- [docs/openclaw-skills-spec.md](docs/openclaw-skills-spec.md)
  - Mandatory skill definitions with explicit input/output schemas and permissions
- [workflows/lobster.maestroid.workflow.yaml](workflows/lobster.maestroid.workflow.yaml)
  - Deterministic Lobster workflow with failure/retry/checkpoint/audit rules
- [openclaw/skills/registry.yaml](openclaw/skills/registry.yaml)
  - Skill registry with allowlists, file scopes, network policy, and write boundaries
- [openclaw/agents/multi-agent.profile.yaml](openclaw/agents/multi-agent.profile.yaml)
  - Optional OpenClaw multi-agent routing and isolation profile
- [docs/openclaw-permission-matrix.md](docs/openclaw-permission-matrix.md)
  - Consolidated permission matrix
- [docs/openclaw-agent-threat-model.md](docs/openclaw-agent-threat-model.md)
  - Agent-focused threat model and hardening controls
- [docs/openclaw-skill-registry-layout.md](docs/openclaw-skill-registry-layout.md)
  - Registry folder layout and versioning constraints
- [schemas/skills](schemas/skills)
  - Concrete JSON Schemas for every OpenClaw skill input/output contract
- [docs/openclaw-ci-cd.md](docs/openclaw-ci-cd.md)
  - CI validation gate for registry/schema integrity

## Contract Validation

- Local check: `python scripts/validate_openclaw_contracts.py`
- Fixture check: `python scripts/validate_skill_fixtures.py`
- Package check: `python scripts/validate_skill_packages.py`
- CI check: `.github/workflows/validate-openclaw-contracts.yml`

Run deterministic replay test:

```bash
python -m pip install -e ".[dev]"
pytest -q tests/test_determinism.py
```

## Strict Reproducible Runtime

- Pinned runtime image: [docker/strict-runtime.Dockerfile](docker/strict-runtime.Dockerfile)
- Tool lock manifest: [tools/toolchain.lock.json](tools/toolchain.lock.json)
- Lock verifier: [scripts/verify_toolchain_lock.py](scripts/verify_toolchain_lock.py)
- CI strict scan workflow: [.github/workflows/strict-container-scan.yml](.github/workflows/strict-container-scan.yml)

Build local strict runtime:

```bash
docker build -f docker/strict-runtime.Dockerfile \
  --build-arg JADX_VERSION=1.5.0 \
  --build-arg JADX_SHA256=<official_sha256> \
  -t maestroid-strict-runtime:local .
```

Run strict pipeline in container:

```bash
docker run --rm -v "$PWD:/workspace" -w /workspace \
  -e AAPT_BIN=/usr/bin/aapt \
  -e APKSIGNER_BIN=/usr/bin/apksigner \
  -e JADX_BIN=/usr/local/bin/jadx \
  -e MAESTROID_STRICT_TOOLS=1 \
  maestroid-strict-runtime:local \
  /bin/bash -lc "python3 scripts/verify_toolchain_lock.py && PYTHONPATH=src python3 -m maestroid.cli sample.apk --strict-tools --output-dir out-ci"
```

Set `JADX_1_5_0_SHA256` as a GitHub repository secret for CI image builds.
Accepted formats:
- raw 64-char SHA256 hex, or
- full checksum line containing the 64-char hash (workflow normalizes automatically).

Copy local tool env template:

```bash
cp tools.env.example tools.env
```

## Runtime Scaffold (Phase 1)

- Python package source: `src/maestroid`
- CLI entrypoint: `maestroid`
- Deterministic workflow engine: `src/maestroid/workflow_engine.py`
- Skill registry and stubs: `src/maestroid/registry.py`, `src/maestroid/skills/*`
- Declarative rule pack v1: `rules/rule-pack-v1.json`
- Output artifacts:
  - `findings.json`
  - `report.md`
  - `run_manifest.json`

## Quick Start

1. Install locally:

  ```bash
  python -m pip install -e .
  ```

2. Run against an APK:

  ```bash
  maestroid /path/to/app.apk --output-dir ./out
  ```

3. Optional dataflow stage:

  ```bash
  maestroid /path/to/app.apk --output-dir ./out --enable-dataflow
  ```

Run core test suite:

```bash
PYTHONPATH=src pytest -q tests/test_determinism.py tests/test_rule_pack_v1.py
```

## Determinism & Safety Guarantees

- Workflow graph is explicit and versioned.
- Skill execution is contract-based and deterministic in this scaffold.
- LLM stage is constrained: dedup/triage/confidence/remediation only.
- No new findings can be created by LLM reasoning.
- Pipeline ends in review-required state before disclosure.

## Scope

This project specification is strictly defensive and disclosure-safe:
- No exploit generation
- No offensive automation
- Human approval required before any disclosure stage

## Current Scaffold Limitations

- `manifest-analysis`, `decompile-analysis`, and `dataflow-analysis` are stubs pending adapter integration.
- `apk-unpack` currently extracts minimal metadata using zip inspection only.
- Rule and secrets modules are baseline placeholders to validate end-to-end flow.

## Next Implementation Targets

- Connect pinned `jadx` adapter for deterministic decompilation index generation.
- Add binary manifest parser adapter for accurate app metadata and attack surface extraction.
- Integrate FlowDroid adapter with fixed source/sink configuration.
- Replace placeholder rules with a versioned OWASP-aligned rule pack.
