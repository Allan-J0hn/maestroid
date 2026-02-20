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

## Runtime Scaffold (Phase 1)

- Python package source: `src/maestroid`
- CLI entrypoint: `maestroid`
- Deterministic workflow engine: `src/maestroid/workflow_engine.py`
- Skill registry and stubs: `src/maestroid/registry.py`, `src/maestroid/skills/*`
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
