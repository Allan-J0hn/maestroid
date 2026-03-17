# VS Code Agent Workflow For Maestroid Development

This workflow is for developing maestroid in VS Code. It is not a design for maestroid's runtime agent system.

## Purpose

The workflow uses one main implementation agent plus a small set of specialist review roles:
- architect / project direction reviewer
- Android security research reviewer
- breakage / regression reviewer
- evaluator / benchmark reviewer

The goal is to improve planning quality, premortem thinking, patch review, and validation planning while keeping implementation grounded in maestroid's deterministic, contract-driven architecture.

## Design

The hub is the normal coding agent you use for implementation.

The spokes are read-only specialist agents defined in [.github/agents](../.github/agents). They do not edit code. They are used to pressure-test a design or patch from a specific viewpoint before you implement or merge.

Workspace-wide behavior is defined in [.github/copilot-instructions.md](../.github/copilot-instructions.md).

Slash-command entry points are defined in [.github/prompts](../.github/prompts).

## Why This Setup

This repository already has strong structural boundaries:
- CLI -> workflow engine -> skills -> findings/report artifacts
- explicit skill contracts
- determinism and artifact stability expectations
- benchmark and evaluation harnesses

That makes a lightweight review workflow more useful than a complex editor-time multi-agent orchestration system.

## Day-To-Day Use

Before implementation for non-trivial work:
1. Run `/Direction Review` to check architecture fit.
2. Run `/Change Premortem` to predict likely breakage.

When exploring a detector idea:
1. Run `/Android Detector Review` to assess where the signal belongs, what evidence is needed, and how to benchmark it.

After a patch or implementation draft:
1. Run `/Patch Review` to look for regressions and weak assumptions.
2. Run `/Evaluation Plan` to define tests, fixtures, and benchmark updates.

Use the results to guide the next implementation pass with the main coding agent.

## Prompt Guide

- `/Direction Review`
  - Use before implementing a feature or refactor.
  - Output is architecture-focused and should identify impacted boundaries and the simplest viable path.

- `/Android Detector Review`
  - Use before adding or revising Android-specific detection logic.
  - Output is detector-focused and should identify signal quality, likely false positives, and fixture needs.

- `/Change Premortem`
  - Use before larger changes.
  - Output is failure-focused and should identify plausible regression paths and minimum validation.

- `/Patch Review`
  - Use after a patch exists.
  - Output is review-focused and should prioritize actual breakage over style commentary.

- `/Evaluation Plan`
  - Use once the intended behavior is clear.
  - Output is validation-focused and should map directly to tests, scripts, fixtures, and success criteria already present in the repo.

## Validation Surfaces To Keep Using

- `make test`
- `make evaluate`
- `python scripts/validate_openclaw_contracts.py`

For more targeted work, specialist reviews should point back to:
- [src/maestroid/cli.py](../src/maestroid/cli.py)
- [src/maestroid/workflow_engine.py](../src/maestroid/workflow_engine.py)
- [src/maestroid/contracts.py](../src/maestroid/contracts.py)
- [tests/test_determinism.py](../tests/test_determinism.py)
- [scripts/evaluate_findings.py](../scripts/evaluate_findings.py)
- [scripts/evaluate_detectors.py](../scripts/evaluate_detectors.py)

## What This Workflow Intentionally Does Not Do

- It does not create a runtime multi-agent APK-analysis architecture.
- It does not make specialist agents edit code.
- It does not add hooks that interrupt normal development.

Those choices keep the workflow practical and lightweight.