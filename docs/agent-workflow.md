# Agent Workflow For Maestroid Development

This workflow is for developing maestroid with coding agents such as Claude Code and Codex. It is not a design for maestroid's runtime agent system.

## Purpose

The workflow uses one main implementation agent plus a small set of specialist review roles:
- architect / project direction reviewer
- Android security research reviewer
- breakage / regression reviewer
- evaluator / benchmark reviewer

The goal is to improve planning quality, premortem thinking, patch review, and validation planning while keeping implementation grounded in maestroid's deterministic, contract-driven architecture.

## Design

The hub is the normal coding agent you use for implementation.

Project-wide instructions for every agent are in [AGENTS.md](../AGENTS.md). [CLAUDE.md](../CLAUDE.md) imports it and adds Claude Code specifics.

The spokes are specialist review roles defined in [.claude/agents](../.claude/agents). They do not edit code; the breakage reviewer and the evaluator may run read-only commands such as `git diff` and tests. They are used to pressure-test a design or patch from a specific viewpoint before you implement or merge.

Review entry points are skills in [.claude/skills](../.claude/skills). Each one runs its prompt in the matching review role and returns the result.

## Why This Setup

This repository already has strong structural boundaries:
- CLI -> workflow engine -> skills -> findings/report artifacts
- explicit skill contracts
- determinism and artifact stability expectations
- benchmark and evaluation harnesses

That makes a lightweight review workflow more useful than a complex multi-agent orchestration system.

## Day-To-Day Use

Each agent task runs in its own git worktree and branch and ends in a draft pull request. Before opening the pull request, the agent has `maestroid-breakage-reviewer` (the role behind `/patch-review`) review its patch; the review skills are user-invoked (`disable-model-invocation`), so an agent delegates to the role by name.

Before implementation of changes to contracts or the core pipeline:
1. Run `/direction-review` to check architecture fit.
2. Run `/change-premortem` to predict likely breakage.

When exploring a detector idea:
1. Run `/android-detector-review` to assess where the signal belongs, what evidence is needed, and how to benchmark it.

After a patch or implementation draft:
1. Run `/patch-review` to look for regressions and weak assumptions.
2. Run `/evaluation-plan` to define tests, fixtures, and benchmark updates.

Use the results to guide the next implementation pass with the main coding agent.

In Claude Code, type the skill with the change or idea as its argument, for example `/patch-review the uncommitted changes to decompile_analysis.py`. With Codex or another agent, ask it to follow the matching role file, for example "Review the uncommitted changes following `.claude/agents/maestroid-breakage-reviewer.md` and the steps in `.claude/skills/patch-review/SKILL.md`".

## Prompt Guide

- `/direction-review`
  - Use before implementing a feature or refactor.
  - Output is architecture-focused and should identify impacted boundaries and the simplest viable path.

- `/android-detector-review`
  - Use before adding or revising Android-specific detection logic.
  - Output is detector-focused and should identify signal quality, likely false positives, and fixture needs.

- `/change-premortem`
  - Use before larger changes.
  - Output is failure-focused and should identify plausible regression paths and minimum validation.

- `/patch-review`
  - Use after a patch exists.
  - Output is review-focused and should prioritize actual breakage over style commentary.

- `/evaluation-plan`
  - Use once the intended behavior is clear.
  - Output is validation-focused and should map directly to tests, scripts, fixtures, and success criteria already present in the repo.

## Validation Surfaces To Keep Using

- `make test`
- `make evaluate`
- the validators listed in [AGENTS.md](../AGENTS.md)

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
