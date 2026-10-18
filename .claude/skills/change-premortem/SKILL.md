---
name: change-premortem
description: Predict likely breakage before implementing a maestroid change.
argument-hint: Describe the planned change and the files or subsystems you expect to touch
disable-model-invocation: true
context: fork
agent: maestroid-breakage-reviewer
background: false
---

Perform a premortem for this planned maestroid change:

$ARGUMENTS

If the subject refers to uncommitted or recent work, inspect it with `git diff` and `git log` before reviewing.

Focus on:
- workflow and contract breakage
- schema and artifact regressions
- deterministic replay risks
- rule, policy, or benchmark drift
- missing tests

Return:
1. Highest-risk failure modes
2. Why each risk is plausible
3. Files or subsystems to inspect carefully
4. Minimum pre-merge validation plan
