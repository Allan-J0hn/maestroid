---
name: evaluation-plan
description: Build a concrete validation and benchmark plan for a maestroid feature or patch.
argument-hint: Describe the feature or patch to validate
disable-model-invocation: true
context: fork
agent: maestroid-evaluator
background: false
---

Build a practical evaluation plan for this maestroid change:

$ARGUMENTS

If the subject refers to uncommitted or recent work, inspect it with `git diff` and `git log` before reviewing.

Use the repo's existing validation surfaces where possible.

Return:
1. Fast local checks
2. Tests to add or update
3. Benchmark or fixture additions
4. Expected findings or report artifact effects
5. Definition of done
