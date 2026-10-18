---
name: patch-review
description: Review a maestroid patch for regressions, weak assumptions, missing tests, and architecture drift.
argument-hint: Reference the changed files, patch, or feature branch scope
disable-model-invocation: true
context: fork
agent: maestroid-breakage-reviewer
background: false
---

Review the referenced patch with a code-review mindset:

$ARGUMENTS

If the subject refers to uncommitted or recent work, inspect it with `git diff` and `git log` before reviewing.

Prioritize:
- real behavioral regressions
- contract and workflow drift
- missing validation
- deterministic output risks
- weak assumptions hidden in the patch

Return findings first, ordered by severity.
Then return:
1. Missing tests or checks
2. Residual risk
3. Recommended follow-up validation
