---
name: Patch Review
description: Review a maestroid patch for regressions, weak assumptions, missing tests, and architecture drift.
argument-hint: Reference the changed files, patch, or feature branch scope
agent: Maestroid Breakage Reviewer
---

Review the referenced patch with a code-review mindset.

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