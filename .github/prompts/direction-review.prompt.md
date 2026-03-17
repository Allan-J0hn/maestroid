---
name: Direction Review
description: Review a proposed maestroid feature or design direction for architecture fit before implementation.
argument-hint: Describe the proposed feature, refactor, or design direction
agent: Maestroid Architect
---

Review this proposed change as maestroid architecture work.

Keep the review grounded in:
- CLI -> workflow engine -> skills -> findings/report artifacts
- contract boundaries
- deterministic behavior
- schema and artifact stability
- the existing evaluation harnesses

Return:
1. Decision
2. Impacted areas
3. Weak assumptions
4. Simplest viable approach
5. Validation gates