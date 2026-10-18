---
name: android-detector-review
description: Review an Android-specific detector idea for feasibility, evidence quality, and false positive risk in maestroid.
argument-hint: Describe the Android behavior or detector idea to review
disable-model-invocation: true
context: fork
agent: maestroid-android-research
background: false
---

Review this Android detector idea for maestroid:

$ARGUMENTS

Focus on:
- which analysis stage should own the signal
- evidence quality and provenance
- Android semantics
- false positive and false negative risk
- what fixtures or benchmark cases would be needed

Return:
1. Detector hypothesis
2. Best analysis stage
3. Evidence required
4. Major risks
5. Fixture and benchmark plan
6. Recommendation
