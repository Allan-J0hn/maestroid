# Maestroid On OpenClaw: Target-State Control Plane For Deterministic APK Analysis

This document describes a target-state integration model, not the current runtime path used by this repository.

Current reality:
- APK analysis currently runs through maestroid's internal Python CLI, workflow engine, and skill registry.
- OpenClaw assets in this repository are design, packaging, and validation material; the packaged skills under `openclaw/skills/packages/` are stubs that return `Not implemented`.
- The current runtime has no LLM step. Its `llm-triage` stage only drops findings with a duplicate `finding_id` and records `llm_assist.used: false` on every finding.
- The intended value of OpenClaw here is governance and bounded analyst-assist orchestration around deterministic skills, not replacement of those skills with free-form agents.

## Assumptions (explicit)
1. OpenClaw provides: signed skill registry loading, tool allowlist enforcement, workflow state persistence, and audit event streaming.
2. Lobster workflows are declarative DAG/state-machine specs with per-step retry/checkpoint/policy blocks.
3. Skill runtime can be constrained by OpenClaw policy (filesystem roots, network egress, tool list, timeout, memory).
4. Human approval is represented as a workflow gate state requiring authenticated approver action.
5. Multi-agent mode is optional and uses OpenClaw context routing with per-agent capability profiles.

If an OpenClaw deployment lacks one of these primitives, implement it as a platform extension before production use.

---

## 1) Target-State OpenClaw Architecture (textual diagram)

```text
[Control Plane: OpenClaw]
  ├─ Lobster Workflow Engine (deterministic transitions, retries, checkpoints)
  ├─ Skill Registry (vendored, pinned, hash-verified)
  ├─ Policy Engine (tool allowlist, FS boundaries, network policy)
  ├─ Approval Service (human gate before disclosure)
  └─ Audit/Event Log (immutable run timeline)

[Data Plane: Untrusted Scan Data]
  ├─ Input APK (hostile)
  ├─ Workspace /runs/{run_id}/ (ephemeral, per-run)
  ├─ Decompiled sources + intermediate tool outputs
  └─ Normalized evidence JSON + final artifacts

Execution Flow:
APK -> apk_workspace_init -> apk_metadata_extract -> manifest_surface_analysis
    -> jadx_decompile -> (static_rule_engine || secrets_detection)
    -> optional dataflow_analysis -> findings_aggregation -> owasp_mapping
    -> risk_scoring -> bounded_llm_triage -> report_generation -> artifact_packaging
    -> approval_gate (stop until human approves)
```

OpenClaw is strictly coordinator/control-plane; scanners remain deterministic tools called through Skills.

Recommended adoption order:
- keep deterministic extraction authoritative
- add OpenClaw for isolation, policy, retries, checkpoints, and approval gates
- add bounded advisory reasoning only after normalized evidence exists

---

## 2) Control Plane vs Data Plane Separation

### Control Plane
- OpenClaw workflow definitions, skill manifests, policy definitions, approval rules, audit logs.
- No direct execution of untrusted APK content.
- Coordinator reads normalized JSON only (not raw decompiled files).

### Data Plane
- APK bytes, extracted manifest/resources, decompiled source, rule outputs, flow outputs, findings artifacts.
- Stored under run-scoped path only: `/runs/{run_id}`.
- Never receives capability to modify workflow/registry/policy.

### Enforcement
- Filesystem sandbox: skill mounts restricted to run path (`/runs/{run_id}`) + read-only tool binaries.
- Path guard: deny path traversal and symlink escape (`realpath` must remain under run root).
- Tool invocation guard: only manifest-declared tool IDs are executable.
- No arbitrary shell primitive exposed to skill logic.

---

## 3) Deterministic Layer vs LLM Layer

The LLM layer below is target state; nothing in the current runtime calls an LLM.

### Deterministic Layer (authoritative)
- APK scanning, manifest extraction, decompilation, static rules, secrets detection, dataflow extraction, evidence capture.
- Produces machine-verifiable findings with provenance.

### LLM Layer (advisory bounded step)
Allowed:
- Deduplication
- Confidence refinement
- OWASP contextualization
- Remediation text improvement
- Evidence correlation and analyst-facing prioritization

Disallowed:
- Creating new finding IDs
- Adding claims without evidence reference
- Tool execution
- Workflow mutation
- Promoting hypotheses into canonical findings without deterministic support

Guardrails in OpenClaw:
- Input to LLM is normalized JSON only.
- Output schema validator rejects unsupported fields.
- Post-LLM verifier ensures every finding links to pre-existing evidence IDs.

---

## 4) Lobster Workflow (behavioral requirements)

Reference definition: `workflows/lobster.maestroid.workflow.yaml`

For every step:
- Failure modes are explicit per state (`failure_modes`, e.g. `INPUT_INVALID`, `TOOL_FAIL`, `TOOL_TIMEOUT`, `POLICY_VIOLATION`, `EVIDENCE_INCOMPLETE`); the approval gate's timeout is its own transition (`on_timeout`).
- Retry policy is explicit (`max_attempts: 2` for the retryable errors `TOOL_TIMEOUT`, `TRANSIENT_IO`, `TOOL_TEMP_FAIL`).
- Checkpoint emitted after each successful step (`checkpoint.json`).
- Artifact persistence policy defined per output class (raw, normalized, report).
- Audit events include: start/end status, tool id/version, input artifact IDs, output artifact IDs, policy hash.

Workflow is resumable by restoring the latest checkpoint and replaying from next state with same workflow+skill hashes.

In the current repo, this should be understood as target-state workflow governance layered over the existing maestroid skill graph, not as a second competing analysis pipeline.

---

## 5) Prompt Injection and Untrusted Skill Defense

- Decompiled source is untrusted data; never interpreted as control instructions.
- Tool output is parsed as data, not executable commands.
- No dynamic skill installation during scan runs.
- Skill loading restricted to vendored, signed, hash-pinned registry.
- Third-party skills run in untrusted tier with stricter quotas and no network.

---

## 6) Observability and Replay

OpenClaw audit stream records:
- Workflow transition events
- Skill invoke/complete/fail events
- Tool invocation metadata (tool id/version/args hash)
- File write events (artifact id/path hash/size)
- Approval gate decisions

Replay procedure:
1. Load run manifest (`run_id`, workflow hash, skill manifest hashes, policy hash).
2. Reconstruct toolchain versions from pinned records.
3. Restore input APK by SHA-256.
4. Re-execute from checkpoint or full replay.
5. Compare finding set hash and artifact hashes for determinism drift.

---

## 7) Extensibility and Versioning

- New research tool = new Skill package + schema + tool policy entry.
- Optional branch = Lobster conditional path keyed by a run-mode setting (for example a research mode; the current CLI's `--profile` selects an exploitability policy, not a workflow branch).
- Bounded analyst-assist stages should consume normalized findings and emit advisory artifacts, not mutate deterministic evidence artifacts.
- Versioning:
  - Skills: semantic version + content hash.
  - Rule packs: independent version + digest.
  - OWASP mapping tables: separate data package version.
  - Workflow graphs: immutable version ID + migration notes.

Backwards compatibility: workflow runner supports N and N-1 schema versions for findings ingestion.

---

## 8) Scaling and CI/CD

### Batch scaling
Current runtime: `maestroid-batch` (`src/maestroid/batch.py`) scans a folder of APKs one at a time, each in its own `maestroid.cli` subprocess, resumes by skipping apps whose `run_manifest.json` matches the input's SHA-256, and writes `summary.md`, `summary.json` and `findings.csv`. The items below are target state.
- Queue-backed run scheduler with per-tenant worker pools.
- Workspace lifecycle manager with TTL cleanup.
- Shared read-only tool cache; run-local write paths only.
- Deterministic shard assignment by APK hash for reproducible distribution.

### CI/CD integration
Current runtime: the CLI writes `findings.json` and `run_manifest.json` and reports through exit codes (`--require-complete` exits 5 on an incomplete run). The items below are target state; the runtime writes no SARIF.
- Optional SARIF upload stage for code scanning systems.
- Policy-driven fail gates (e.g., fail build on high-severity/high-confidence findings).
- Differential scan mode compares against prior approved baseline.

---

## 9) Human Approval Gateway

`approval_gate` is terminal-blocking until authenticated approver action:
- Approve: allow disclosure package export.
- Reject: mark run as `blocked_review_required` and retain artifacts.
- Timeout: auto-block and require manual reopen.

No external disclosure action is reachable from automated path without this gate.

## 10) What OpenClaw Should And Should Not Do Here

OpenClaw is a strong fit for:
- skill isolation and policy enforcement
- retries, checkpoints, and audit logging
- run supervision over hostile APK inputs
- bounded post-analysis triage, correlation, prioritization, and report drafting

OpenClaw is a poor fit for:
- replacing deterministic manifest, rule, secret, or dataflow extraction with agents
- free-form multi-agent reasoning over raw decompiled code
- agent-created canonical findings without deterministic evidence
