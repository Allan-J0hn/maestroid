# Skill Contracts (Deterministic)

Each skill must implement a typed input/output contract and run under policy constraints.

This is the generic skill envelope of the design. Neither implementation uses it exactly:
- Runtime skills (`src/maestroid/skills/`) receive the run context (`RunContext` in `src/maestroid/models.py`) and return a `SkillResult` with the fields of the Output Envelope below; the workflow engine validates their input and output payloads against `src/maestroid/contracts.py`. No policy is passed to them.
- The OpenClaw skill contracts in `schemas/skills/` (target state, not the runtime) take, apart from `apk_workspace_init`, `run_id`, `apk_sha256`, `workspace_root`, `input_artifact_refs`, `config` and `policy_hash` plus skill-specific refs, and return `status`, `output_artifact_refs`, `payload`, `tool_invocations`, `skill_version`, `skill_hash` and `deterministic`.

## Input Envelope

```json
{
  "run_id": "string",
  "apk_sha256": "string",
  "input_artifact_refs": ["string"],
  "config": {
    "version": "string",
    "params": {}
  },
  "policy": {
    "network": "disabled|allowlist",
    "allowed_tools": ["string"],
    "max_runtime_seconds": 0
  }
}
```

## Output Envelope

```json
{
  "status": "success|partial|failed",
  "produced_artifact_refs": ["string"],
  "structured_payload": {},
  "meta": {
    "tool_name": "string",
    "tool_version": "string",
    "command_signature": "string",
    "started_at": "date-time",
    "ended_at": "date-time"
  }
}
```

## Guardrails
Target-state guardrails. The runtime skills run in the maestroid process, start their tools (aapt or aapt2, apksigner, jadx, optionally apk-obfuscan) as subprocesses, and are not network-restricted; they write only to the run's temporary workspace, and emit findings in a deterministic order.
- No arbitrary shell execution.
- No dynamic network access unless explicitly allowlisted by policy.
- No mutation outside run-scoped workspace.
- Deterministic ordering of emitted findings.
