# Skill Contracts (Deterministic)

Each skill must implement a typed input/output contract and run under policy constraints.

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
- No arbitrary shell execution.
- No dynamic network access unless explicitly allowlisted by policy.
- No mutation outside run-scoped workspace.
- Deterministic ordering of emitted findings.
