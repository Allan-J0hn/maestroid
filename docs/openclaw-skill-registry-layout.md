# OpenClaw Skill Registry Layout

This layout describes the target-state packaged OpenClaw registry for maestroid.

At present, it is used to organize and validate the OpenClaw design pack that ships with the repository. The active APK runtime still executes the internal maestroid Python skill registry and workflow engine.

```text
openclaw/
  skills/
    registry.yaml                    # authoritative pinned registry
    packages/
      apk_workspace_init/
        skill.yaml                   # local package manifest (id, version, hash)
        skill.py
      apk_metadata_extract/
        skill.yaml
        skill.py
      manifest_surface_analysis/
        skill.yaml
        skill.py
      jadx_decompile/
        skill.yaml
        skill.py
      static_rule_engine/
        skill.yaml
        skill.py
      dataflow_analysis/
        skill.yaml
        skill.py
      secrets_detection/
        skill.yaml
        skill.py
      findings_aggregation/
        skill.yaml
        skill.py
      owasp_mapping/
        skill.yaml
        skill.py
      risk_scoring/
        skill.yaml
        skill.py
      bounded_llm_triage/
        skill.yaml
        skill.py
      report_generation/
        skill.yaml
        skill.py
      artifact_packaging/
        skill.yaml
        skill.py

schemas/
  skills/
    *.input.json                     # per-skill typed input contracts
    *.output.json                    # per-skill typed output contracts

workflows/
  lobster.maestroid.workflow.yaml    # target-state Lobster orchestration graph

mappings/
  owasp/
    masvs_map.v1.json
    maswe_map.v1.json

models/
  risk/
    scorer.v1.json
```

## Registration Rules
- Skill IDs are immutable once published.
- Every skill version must include SHA-256 digest and signature.
- Registry is vendored in repository and loaded read-only.
- Dynamic install and remote fetch are disabled during scan runs.
- Workflow references skills by `{id, version}` and fails closed on mismatch.

Adoption guidance:

- preserve parity with the internal maestroid skill contracts before treating this registry as an execution source of truth
- mirror mature deterministic behavior into this layout after runtime behavior and evaluation coverage are stable
