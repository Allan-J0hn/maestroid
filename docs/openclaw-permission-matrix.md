# OpenClaw Permission Matrix

This matrix describes the target-state OpenClaw execution boundary for maestroid skills and optional agent roles.

It is a design and validation artifact in the current repository. The active APK runtime still executes through maestroid's internal Python workflow and skill registry.

Skill rows summarize `openclaw/skills/registry.yaml`; agent rows summarize `openclaw/agents/multi-agent.profile.yaml`.

| Skill / Agent | Allowed Tools | Read Scope | Write Scope | Network | Write Outside Workspace |
|---|---|---|---|---|---|
| apk_workspace_init | fs.create_workspace, fs.hash | input APK path | /runs/{run_id}/** | Deny | No |
| apk_metadata_extract | apk.aapt_dump, apk.apksigner_info, fs.hash | /runs/{run_id}/input.apk | artifacts/apk_metadata.json | Deny | No |
| manifest_surface_analysis | apk.manifest_parse | /runs/{run_id}/input.apk | artifacts/attack_surface.json | Deny | No |
| jadx_decompile | reverse.jadx | /runs/{run_id}/input.apk | decompiled/**, artifacts/decompile_index.json | Deny | No |
| static_rule_engine | analysis.ast_rules | decompiled/**, attack_surface.json | artifacts/rule_findings.json | Deny | No |
| secrets_detection | analysis.string_extract, analysis.secret_rules | decompiled/** | artifacts/secrets_findings.json | Deny | No |
| dataflow_analysis | analysis.profiled_static_dataflow | input.apk, decompiled/** | artifact:dataflow-analysis:raw (logical artifact) | Deny | No |
| findings_aggregation | analysis.normalize | artifacts/*findings*.json | artifacts/findings_aggregated.json | Deny | No |
| owasp_mapping | analysis.mapping_table | findings_aggregated.json, mappings/owasp/** | artifacts/findings_mapped.json | Deny | No |
| risk_scoring | analysis.risk_model | findings_mapped.json, models/risk/** | artifacts/findings_scored.json | Deny | No |
| bounded_llm_triage | llm.structured_reasoning | findings_scored.json | artifacts/findings_triaged.json | Deny | No |
| report_generation | report.render_markdown, report.render_sarif | findings_triaged.json | artifacts/report.md, artifacts/findings.sarif | Deny | No |
| artifact_packaging | artifact.bundle, fs.hash | artifacts/** | output/findings.json, output/report.md, output/run_manifest.json | Deny | No |
| Coordinator Agent | workflow.transition, policy.evaluate, audit.emit | normalized/**, run_manifest.json | workflow state store | Deny | No |
| Runner Agent | deterministic scanner tools only | /runs/{run_id}/** | artifacts/**, decompiled/** | Deny | No |
| Analyzer Agent | normalize/mapping/risk/llm structured | artifacts/** | findings_triaged.json | Deny | No |
| Reporter Agent | report.render_markdown, report.render_sarif, artifact.bundle | findings_triaged.json | output/** | Deny | No |

The `dataflow_analysis` row differs from the registry, which still declares `analysis.flowdroid` and writes `artifacts/dataflow_findings.json`; the runner agent profile also lists `analysis.flowdroid`.

Recommended interpretation:

- scanner-facing permissions should remain deterministic and tool-bounded
- analyzer and reporter roles should operate on normalized artifacts, not raw APK content
- optional agent roles are a later-stage control-plane feature, not a statement about the current runtime path
