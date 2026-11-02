# OpenClaw Skills Specification (Target-State Mandatory Contract Pack)

This specification describes the target-state OpenClaw skill contract surface for maestroid.

It is currently used as design and validation material in this repository. The active APK runtime still executes the internal maestroid Python skills and workflow engine. Any migration to OpenClaw should preserve the same evidence-backed behavior and artifact contracts.

The per-skill input and output schemas are in `schemas/skills/` and the tool and file-access policy in `openclaw/skills/registry.yaml`; this page summarizes them.

All skills are deterministic unless explicitly marked advisory (`bounded_llm_triage`). The current runtime has no LLM step: its `llm-triage` stage only drops duplicate `finding_id`s.
Common input envelope:
- `run_id`, `apk_sha256`, `workspace_root`, `input_artifact_refs[]`, `config`, `policy_hash`

Common output envelope:
- `status`, `output_artifact_refs[]`, `payload`, `tool_invocations[]`, `skill_version`, `skill_hash`, `deterministic`

## 1) apk_workspace_init
- Purpose: validate APK input, create isolated `/runs/{run_id}` workspace, compute initial hashes.
- Input schema: `{apk_path: string, run_id: string}`
- Output schema: `{workspace_root: string, input_apk_ref: string, apk_sha256: string}`
- Allowed tools: `fs.create_workspace`, `fs.hash`
- File access: read input APK path; write `/runs/{run_id}/**`
- Network: denied
- Write outside workspace: no

## 2) apk_metadata_extract
- Purpose: extract package metadata and signing details.
- Input schema: `{input_apk_ref: string}`
- Output schema: `{package_name, version_name, version_code, min_sdk, target_sdk, debuggable, allow_backup, signing}`
- Allowed tools: `apk.aapt_dump`, `apk.apksigner_info`, `fs.hash`
- File access: read `/runs/{run_id}/input.apk`; write `artifacts/apk_metadata.json`
- Network: denied
- Write outside workspace: no

## 3) manifest_surface_analysis
- Purpose: enumerate attack surface from manifest/resources.
- Input schema: `{input_apk_ref: string, apk_metadata_ref: string}`
- Output schema: `{exported_components[], intent_filters[], deep_links[], custom_permissions[], provider_authorities[], queries_visibility[], file_provider?, cleartext_traffic_permitted?, network_security_config?, component_details?, application?, provenance?, warnings?, notes?, tooling?}`
- Allowed tools: `apk.manifest_parse`
- File access: read input APK; write `artifacts/attack_surface.json`
- Network: denied
- Write outside workspace: no

## 4) jadx_decompile
- Purpose: deterministic decompilation and source index generation.
- Input schema: `{input_apk_ref: string, jadx_profile: string}`
- Output schema: `{decompile_index_ref: string, source_root: string, classes_index[]}`
- Allowed tools: `reverse.jadx`
- File access: read input APK; write `decompiled/**`, `artifacts/decompile_index.json`
- Network: denied
- Write outside workspace: no

## 5) static_rule_engine
- Purpose: AST/pattern detection across decompiled code + manifest context.
- Input schema: `{source_root: string, ruleset_version: string, attack_surface_ref: string}`
- Output schema: `{findings[], ruleset_version}`
- Allowed tools: `analysis.ast_rules`
- File access: read `decompiled/**`, `attack_surface.json`; write `artifacts/rule_findings.json`
- Network: denied
- Write outside workspace: no

## 6) dataflow_analysis
- Purpose: source-to-sink static flow extraction (optional workflow branch).
- Input schema: `{input_apk_ref: string, source_sink_profile: string}`
- Output schema: `{flows[], sources[], sinks[], coverage, profile, limitations, notes, tooling}`
- Allowed tools: `analysis.profiled_static_dataflow`
- File access: read input APK/decompiled; publish logical artifact ref `artifact:dataflow-analysis:raw`
- Registry drift: `openclaw/skills/registry.yaml` still declares the tool `analysis.flowdroid` and the write path `artifacts/dataflow_findings.json`, and the runner agent in `openclaw/agents/multi-agent.profile.yaml` lists `analysis.flowdroid`.
- Network: denied
- Write outside workspace: no

## 7) secrets_detection
- Purpose: deterministic string extraction + secret rule matching.
- Input schema: `{source_root: string, secret_ruleset_version: string}`
- Output schema: `{findings[], ruleset_version}`
- Allowed tools: `analysis.string_extract`, `analysis.secret_rules`
- File access: read `decompiled/**`; write `artifacts/secrets_findings.json`
- Network: denied
- Write outside workspace: no

## 8) findings_aggregation
- Purpose: merge deterministic findings and attach provenance.
- Input schema: `{rule_findings_ref, secrets_findings_ref, dataflow_findings_ref?}`
- Output schema: `{findings[], evidence_index[]}`
- Allowed tools: `analysis.normalize`
- File access: read artifacts; write `artifacts/findings_aggregated.json`
- Network: denied
- Write outside workspace: no

## 9) owasp_mapping
- Purpose: map findings to MASVS, MASWE, Mobile Top10, CWE.
- Input schema: `{findings_aggregated_ref, mapping_version}`
- Output schema: `{findings_mapped[]}`
- Allowed tools: `analysis.mapping_table`
- File access: read aggregated findings + mapping tables; write `artifacts/findings_mapped.json`
- Network: denied
- Write outside workspace: no

## 10) risk_scoring
- Purpose: deterministic severity/confidence scoring baseline.
- Input schema: `{findings_mapped_ref, scoring_profile_version}`
- Output schema: `{findings_scored[], score_summary}`
- Allowed tools: `analysis.risk_model`
- File access: read mapped findings + scoring config; write `artifacts/findings_scored.json`
- Network: denied
- Write outside workspace: no

## 11) report_generation
- Purpose: render developer-ready outputs.
- Input schema: `{findings_triaged_ref, template_version}`
- Output schema: `{report_md_ref, sarif_ref?}`
- Allowed tools: `report.render_markdown`, `report.render_sarif`
- File access: read triaged findings; write `artifacts/report.md`, optional `artifacts/findings.sarif`
- Network: denied
- Write outside workspace: no

## 12) artifact_packaging
- Purpose: produce final canonical artifacts and run manifest.
- Input schema: `{findings_triaged_ref, report_md_ref, run_metadata}`
- Output schema: `{findings_json_ref, report_md_ref, run_manifest_ref, disclosure_bundle_ref?}`
- Allowed tools: `artifact.bundle`, `fs.hash`
- File access: read artifacts; write `output/**`
- Network: denied
- Write outside workspace: no

## Bounded advisory step: bounded_llm_triage
- Purpose: deduplication, confidence refinement, OWASP context explanation, remediation language, and analyst-facing prioritization over existing evidence.
- Input schema: `{findings_scored_ref, llm_constraints: {input_mode, allowed_operations[], create_new_findings}}`
- Output schema: `{findings_triaged[], llm_policy_enforced}`
- Allowed tools: `llm.structured_reasoning`
- File access: read scored findings; write `artifacts/findings_triaged.json`
- Network: denied
- Write outside workspace: no
- Guardrails: cannot add finding IDs, cannot modify workflow, cannot execute tools, cannot create unsupported claims from raw APK content.
