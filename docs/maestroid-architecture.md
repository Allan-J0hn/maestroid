# Maestroid: Deterministic Static Security Analysis For Android APKs

## Current Positioning

Maestroid should be understood as a deterministic, evidence-first APK analysis pipeline first, and a future OpenClaw-governed platform second.

Near-term priorities are:
- improve precision, prioritization, and artifact quality on real APKs
- preserve reproducibility and explicit contracts across the runtime path
- add orchestration and agentic assistance only where they improve analyst throughput without weakening evidence quality

The current runtime path is the internal Python implementation:
- CLI -> workflow engine -> registered skills -> findings/report artifacts

OpenClaw material in this repository is best treated as target-state orchestration design and contract packaging, not the current runtime executor.

## 1) System Intent and Design Principles

Maestroid is a defensive, deterministic, evidence-first static analysis platform for Android APK auditing.

### Objectives
- Accept an APK and treat it as hostile input.
- Execute reproducible static analysis using multiple open-source tools.
- Detect and normalize security findings aligned with OWASP MASVS, MASWE, and Mobile Top 10.
- Use LLM or agentic reasoning only for bounded post-analysis tasks such as deduplication, triage, confidence refinement, risk contextualization, remediation quality, and analyst-facing prioritization. No LLM runs in the pipeline today; every stage is deterministic code.
- Produce disclosure-safe artifacts for human review, CI/CD, and responsible disclosure workflows.

### Non-Goals
- No exploit generation.
- No exploit proof-of-concept output.
- No runtime hooking/dynamic instrumentation.
- No autonomous disclosure; all disclosure transitions require human approval.
- No free-form multi-agent APK analysis runtime over raw decompiled content.

### Core Design Constraints
- Reproducibility is mandatory.
- Determinism preferred over heuristic cleverness.
- Every finding must have traceable deterministic evidence.
- LLM output must never create unsupported findings.
- All risk assessments carry confidence levels.

---

## 2) High-Level Architecture (Diagram Description)

The layers below are the target-state design. Today all of it runs in one Python process: the CLI (`src/maestroid/cli.py`) resolves the input and creates a temporary workspace, `WorkflowEngine` (`src/maestroid/workflow_engine.py`) runs the states of `workflows/maestroid.workflow.json`, every skill runs in process, and `contracts.py` validates each skill's inputs and output. There is no policy engine, skill sandbox, artifact store or provenance graph beyond the `artifact_loop` record in `run_manifest.json`.

### Logical Layers
1. **Control Plane**
   - Workflow Engine (deterministic state machine / DAG runtime).
   - Policy Engine (tool allowlist, network policy, role permissions).
   - Run Orchestrator (job lifecycle, retries, failure handling).

2. **Execution Plane**
   - Sandboxed Skill Runners (one skill container/process per step).
   - Tool Adapters (jadx, aapt/aapt2 with apkanalyzer as last resort, apksigner, rules engine, secret scanner with optional apk-obfuscan; dataflow is maestroid's own profile-backed analysis, not a FlowDroid adapter).
   - Artifact Store Writer (append-only, content-addressed outputs).

3. **Evidence Plane**
   - Raw tool outputs (immutable).
   - Normalized intermediate entities (components, endpoints, findings).
   - Provenance graph linking finding -> evidence -> tool run -> input hash.

4. **Reasoning Plane (Bounded Advisory Stage)**
   - Today: the `llm-triage` stage only drops findings with a repeated `finding_id` and records `llm_assist.used: false` on every finding; no LLM runs. Prioritization (exploitability score and P1-P3 tier) comes from the deterministic `risk-scorer`, and remediation text from rule metadata.
   - Target state: clustering, triage and confidence calibration (bounded by evidence), evidence correlation and remediation guidance generation.

5. **Reporting Plane**
   - findings.json (canonical schema).
   - report.md and apk-overview.md (human-readable).
   - run_manifest.json (run record: tooling, input, completeness, artifact loop).

### Trust Boundaries
- **Boundary A:** Untrusted APK input -> Intake Sandbox.
- **Boundary B:** Skill execution plane -> Control plane via typed RPC only.
- **Boundary C:** LLM stage (target state; none runs today) -> Read-only normalized evidence, no shell/tool execution.
- **Boundary D:** Output publication -> Human approval gate before disclosure.

### Data Flow (Conceptual)
APK or .xapk -> Input Resolution/Hash -> Manifest/Structure Extraction -> Decompilation -> Static Modules -> Optional Dataflow -> Normalization -> Scoring -> Deduplication -> Artifacts -> Human Review.

---

## 3) Skill / Module Breakdown

All skills are deterministic, side-effect bounded, and output typed JSON. Skills are registered in `src/maestroid/registry.py`; each one's payload is held in memory for the skills after it, and only the CLI writes files (§7).

## 3.1 Skill Contract
Each skill receives the run context (`RunContext` in `src/maestroid/models.py`):
- run_id
- apk_sha256 (of the APK analyzed)
- workspace and run flags (dataflow, strict tools, keep sources, exploitability and dataflow profiles)
- the payloads of the skills that ran before it

Each skill returns (`SkillResult`):
- status (success/partial/failed)
- produced_artifact_refs
- structured_payload
- metadata (tool name and version, command signature, start/end timestamps)

Before a skill runs, the workflow engine validates the upstream payloads it requires against `src/maestroid/contracts.py`; after it runs, it validates the skill's own payload. A contract violation stops the run.

## 3.2 Required Skills

Before the workflow starts, the CLI resolves the input (`src/maestroid/input_resolution.py`): an APK is analyzed as it is; an .xapk v2 container is checked, its base APK is extracted into the workspace and analyzed, and its splits are inventoried; anything else is rejected with exit code 3 and a failed `run_manifest.json`. The CLI also computes the SHA-256 of the input and of the analyzed APK.

The workflow's `create_workspace` state names a `workspace-init` skill that is not registered: the engine skips it, because the CLI has already created the temporary workspace.

### 1. apk-unpack
- Open the APK as a zip archive (the `validate_input` state).
- Extract baseline metadata with aapt/aapt2 badging (package name, version, SDK info, debuggable) and signing cert details with `apksigner verify`.
- The app identity in every output is these fields, with the binary manifest's values and then the file name as fallbacks (`src/maestroid/analysis/app_identity.py`).
- Output: the `apk-unpack` payload.

### 2. manifest-analysis
- Parse AndroidManifest.xml and associated resources.
- Enumerate exported activities/services/receivers/providers.
- Extract intent filters, deep links/app links (one row per URI combination Android matches: every scheme x authority x path, and every scheme x scheme-specific part, of the `<data>` elements of one browsable filter; capped at 1,000 rows per filter and 10,000 per manifest), custom permissions, provider authorities, FileProvider, queries visibility, cleartext settings, and network security config references (the referenced config file is not evaluated).
- Parsed with aapt or aapt2 (attributes bound by resource ID, `src/maestroid/android/`), apkanalyzer as a last resort.
- Output: the `manifest-analysis` payload (attack surface).

### 3. decompile-analysis
- Run jadx with the version pinned in `tools/toolchain.lock.json` (1.5.6); `--strict-tools` rejects any other version and ends the run as `failed`.
- Record the outcome (executed, executed_with_errors, no_sources, timed_out, jadx missing or failed) and write jadx's deobfuscation map to the workspace.
- Build source index (class, method, file map).
- Output: the `decompile-analysis` payload (decompiled index and source references).

### 4. secrets-scan
- Extract strings from resources and decompiled code.
- Detect hardcoded credentials/tokens/keys using deterministic regex rules, optionally enriched by apk-obfuscan (`--enable-obfuscan-secrets`).
- Output: the `secrets-scan` payload.

### 5. rule-engine
- Pattern matching over decompiled source and manifest facts, driven by the rule pack (`rules/rule-pack-v1.json`, generated from `rules/families/`): WebView JavaScript, addJavascriptInterface, weak digests, insecure cipher modes, weak random, insecure file modes, sensitive logging, cleartext traffic, trust manager overrides, and exported components without permission (severity tiered by exposure class).
- Shipped Android WebView/API misuse coverage is owned by the canonical rule-pack path and executed through an Android-aware detector built from rule-pack metadata; the separate API misuse detector family remains experimental until promoted through contracts and benchmarks.
- Output: the `rule-engine` payload.

### 6. dataflow-analysis (optional, `--enable-dataflow`)
- Execute deterministic profile-backed source/sink correlation over decompiled source.
- Identify flows from user input, intents, external storage, IPC, and network responses to sinks such as network, logs, files, and third-party SDK calls.
- Emit structured flow evidence with source/sink locations, taint chain, ownership, confidence basis, profile metadata, coverage, and limitations.

### 7. findings-normalizer
- Merge all deterministic findings into canonical schema.
- Attach provenance and evidence references.
- Map to OWASP MASVS / MASWE / Mobile Top 10 and CWE where applicable.
- Output: the `findings-normalizer` payload.

### 8. risk-scorer
- Deterministic risk score and exploitability (score, P1-P3 tier, rationale, factors) from severity, confidence, evidence and attack-surface context, weighted by the exploitability policy (`rules/exploitability-policy-*.json`, chosen with `--profile` or `--exploitability-policy`).
- Output: the `risk-scorer` payload.

### 9. llm-triage
- Despite its name, no LLM runs here: the stage drops findings with a repeated `finding_id` and sets `llm_assist` on every finding to `used: false`.
- Output: the `llm-triage` payload.

### 10. report-generator
- Build the findings.json payload, report.md and apk-overview.md, and the run's completeness record.
- Include confidence, impact context, and remediation guidance.
- Output: the `report-generator` payload, which the CLI writes out (§7).

### Optional future control plane
- OpenClaw can wrap the above skills for isolation, retry/checkpoint semantics, policy enforcement, approval gates, and audit logs.
- That control-plane migration should preserve the current skill contracts and artifact shapes.

---

## 4) Deterministic Workflow Graph

## 4.1 Primary Flow
The graph is `workflows/maestroid.workflow.json`, run by `src/maestroid/workflow_engine.py`; see also `docs/architecture-diagram.mmd`.
1. Resolve the input in the CLI (.apk as is, base APK of an .xapk v2, anything else rejected) and hash it.
2. Create an ephemeral temporary workspace (CLI; the `create_workspace` state is a no-op).
3. Run structural analysis (apk-unpack, then manifest-analysis).
4. Run decompilation (decompile-analysis).
5. Run static rule modules (rule-engine and secrets-scan: a parallel state whose branches run one after another in branch-id order).
6. Optional dataflow-analysis (`--enable-dataflow`).
7. Aggregate deterministic findings, normalize schema and attach provenance (findings-normalizer).
8. Score risk and exploitability (risk-scorer).
9. Deduplicate by `finding_id` (llm-triage; no LLM runs).
10. Generate artifacts (report-generator; the CLI validates findings.json against `schemas/findings.schema.json` and writes findings.json, report.md, apk-overview.md, run_manifest.json, and `decompiled/` with `--keep-sources`).
11. Stop at the `completed_review_required` terminal state (findings.json `run.status` is `blocked_review_required`): findings go to human review, and nothing is published or disclosed by maestroid.

## 4.2 Failure Handling States
Terminal states actually reached:
- **completed_review_required:** the workflow ran to the end. A skill that returns `partial` (aapt or jadx missing, jadx failed or timed out, no decompiled sources) does not stop the run; the gap is recorded as run completeness (`completeness` in run_manifest.json, `run.failure_reasons` in findings.json, banners in both reports). `--require-complete` turns an incomplete run into exit code 5 after every output is written.
- **failed:** apk-unpack, manifest-analysis, decompile-analysis, findings-normalizer, risk-scorer or report-generator returned `failed`; today that is decompile-analysis when `--strict-tools` rejects the jadx version. Only `run_manifest.json` is written, with a `failure_reason`, and the CLI exits 1. A failed dataflow-analysis continues to findings-normalizer, and a failed llm-triage to report-generator.

Other outcomes:
- **Input rejected** (exit 3): not an APK or .xapk v2; a failed `run_manifest.json` records the input hash and the reason.
- **Kept sources conflict** (exit 4): `--keep-sources` with an existing `<output-dir>/decompiled/`; refused before anything runs. A failed copy ends the run as `failed`.
- **Contract violation:** a skill input or output that fails `contracts.py` raises an error and stops the run without outputs.

Declared but not implemented by the engine: the `blocked_policy_violation` terminal state (no transition leads to it) and `failure_handling` (retry policy, non-retryable error codes).

## 4.3 Optional Multi-Agent Separation
- **Coordinator Agent:** manages state machine and policy checks.
- **Runner Agent:** executes tools only (no free-form reasoning).
- **Analyzer Agent:** consumes normalized evidence only; no shell access.
- **Reporter Agent:** formatting and artifact rendering only.

Role isolation is enforced with separate credentials, scoped capabilities, and artifact-only communication.

This remains a later-stage option. The preferred near-term shape is a single bounded analyzer/reporter assist over normalized findings rather than a runtime swarm over raw APK artifacts.

---

## 5) Findings Data Model (Canonical)

Canonical schema is defined in schemas/findings.schema.json (`schema_version` 1.0.0): top-level `run`, `apk`, `toolchain`, `attack_surface`, `findings` and `summary` (counts by severity, confidence band and priority). The CLI validates every findings.json against it before writing; `src/maestroid/contracts.py` validates the findings at each skill boundary.

Required characteristics per finding:
- Unique finding_id and deterministic rule/tool identifiers.
- Evidence traceability (artifact refs + snippet + precise location fields).
- OWASP mapping (MASVS/MASWE required; Mobile Top 10 and CWE optional).
- Confidence and severity separated.
- LLM contribution metadata (`llm_assist`, for auditability; `used: false` on every finding today).

Core fields per finding include:
- location: file_path, class_name, method_name, line_start/line_end
- evidence: summary, code_snippet (if applicable), artifact_refs, and source/sink/taint_chain for dataflow
- component (if applicable)
- detector: tool, rule_id, deterministic
- confidence (0-1)
- severity
- risk_score and exploitability (score, P1-P3 tier, rationale, factors)
- remediation
- provenance: run_id, skill, artifact_id, parent_artifacts

Findings do not record whether they sit in first-party or third-party code, and rule-pack and secrets findings report method_name "unknown".

---

## 6) Security Model for Agent Execution

## 6.1 Threat Assumptions
- APK is fully untrusted and may attempt parser abuse.
- Tools may contain latent vulnerabilities.
- LLM may hallucinate or overgeneralize.
- Misconfiguration could leak sensitive data.

## 6.2 Controls
Target-state controls. Today the runtime does not sandbox skills or the network: the workspace is a temporary directory removed after the run, tool versions are pinned in `tools/toolchain.lock.json` (`--strict-tools` enforces jadx's; `docker/strict-runtime.Dockerfile` builds the pinned toolchain), .xapk inputs have size, entry and compression-ratio caps, jadx has a timeout (`MAESTROID_JADX_TIMEOUT_SECONDS`), and `--allow-network` is only recorded in run_manifest.json.
- Ephemeral per-scan workspace and disposable runtime.
- No outbound network by default; explicit allowlist exceptions only.
- Read-only base images; write access only to run-scoped workspace.
- Signed/pinned toolchain versions and checksums.
- Strict skill allowlisting and typed RPC contracts.
- No arbitrary shell access in skill runtime.
- Input/output size caps and parser timeout controls.
- Secret redaction in logs/reports where policy requires.

## 6.3 Control Plane vs Data Plane Separation
- Untrusted APK content never enters control-plane execution context directly.
- Control plane stores only normalized metadata and references.
- Raw APK and decompiled content remain in isolated evidence store with controlled access.

## 6.4 Disclosure Safety Gate
- Final state is `completed_review_required` (findings.json `run.status`: `blocked_review_required`).
- maestroid has no disclosure export; any disclosure is a human step outside the pipeline, after review and an optional legal/compliance checklist.

---

## 7) Output Artifacts

Written by the CLI to `--output-dir`.

## 7.1 Mandatory
1. findings.json
   - Deterministic, schema-validated, evidence-backed.
2. report.md
   - Executive summary.
   - Risk distribution.
   - Technical findings and evidence links.
   - Remediation guidance and confidence statements.
3. apk-overview.md
   - Identity, attack surface summary, code footprint, declared interaction points, priority review targets.
4. run_manifest.json
   - Run id, terminal state, input (APK or .xapk with its splits), tool binaries and versions, artifact digests, artifact loop (skill runs and evidence coverage), completeness. A failed or rejected run writes only this file, with `failure_reason`.

## 7.2 Optional
- `decompiled/` with `--keep-sources`: the decompiled tree the findings point into (third-party code; keep it out of version control).

## 7.3 Batch Scanning
`maestroid-batch` (`src/maestroid/batch.py`) runs the single-app CLI on every `.apk`/`.xapk` in its inputs, one subprocess after another, writing each app's outputs to `<batch-out>/<app>/` plus `summary.md`, `summary.json`, `findings.csv` and `batch.log`. Rerunning resumes; exit codes 6 (an app failed) and 7 (`--require-complete`, an app incomplete).

## 7.4 Not Implemented
- SARIF export.
- Responsible disclosure template.
- Differential scan report (baseline vs current).

---

## 8) Roadmap

The maintained project roadmap lives in [docs/roadmap.md](roadmap.md).

---

## 9) Scaling Roadmap

Future; none of this is built. Today `maestroid-batch` scans a folder of apps sequentially on one machine (§7.3).

## v2 (Production-Ready Research Platform)
- Multi-tenant job queue with isolated runners.
- Plugin framework for academic tools.
- SDK fingerprinting and third-party library vulnerability lookup.
- Differential analysis by app version lineage.

## v3 (Large-Scale Corpus Intelligence)
- Distributed batch scanning.
- Cross-app pattern mining and risk calibration datasets.
- Feedback loop for precision/recall tuning.
- Optional ML prioritization (strictly evidence-constrained).

---

## 10) Risk Analysis

## 10.1 False Positives
- Pattern over-matching in obfuscated code.
- Library code triggering app-level rules.
- Static indicators without runtime exploitability.

Mitigations:
- Rule metadata confidence priors.
- Dedup and context enrichment.
- First-party vs third-party code attribution.

## 10.2 False Negatives
- Heavy reflection/dynamic loading.
- Native code blind spots.
- Encrypted strings/config at runtime.

Mitigations:
- Explicit coverage statements in report.
- Optional native/static add-ons in future phases.
- Differential scanning and corpus feedback.

## 10.3 Tool Noise & Non-Determinism
- Version drift, unstable parser behavior.
- Timeout-driven partial outputs.

Mitigations:
- Version pinning and run manifests.
- Stable execution order.
- Partial-result marking (run completeness, report banners, `--require-complete`).

---

## 11) Evaluation Methodology

## 11.1 Datasets
- Benchmark suites (e.g., DroidBench-like dataflow cases where legally usable).
- Curated internal corpus with confirmed historical findings.
- Stratified sample by app size, obfuscation level, SDK targets.

## 11.2 Metrics
- Precision, recall, F1 by rule family.
- Confidence calibration quality (Brier score / calibration bins).
- Time-to-result and artifact completeness.
- Determinism score (identical output hash across repeated runs).

## 11.3 Experimental Protocol
- Fixed toolchain versions and seed inputs.
- Repeat each scan N times to check output stability.
- Separate deterministic detector quality from the quality of any future LLM-assisted triage.
- Human expert adjudication for disagreement cases.

## 11.4 Acceptance Criteria
Standing criteria for every change:
- 100% schema-valid findings.json outputs for successful runs (the CLI validates each one).
- Deterministic reproducibility threshold met (target >= 99% identical finding set across repeats of the same decompiled tree; jadx itself can vary between runs).
- Evidence traceability coverage at 100% of findings (`artifact_loop.evidence_coverage` in run_manifest.json).
- No unsupported LLM-originated findings.

---

## 12) Responsible Disclosure Workflow

1. Analyzer produces findings and report artifacts.
2. Human reviewer validates high/critical findings.
3. Optional legal/compliance review.
4. Disclosure package generated from template.
5. External disclosure occurs outside automated pipeline.

The system intentionally halts before step 5 without explicit human action.
