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
- Use LLM or agentic reasoning only for bounded post-analysis tasks such as deduplication, triage, confidence refinement, risk contextualization, remediation quality, and analyst-facing prioritization.
- Produce disclosure-safe artifacts for human review, CI/CD, and responsible disclosure workflows.

### Non-Goals
- No exploit generation.
- No exploit proof-of-concept output.
- No runtime hooking/dynamic instrumentation in MVP.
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

### Logical Layers
1. **Control Plane**
   - Workflow Engine (deterministic state machine / DAG runtime).
   - Policy Engine (tool allowlist, network policy, role permissions).
   - Run Orchestrator (job lifecycle, retries, failure handling).

2. **Execution Plane**
   - Sandboxed Skill Runners (one skill container/process per step).
   - Tool Adapters (jadx, aapt/apksigner parsing, FlowDroid adapter, rules engine, secret scanner).
   - Artifact Store Writer (append-only, content-addressed outputs).

3. **Evidence Plane**
   - Raw tool outputs (immutable).
   - Normalized intermediate entities (components, endpoints, findings).
   - Provenance graph linking finding -> evidence -> tool run -> input hash.

4. **Reasoning Plane (Bounded Advisory Stage)**
   - Deduplication and clustering.
   - Triage and confidence calibration (bounded by evidence).
   - Reverse-engineer-facing prioritization and evidence correlation.
   - Remediation guidance generation.

5. **Reporting Plane**
   - findings.json (canonical schema).
   - report.md (human-readable).
   - Optional SARIF and disclosure-ready templates.

### Trust Boundaries
- **Boundary A:** Untrusted APK input -> Intake Sandbox.
- **Boundary B:** Skill execution plane -> Control plane via typed RPC only.
- **Boundary C:** LLM stage -> Read-only normalized evidence, no shell/tool execution.
- **Boundary D:** Output publication -> Human approval gate before disclosure.

### Data Flow (Conceptual)
APK -> Intake/Hash -> Manifest/Structure Extraction -> Decompilation -> Static Modules -> Optional Dataflow -> Normalization -> LLM Triage -> Artifacts -> Human Approval Gate.

---

## 3) Skill / Module Breakdown

All skills are deterministic, side-effect bounded, and output typed JSON.

## 3.1 Skill Contract
Each skill receives:
- run_id
- apk_sha256
- input_artifact_refs
- config (versioned)
- policy snapshot

Each skill returns:
- status (success/failure/partial)
- produced_artifact_refs
- structured_payload
- deterministic metadata (tool version, command signature, start/end timestamps)

## 3.2 Required Skills

### 1. apk-unpack
- Validate APK format and integrity.
- Compute SHA-256.
- Extract baseline metadata (package name, version, SDK info, flags, signing cert details).
- Output: apk_metadata.json.

### 2. manifest-analysis
- Parse AndroidManifest.xml and associated resources.
- Enumerate exported activities/services/receivers/providers.
- Extract intent filters, deep links/app links, custom permissions, provider authorities, FileProvider, queries visibility, cleartext settings, and network security config references.
- Output: attack_surface.json.

### 3. decompile-analysis
- Run jadx in deterministic mode with pinned version/config.
- Build source index (class, method, file map).
- Output: decompiled index and source references.

### 4. dataflow-analysis (optional)
- Execute deterministic profile-backed source/sink correlation over decompiled source.
- Identify flows from user input, intents, external storage, IPC, and network responses to sinks such as network, logs, files, and third-party SDK calls.
- Emit structured flow evidence with source/sink locations, taint chain, ownership, confidence basis, profile metadata, coverage, and limitations.

### 5. secrets-scan
- Extract strings from resources and decompiled code.
- Detect hardcoded credentials/tokens/keys using deterministic rules + entropy thresholds.
- Output: secrets_findings.json.

### 6. rule-engine
- AST/pattern matching for insecure WebView usage, addJavascriptInterface misuse, crypto misuse, weak random, plaintext storage indicators, insecure file permissions, improper exports, insecure intent handling, pinning absence/presence markers, provider misconfigurations.
- Shipped Android WebView/API misuse coverage is owned by the canonical rule-pack path and executed through an Android-aware detector built from rule-pack metadata; the separate API misuse detector family remains experimental until promoted through contracts and benchmarks.
- Output: rule_findings.json.

### 7. findings-normalizer
- Merge all deterministic findings into canonical schema.
- Attach provenance and evidence references.
- Map to OWASP MASVS / MASWE / Mobile Top 10 and CWE where applicable.
- Output: findings.normalized.json.

### 8. risk-scorer
- Deterministic baseline severity from rule metadata + context factors.
- Optional LLM refinement constrained to existing evidence only.
- Output: findings.scored.json.

### 9. report-generator
- Build report.md, findings.json, optional SARIF, disclosure template.
- Include confidence, impact context, and remediation guidance.
- Output: final artifacts.

### Optional future control plane
- OpenClaw can wrap the above skills for isolation, retry/checkpoint semantics, policy enforcement, approval gates, and audit logs.
- That control-plane migration should preserve the current skill contracts and artifact shapes.

---

## 4) Deterministic Workflow Graph

## 4.1 Primary Flow
1. Validate input (type, size, checksum preconditions).
2. Create ephemeral isolated workspace.
3. Run structural analysis (apk-unpack + manifest-analysis).
4. Run decompilation (decompile-analysis).
5. Run static rule modules (secrets-scan + rule-engine).
6. Optional dataflow-analysis.
7. Aggregate deterministic findings.
8. Normalize schema and attach provenance.
9. LLM triage stage (dedup/triage/confidence/remediation only).
10. Generate artifacts (findings.json, report.md, optional SARIF/template).
11. Stop at disclosure gate (human approval required).

## 4.2 Failure Handling States
- **INPUT_INVALID:** malformed APK or unsupported package format.
- **ENV_PRECHECK_FAILED:** missing tool/version mismatch.
- **SKILL_FAILED_RETRYABLE:** transient execution issue; retry with capped attempts.
- **SKILL_FAILED_NONRETRYABLE:** deterministic parser/tool failure; mark partial and continue if policy allows.
- **EVIDENCE_INCOMPLETE:** required evidence fields missing; block publication.
- **POLICY_VIOLATION:** disallowed network/tool/permission behavior.
- **LLM_POLICY_BREACH:** LLM attempted unsupported inference; discard output and use deterministic fallback.
- **REPORT_BLOCKED:** human approval not provided.

## 4.3 Optional Multi-Agent Separation
- **Coordinator Agent:** manages state machine and policy checks.
- **Runner Agent:** executes tools only (no free-form reasoning).
- **Analyzer Agent:** consumes normalized evidence only; no shell access.
- **Reporter Agent:** formatting and artifact rendering only.

Role isolation is enforced with separate credentials, scoped capabilities, and artifact-only communication.

This remains a later-stage option. The preferred near-term shape is a single bounded analyzer/reporter assist over normalized findings rather than a runtime swarm over raw APK artifacts.

---

## 5) Findings Data Model (Canonical)

Canonical schema is defined in schemas/findings.schema.json.

Required characteristics per finding:
- Unique finding_id and deterministic rule/tool identifiers.
- Evidence traceability (artifact refs + snippet + precise location fields).
- OWASP mapping (MASVS/MASWE/Mobile Top 10) and CWE optional references.
- Confidence and severity separated.
- LLM contribution metadata (for auditability).

Core fields per finding include:
- file_path, class_name, method_name
- code_snippet (if applicable)
- component_name (if applicable)
- source_tool
- evidence_refs
- confidence
- severity
- provenance chain

---

## 6) Security Model for Agent Execution

## 6.1 Threat Assumptions
- APK is fully untrusted and may attempt parser abuse.
- Tools may contain latent vulnerabilities.
- LLM may hallucinate or overgeneralize.
- Misconfiguration could leak sensitive data.

## 6.2 Controls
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
- Final state is REVIEW_REQUIRED.
- Disclosure export requires explicit human approval and optional legal/compliance checklist.

---

## 7) Output Artifacts

## 7.1 Mandatory
1. findings.json
   - Deterministic, schema-validated, evidence-backed.
2. report.md
   - Executive summary.
   - Risk distribution.
   - Technical findings and evidence links.
   - Remediation guidance and confidence statements.

## 7.2 Optional
- SARIF export.
- Responsible disclosure template.
- Differential scan report (baseline vs current).

---

## 8) Roadmap

The maintained project roadmap now lives in [docs/roadmap.md](roadmap.md).

At a high level, the roadmap order is:

- harden deterministic runtime and extraction fidelity first
- improve real-world precision before expanding detector breadth
- deepen ownership and structural interaction modeling so reports explain how APKs actually fit together
- mature reporting and publication semantics for analyst use
- adopt OpenClaw as a narrow control-plane layer only after deterministic behavior is sufficiently strong

---

## 9) Scaling Roadmap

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
- Stable execution order and retries.
- Partial-result marking with confidence penalties.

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
- Separate deterministic detector quality from LLM triage quality.
- Human expert adjudication for disagreement cases.

## 11.4 Acceptance Criteria (MVP)
- 100% schema-valid findings.json outputs for successful runs.
- Deterministic reproducibility threshold met (target >= 99% identical finding set across repeats).
- Evidence traceability coverage at 100% of findings.
- No unsupported LLM-originated findings.

---

## 12) Responsible Disclosure Workflow

1. Analyzer produces findings and report artifacts.
2. Human reviewer validates high/critical findings.
3. Optional legal/compliance review.
4. Disclosure package generated from template.
5. External disclosure occurs outside automated pipeline.

The system intentionally halts before step 5 without explicit human action.
