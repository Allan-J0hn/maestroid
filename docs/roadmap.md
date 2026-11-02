# Maestroid Roadmap

This roadmap describes the intended path from the current deterministic research platform to the fuller system the project is aiming to become.

It assumes the following strategic constraints remain fixed:

- deterministic extraction remains authoritative
- contracts and artifact stability matter more than feature count
- real-world precision is a higher near-term priority than detector breadth
- OpenClaw is adopted as a target-state control plane, not as a replacement for deterministic evidence generation
- agentic assistance stays bounded to post-analysis reasoning over structured evidence

## Current State Summary

As of November 2026 the deterministic core runs end to end on real APKs and is ready to be used for research at corpus scale (see `CHANGELOG.md` for the detail):

- CLI, workflow engine, skill registry and typed contracts; manifest, decompile, rules, secrets, optional dataflow, normalization, scoring, deduplication and reporting stages
- manifest parsing binds attributes by resource ID and follows PackageManager semantics; parsed with aapt or aapt2 on every APK in the 47-app test corpus
- jadx 1.5.6 pinned in `tools/toolchain.lock.json`, with its exit codes, timeouts and version checks handled
- `.xapk` v2 input; other inputs are rejected with a failed run manifest
- incomplete runs are stated in `run_manifest.json`, the reports and the exit code (`--require-complete`)
- ownership attribution uses real class names, a versioned library prefix list and publisher-namespace rules
- `--keep-sources` keeps the decompiled tree that findings point into; `maestroid-batch` scans a folder of apps and ranks findings across them
- a ground-truth test app with expected findings, checked in a strict container scan in CI; pytest on Python 3.12 and 3.15
- no LLM runs in the pipeline

The main gap is quality on real APKs, which the next step (scanning the full corpus with `maestroid-batch`) is meant to measure:

- precision: dataflow matches inside string literals and comments, and library findings crowd app findings
- findings do not say whether they sit in first-party or third-party code, so library hits cannot be filtered
- structural program understanding (component-to-code linkage, "what touches what") does not exist yet

## End-State Vision

The intended mature shape of maestroid is:

- a deterministic Android static-analysis platform that produces stable, evidence-backed technical artifacts
- a workflow that explains what the APK exposes, how it is structured, what touches what, and where the most important review targets are
- a contract-driven artifact pipeline where every claim is traceable to evidence and producing skills
- a research and benchmarking environment where rule, detector, and dataflow improvements can be measured before promotion
- an optional OpenClaw control plane that adds isolation, retries, checkpoints, audit, approval gates, and bounded analyst-assist stages without weakening evidence guarantees

## Phase 0: Runtime Hardening Baseline

Purpose:
- make the current deterministic runtime trustworthy enough to serve as the long-term foundation

Ideal implementation:
- every skill has explicit input and output contracts with artifact references and failure semantics
- the workflow produces a complete run manifest with artifact provenance for both success and partial/failure cases
- tool pinning, strict mode, and deterministic replay are standard operational paths rather than optional experiments
- partial results are clearly marked and never silently promoted as complete evidence

Status: mostly done. Failure manifests keep the artifact loop and tooling; incomplete runs are recorded in `completeness`; strict tool mode runs in CI on the test app (APK and `.xapk`); a replay test covers the strict, dataflow-enabled scan of the test app; outputs do not depend on Python's hash seed.

Remaining milestones:
- all core skills emit stable logical artifact refs (today only findings-normalizer and risk-scorer do)
- measure jadx 1.5.6 run-to-run variance at corpus scale and decide how runs record it (for example a decompiled-tree digest)

Definition of done:
- repeated runs over the same APK under the same toolchain produce stable canonical outputs
- every published artifact can be traced to producing skills and upstream evidence refs
- contract failures are caught at workflow boundaries rather than surfacing as downstream ambiguity
- partial runs are understandable from run_manifest alone

## Phase 1: Extraction Fidelity

Purpose:
- improve the quality and completeness of the deterministic evidence layer

Ideal implementation:
- manifest extraction handles binary manifests, aliases, providers, deep links, permissions, queries, network security config, and edge-case attribute resolution reliably
- APK metadata extraction captures signing, packaging, SDK targeting, debuggability, backup posture, and archive structure accurately across representative APK variants
- decompilation indexing produces stable class, file, method, and source-root mappings despite package oddities and decompiler noise
- extraction stages emit explicit confidence and limitation statements when adapters are partial

Status: manifest extraction hardened (resource-ID binding, aapt/aapt2 dialects, resource resolution, PackageManager semantics, deep links merged per intent filter as Android matches them, real-tool fixtures), `.xapk` v2 base analysis, app identity resolved from badging or the binary manifest, jadx outcomes and limitations reported.

Remaining milestones:
- a tolerant native binary-XML parser for manifests crafted to make aapt and aapt2 fail
- evaluate the network security config
- validate decompile index quality on obfuscated and mixed-language fixtures
- benchmark source-to-class and manifest-to-component mappings with positive and negative fixtures
- analyze config-split resources and native libraries of `.xapk` inputs (only the base APK is analyzed today)

Definition of done:
- manifest and decompile payloads are reliable enough to serve as first-class evidence sources for downstream reporting and scoring
- extraction-stage regressions are detectable through fixtures and evaluation rather than analyst surprise
- report sections derived from extraction data rarely require manual correction on benchmarked APKs

## Phase 2: Real-World Precision And Prioritization

Purpose:
- make the system useful on real APKs rather than only on curated synthetic cases

Ideal implementation:
- detector promotion is benchmark-gated with negative fixtures, noisy fixtures, and real-world samples
- exploitability scoring and prioritization policies separate severe-but-common indicators from review-worthy findings
- rules are calibrated to distinguish app code from SDK/library code more effectively
- the end-to-end findings benchmark becomes the primary quality gate for feature promotion

Status: started. MST-EXPORT-001 severity follows the component's exposure class; dead rule patterns (RANDOM-001, CRYPTO-002 implicit ECB, FILE-001) were fixed against real jadx output; the ground-truth test app pins the expected findings and known gaps; batch summaries rank findings across apps by exploitability score.

Milestones:
- negative fixture coverage is expanded across rule, secret, and dataflow families
- findings benchmark manifests include more real APK samples with expected high-signal review targets
- prioritization policies are tuned against false-positive-heavy outputs from real APK runs
- benchmark reports expose family-level and end-to-end regressions clearly enough for release gating

Definition of done:
- end-to-end findings precision improves materially on benchmarked real APK outputs
- promotions of new detector logic require passing both synthetic correctness and real-world precision gates
- review packets contain fewer low-value findings without hiding truly important issues

## Phase 3: Ownership And Structural Program Understanding

Purpose:
- move from surface indicators to meaningful APK structure explanations

Ideal implementation:
- ownership attribution combines app package data, source locality, library fingerprints, namespace heuristics, and rule-level hints
- manifest components are linked to decompiled classes, first-party packages, and notable capabilities
- the system builds a deterministic interaction graph showing component entrypoints, deep-link handlers, providers, IPC boundaries, WebView surfaces, storage writers, network callers, and SDK egress points
- the APK overview becomes a genuine analyst handoff document, not just an attack-surface summary

Status: ownership uses real class names, one implementation shared by all stages, a versioned library prefix list (`rules/ownership/library-prefixes-v1.json`) and publisher-namespace rules; it is used for prioritization but not recorded per finding.

Remaining milestones:
- record first-party or third-party ownership on every finding in `findings.json` and in the batch summary
- ownership model expands beyond prefix matching
- component-to-code linkage is added and benchmarked
- a deterministic “what touches what” graph is introduced for first-party code
- the standalone APK overview includes entrypoints, major interaction boundaries, first-party vs third-party splits, and priority review clusters

Definition of done:
- an analyst can open the overview artifact and quickly understand how the APK is organized and where to start reviewing
- ownership attribution errors are uncommon enough that prioritization meaningfully benefits from the signal
- structural summaries explain relationships rather than just listing declarations

## Phase 4: Deterministic Dataflow Maturity

Purpose:
- evolve dataflow from useful heuristic evidence into a measured, explainable, and promotion-ready analysis layer

Ideal implementation:
- source/sink profiles are versioned, benchmarked, and scoped by app or policy profile where needed
- method-local propagation is supplemented by controlled cross-method summaries, field propagation, and bounded unsupported-construct handling
- dataflow outputs include structured locations, taint chains, path steps, barriers, ownership, confidence basis, and limitations for every retained flow
- precision is protected through explicit exclusions and profile-specific review semantics

Status: one method segmentation is shared with the code index, results no longer depend on Python's hash seed, and flows in code of unknown ownership are ranked below first-party flows instead of dropped. Known precision problems: matches inside string literals and comments, overloaded methods sharing one summary, one source kept per assignment, OkHttpClient and Retrofit listed as both source and sink.

Milestones:
- raw dataflow evaluation expands with negative and noisy fixtures
- profile override support is integrated into regular benchmark workflows
- unsupported constructs such as reflection, dynamic loading, and native boundaries are surfaced explicitly in reports
- retained-flow selection logic is calibrated against real APK review outcomes

Definition of done:
- dataflow findings are explainable enough to be reviewed without reverse-engineering the engine itself
- benchmark coverage exists for both positive and negative dataflow behaviors
- dataflow results improve analyst prioritization instead of merely increasing output volume

## Phase 5: Reporting, Review Packets, And Publication Semantics

Purpose:
- produce artifacts that are genuinely useful to human reverse engineers, security reviewers, and downstream automation

Ideal implementation:
- the human-readable APK overview is the first artifact a reviewer opens
- the detailed report links findings, evidence, provenance, limitations, and remediation without mixing canonical evidence with advisory text
- machine-readable artifacts remain stable and schema-validated
- publication semantics distinguish clearly between deterministic evidence artifacts, normalized findings, scored findings, triaged findings, and analyst-facing summaries

Milestones:
- `apk-overview.md` becomes a stable documented output with a maintained section contract
- report templates clearly separate deterministic evidence from bounded advisory interpretation
- SARIF and other downstream exports preserve provenance and confidence context
- artifact_loop coverage is surfaced in reviewer-facing summaries when evidence refs are unresolved or partial

Definition of done:
- a reviewer can understand the APK, the evidence quality, and the priority issues without opening raw JSON first
- downstream integrations can consume machine artifacts without losing evidence provenance
- advisory language never mutates or obscures canonical evidence

## Phase 6: Benchmarking And Promotion Discipline

Purpose:
- make project evolution measurable and safe

Ideal implementation:
- every major subsystem has its own benchmark surface: extraction, detectors, findings, dataflow, ownership, overview quality, and artifact provenance
- promotion of new rule logic, scoring policies, or structural analyses is tied to benchmark deltas
- real-world corpora are stratified by size, obfuscation, language mix, and SDK footprint
- release readiness is described in terms of measured quality, not feature completion alone

Milestones:
- benchmark manifests are expanded to include more real APK cases and adversarial negatives
- CI reports benchmark deltas in a reviewer-friendly format
- a release checklist is defined around regression thresholds and required validation surfaces
- overview-quality and ownership-quality checks are added once those surfaces mature

Definition of done:
- maintainers can say why a change is safe using benchmark evidence
- quality regressions are caught before merge or release
- roadmap progress is measured by quality gates, not by accumulating subsystems

## Phase 7: OpenClaw Control-Plane Adoption

Purpose:
- add orchestration value without undermining deterministic runtime guarantees

Ideal implementation:
- maestroid’s deterministic skills remain the source of truth for extraction and canonical findings
- OpenClaw wraps the workflow for isolation, retry, checkpoint, approval, audit, and policy enforcement
- advisory stages consume normalized or scored artifacts only
- no agent stage creates canonical findings from raw APK content

Milestones:
- contract parity is maintained between internal runtime skills and OpenClaw-packaged skill definitions
- a narrow first migration target is selected, such as workflow supervision and approval gating rather than extraction
- bounded triage and report-drafting stages are evaluated against provenance and policy constraints
- staged rollout criteria are documented for any runtime migration step

Definition of done:
- OpenClaw adds operational control and analyst throughput without changing the meaning of deterministic evidence artifacts
- runtime migration, where adopted, is reversible and benchmark-validated
- advisory stages remain bounded, auditable, and non-authoritative over evidence generation

## Phase 8: Analyst-Assist And Research Extensions

Purpose:
- improve reverse-engineer throughput once the evidence foundation is strong enough to support it

Ideal implementation:
- bounded analyst-assist stages cluster related findings, highlight review paths, correlate APK surfaces, draft summaries, and prepare review packets
- future extensions may include library fingerprinting, differential version analysis, corpus mining, and ecosystem-level calibration
- every advisory capability is explicitly downstream of deterministic extraction and evidence normalization

Milestones:
- review packet generation is added for common analyst workflows
- correlation layers identify high-value combinations such as exposed entrypoint plus unsafe WebView plus network egress
- version-to-version diff artifacts are introduced for app lineage review
- corpus-level precision feedback informs rule and scoring refinement

Definition of done:
- analyst-assist features save time without becoming a hidden source of unsupported claims
- advisory outputs are useful enough to justify their complexity and maintenance cost
- the project remains evidence-first even as higher-level workflow assistance expands

## Cross-Phase Promotion Gates

The following gates should apply across the roadmap:

- no major feature is considered complete without dedicated fixtures, regression tests, and benchmark coverage where appropriate
- no advisory stage is allowed to become authoritative over canonical findings
- no OpenClaw adoption step should be taken unless the deterministic runtime behavior it wraps is already stable enough to defend on its own
- no new detector family should be prioritized ahead of known precision, extraction, or ownership gaps unless it closes a clearly higher-value review blind spot

## Recommended Next Sequence

From today's state:

1. scan the full test corpus with `maestroid-batch` (`--enable-dataflow --keep-sources`) and let real use set the order of the precision work
2. record first-party or third-party ownership on every finding, so library hits can be filtered
3. dataflow precision: no matches inside string literals or comments, overloaded methods kept apart, sources and sinks not listed twice
4. real-world precision and negative-fixture coverage for the rule families that the corpus run shows to be noisy
5. structural "what touches what" modeling and reviewer-facing artifacts
6. adopt OpenClaw in narrow control-plane increments after the deterministic path is strong enough