# maestroid

Research-grade deterministic static security analysis framework for Android APKs, with supporting design material for future OpenClaw orchestration and bounded analyst-assist automation.

The repository holds a deterministic pipeline that runs end to end on real APKs and `.xapk` v2 containers, with typed skill contracts, schema-validated findings output, a batch scanner, evaluation harnesses, a ground-truth test app, disclosure-safe reporting, and supporting OpenClaw target-state design material.

## Current Project Direction

The current implementation direction is:

- keep APK extraction and evidence generation deterministic and contract-validated
- improve real-world signal quality before expanding detector breadth
- treat OpenClaw as a target-state control plane for governance, isolation, retries, and approval gates
- reserve agentic reasoning for bounded post-analysis tasks such as triage, correlation, prioritization, and report drafting

What this means in practice:

- the current runtime path is the internal maestroid workflow engine and Python skill registry
- the OpenClaw material in this repository is currently a design pack, contract pack, and validation surface, not the active APK-scanning runtime
- the project is intentionally not pursuing a free-form multi-agent APK analysis runtime at this stage

## Included Design Artifacts

- docs/maestroid-architecture.md
  - High-level architecture
  - Skill/module breakdown
  - Workflow and failure states
  - Security model for agent execution
  - Output artifacts and future scaling phases
  - Risk analysis and evaluation methodology
- [docs/roadmap.md](docs/roadmap.md)
  - Current state, phased roadmap with remaining milestones and definition-of-done gates
- schemas/findings.schema.json
  - Canonical evidence-backed findings schema
- workflows/maestroid.workflow.json
  - Deterministic workflow graph the runtime engine executes (skills, parallel static modules, optional dataflow gate, terminal states)

## OpenClaw Design Pack

- [docs/openclaw-maestroid-design.md](docs/openclaw-maestroid-design.md)
  - Target-state OpenClaw control-plane architecture, control/data plane split, bounded LLM model
- [docs/openclaw-skills-spec.md](docs/openclaw-skills-spec.md)
  - Mandatory skill definitions with explicit input/output schemas and permissions
- [workflows/lobster.maestroid.workflow.yaml](workflows/lobster.maestroid.workflow.yaml)
  - Deterministic Lobster workflow with failure/retry/checkpoint/audit rules
- [openclaw/skills/registry.yaml](openclaw/skills/registry.yaml)
  - Skill registry with allowlists, file scopes, network policy, and write boundaries
- [openclaw/agents/multi-agent.profile.yaml](openclaw/agents/multi-agent.profile.yaml)
  - Optional future OpenClaw multi-agent routing and isolation profile
- [docs/openclaw-permission-matrix.md](docs/openclaw-permission-matrix.md)
  - Consolidated permission matrix
- [docs/openclaw-agent-threat-model.md](docs/openclaw-agent-threat-model.md)
  - Agent-focused threat model and hardening controls
- [docs/openclaw-skill-registry-layout.md](docs/openclaw-skill-registry-layout.md)
  - Registry folder layout and versioning constraints
- [schemas/skills](schemas/skills)
  - Concrete JSON Schemas for every OpenClaw skill input/output contract
- [docs/openclaw-ci-cd.md](docs/openclaw-ci-cd.md)
  - CI validation gate for registry/schema integrity

## Development With Coding Agents

- [AGENTS.md](AGENTS.md): shared instructions for Codex, Claude Code and other agents ([CLAUDE.md](CLAUDE.md) imports it).
- [docs/agent-workflow.md](docs/agent-workflow.md): review roles (`.claude/agents/`) and review skills (`.claude/skills/`).
- [CHANGELOG.md](CHANGELOG.md): record user-visible changes under `[Unreleased]`.

## Contract Validation

- Local check: `python scripts/validate_openclaw_contracts.py`
- Fixture check: `python scripts/validate_skill_fixtures.py`
- Package check: `python scripts/validate_skill_packages.py`
- Rule family check: `python scripts/validate_rule_family_packs.py` (also run by pytest in `tests/test_rule_family_packs.py`)
- CI check: `.github/workflows/validate-openclaw-contracts.yml` runs the first three, with `MAESTROID_REQUIRE_JSONSCHEMA=1` so the contract check fails instead of skipping schema-structure validation when `jsonschema` is not installed

## Environment Setup (Recommended)

This project targets **Python 3.12+** (the `python3` of the strict runtime image, ubuntu:24.04). CI tests 3.12 and 3.15.

Bootstrap or refresh the local virtual environment:

```bash
make env
```

If `python3.12` is not on your `PATH`, pass an explicit interpreter:

```bash
make env PYTHON_BIN=/path/to/python3.12
```

Activate for interactive development:

```bash
source .venv/bin/activate
```

Reinstall the editable CLI after dependency or entrypoint changes:

```bash
make reinstall
```

Because the package is installed in editable mode, most Python source edits do not require reinstalling. Use `make reinstall` when you change packaging metadata, entrypoints, or dependencies.

CI runs the full pytest suite on Python 3.12 and 3.15 (`.github/workflows/tests.yml`); the live aapt tests skip there.

Run deterministic replay test (it compares two CLI runs on `sample.apk`, which has no decompilable code, so it does not exercise jadx; hash-seed independence of the dataflow stage is tested in `tests/test_dataflow_analysis.py`):

```bash
make env
.venv/bin/python -m pytest -q tests/test_determinism.py
```

## Strict Reproducible Runtime

- Pinned runtime image: [docker/strict-runtime.Dockerfile](docker/strict-runtime.Dockerfile)
- Tool lock manifest: [tools/toolchain.lock.json](tools/toolchain.lock.json)
- Lock verifier: [scripts/verify_toolchain_lock.py](scripts/verify_toolchain_lock.py)
- CI strict scan workflow: [.github/workflows/strict-container-scan.yml](.github/workflows/strict-container-scan.yml)

Build local strict runtime (the jadx version and its release checksum are read from `tools/toolchain.lock.json`; pass `--build-arg JADX_VERSION=... --build-arg JADX_SHA256=...` to override both):

```bash
docker build -f docker/strict-runtime.Dockerfile -t maestroid-strict-runtime:local .
```

Run strict pipeline in container:

```bash
docker run --rm -v "$PWD:/workspace" -w /workspace \
  -e AAPT_BIN=/usr/bin/aapt \
  -e APKSIGNER_BIN=/usr/bin/apksigner \
  -e JADX_BIN=/usr/local/bin/jadx \
  -e MAESTROID_STRICT_TOOLS=1 \
  maestroid-strict-runtime:local \
  /bin/bash -lc "python3 scripts/verify_toolchain_lock.py && mkdir -p /tmp/scan && cp testdata/apps/maestroid-testapp.apk /tmp/scan/ \
    && PYTHONPATH=src python3 -m maestroid.cli /tmp/scan/maestroid-testapp.apk --strict-tools --enable-dataflow --require-complete --output-dir out-ci \
    && python3 scripts/check_expected_findings.py --output-dir out-ci"
```

To change the jadx version, update `version`, `version_regex`, `release_url` and `sha256` under `tools.jadx` in `tools/toolchain.lock.json`; the image build and CI read them from there.

### Ground-truth test app

`testdata/apps/maestroid-testapp.apk` is a small first-party app built from [testdata/apps/maestroid-testapp/](testdata/apps/maestroid-testapp/README.md) with every detector-relevant feature planted on purpose: one exported component per `MST-EXPORT-001` exposure class, WebView, crypto, logging, trust-manager and hardcoded-key code, an intent-to-log data flow, negative controls, and planted features that today's detectors miss (recorded as known gaps). `testdata/apps/maestroid-testapp.expected.json` holds the expected result of each one.

`scripts/check_expected_findings.py` checks a scan of the app against those expectations: the exact set of findings, manifest facts, the planted flow, negative controls, known gaps (which fail once detected, so the file stays current) and the decompile outcome. It refuses scans of another APK, without `--strict-tools` or without `--enable-dataflow`, and output files that do not match the digests recorded in `run_manifest.json`. Exit codes: 0 pass, 1 violations, 2 refused input.

```bash
cp testdata/apps/maestroid-testapp.apk /tmp/maestroid-testapp.apk
.venv/bin/python -m maestroid.cli /tmp/maestroid-testapp.apk --strict-tools --enable-dataflow --require-complete --output-dir out-testapp
python3 scripts/check_expected_findings.py --output-dir out-testapp
```

`testdata/apps/maestroid-testapp.xapk` packages the same APK, byte for byte, as the base of an `.xapk` v2 container with three config splits (language, density, ABI) built from `testdata/apps/maestroid-testapp-xapk/` by `scripts/build_test_app_xapk.py` (aapt2, gcc, zipalign and apksigner). A scan of it analyzes that base, so the same expectations apply; the checker also binds the container's SHA-256 and split inventory (the `xapk` block of the expectations).

The strict container scan in CI runs exactly this, for the APK and for the `.xapk`. `tests/test_test_app_expectations.py` checks the committed APK and the expectations everywhere, and runs the scan, the checker and a replay comparison when aapt or aapt2, apksigner and the locked jadx are available. To change the app, rebuild with `scripts/build_test_app.sh`, then `scripts/build_test_app_xapk.py`, and update the APK, the `.xapk` and the expectations together (see the app's README).

### jadx runtime notes

- maestroid targets jadx 1.5.6. With `--strict-tools`, any other version fails the decompile stage (`JADX_VERSION_MISMATCH`); otherwise the mismatch is recorded as `version_matches_lock: false` in the decompile tooling.
- jadx 1.5.6 exits with code 3 when some classes or methods fail to decompile but sources were written. maestroid reports that as `executed_with_errors` and records `errors_count` and the failed nodes from jadx's error report; `no_sources` means jadx finished without producing any source files.
- The decompile timeout defaults to 1800 seconds; set `MAESTROID_JADX_TIMEOUT_SECONDS` to change it. A timeout is reported as `timed_out` and the partial source tree is not treated as complete.
- maestroid runs jadx with `--deobf-cfg-file <workspace>/jadx.jobf --deobf-cfg-file-mode overwrite`: by default jadx reads a `.jobf` deobfuscation map next to the APK if one exists (left by jadx-gui or another run), which renames classes in the output. With `overwrite` jadx never reads a map and saves its own to the workspace, next to `decompiled/`; nothing is written next to the APK. The decompile payload lists the packages jadx renamed (`package_renames`, from that map), and `run_manifest.json` records the flags with the workspace written as `<workspace>`.
- The jadx launcher lets the JVM use up to 70% of system memory (about 22 GB peak on the largest corpus APK). When running several decompilations in parallel, cap the heap through the environment, for example `JADX_OPTS="-Xmx8g"`.

Run CI workflows from terminal (targets: `strict`, `validate`, `tests`, or `all` for the three):

```bash
chmod +x scripts/ci-run.sh
scripts/ci-run.sh run all main
scripts/ci-run.sh list all
scripts/ci-run.sh watch all
```

Or use make shortcuts:

```bash
make ci-run TARGET=all REF=main
make ci-list TARGET=all
make ci-watch TARGET=all
make ci-run-strict REF=main
make ci-run-validate REF=main
make ci-run-tests REF=main
make ci-list-strict
make ci-list-validate
make ci-list-tests
make ci-watch-strict
make ci-watch-validate
make ci-watch-tests
```

Copy the local tool env template (`tools.env` is git-ignored; nothing reads it automatically):

```bash
cp tools.env.example tools.env
source tools.env
```

Environment variables:

- `AAPT_BIN`, `AAPT2_BIN`: aapt and aapt2 for the manifest (see Manifest Analysis); `AAPT_BIN` is also used for `aapt dump badging` (see App identity). Otherwise looked up on `PATH`.
- `APKANALYZER_BIN`: apkanalyzer, the last-resort manifest parser. Badging does not read it: with no aapt or aapt2 found, it runs `apkanalyzer` from `PATH`.
- `APKSIGNER_BIN`: apksigner for signature verification and `.xapk` split certificates.
- `JADX_BIN`: jadx; the version must match `tools/toolchain.lock.json` under `--strict-tools`.
- `MAESTROID_STRICT_TOOLS=1`: same as `--strict-tools`.
- `MAESTROID_JADX_TIMEOUT_SECONDS`: decompile timeout (default 1800).
- `JADX_OPTS`: read by the jadx launcher, not by maestroid; for example `-Xmx8g` to cap jadx's heap.

A `*_BIN` that points at a missing file gets a warning, and the tool is looked up on `PATH` (see Run Completeness).

## Current Runtime

- Python package source: `src/maestroid`
- CLI entrypoints: `maestroid` (one app) and `maestroid-batch` (several apps, see Batch Scanning)
- Deterministic workflow engine: `src/maestroid/workflow_engine.py`, running `workflows/maestroid.workflow.json`; every skill's inputs and output are validated against `src/maestroid/contracts.py`
- Skill registry and skills: `src/maestroid/registry.py`, `src/maestroid/skills/*` (apk-unpack, manifest-analysis, decompile-analysis, secrets-scan, rule-engine, optional dataflow-analysis, findings-normalizer, risk-scorer, llm-triage, report-generator)
- Declarative rule pack: `rules/rule-pack-v1.json` (version 1.1.0, 10 rules), generated from `rules/families/*.json` by `python scripts/generate_rule_pack_from_families.py`; never edit it by hand
- Dataflow source/sink profile: `rules/dataflow-profiles/android-default-v1.json`
- Exploitability scoring policies: `rules/exploitability-policy-*.json` (see Quick Start)
- Ownership library prefix list and publisher-namespace guards: `rules/ownership/library-prefixes-v1.json` (its version and sha256 are recorded under `tooling.skill_payloads` in `run_manifest.json`)
- Output artifacts:
  - `findings.json`
  - `report.md`
  - `apk-overview.md`
  - `run_manifest.json`: run settings (`strict_tools`, `dataflow_enabled`, profiles), the `input` that was given (see Accepted Inputs), tool versions and commands (`tooling`), the `artifact_loop`, `completeness` (see Run Completeness), and the SHA-256 of each file written above
  - `decompiled/`, only with `--keep-sources`: the decompiled tree the run analyzed (see Keeping Decompiled Sources)

Current runtime note:

- APK analysis currently runs through `src/maestroid/cli.py`, `src/maestroid/workflow_engine.py`, and `src/maestroid/registry.py`
- OpenClaw assets are validated and versioned in-repo, but they are not the runtime execution path for APK scanning
- the main remaining work is quality on real APKs, above all precision (see Known Limitations)

## Roadmap

The project roadmap, with the current state and remaining milestones, is maintained in [docs/roadmap.md](docs/roadmap.md).

Next steps:

- scan the full test corpus with `maestroid-batch` to measure quality on real APKs
- record per-finding first-party or third-party ownership in `findings.json`, so library findings can be filtered
- dataflow precision (see Known Limitations)

## Quick Start

1. Install locally:

  ```bash
  make env
  ```

2. Run against an APK:

  ```bash
  maestroid /path/to/app.apk --output-dir ./out
  ```

  Equivalent module entrypoint:

  ```bash
  python -m maestroid /path/to/app.apk --output-dir ./out
  ```

  You can run either command from outside the repository root. Built-in workflow, schema, and policy paths are resolved relative to the installed maestroid checkout when not overridden.

3. Optional dataflow stage:

  ```bash
  maestroid /path/to/app.apk --output-dir ./out --enable-dataflow
  ```

  Optional source/sink profile override:

  ```bash
  maestroid /path/to/app.apk --output-dir ./out --enable-dataflow \
    --dataflow-source-sink-profile android-default
  ```

4. Optional apk-obfuscan secrets enrichment:

  ```bash
  maestroid /path/to/app.apk --output-dir ./out --enable-obfuscan-secrets
  ```

  An importable `apk_obfuscan` or `obfuscan` Python module is used first; otherwise maestroid runs `apk-obfuscan scan --path <decompiled sources> --format json` from `PATH`. `--obfuscan-command TOKEN...` (advanced) replaces that whole command, including the source path, and is ignored when the module is importable; argparse rejects tokens that start with `-`, so the override cannot carry flags such as `--path`. `maestroid-batch` does not pass it on.

5. Optional exploitability policy override:

  ```bash
  maestroid /path/to/app.apk --output-dir ./out \
    --exploitability-policy rules/exploitability-policy-v1.json
  ```

  Profile shortcut:

  ```bash
  maestroid /path/to/app.apk --output-dir ./out --profile finance
  ```

  Supported profiles: `default`, `finance`, `healthcare`, `social`.

  Precedence rule: `--exploitability-policy` overrides `--profile`.

  Tune per-app thresholds/weights in:

  ```
  rules/exploitability-policy-v1.json
  ```

  Preset profiles:

  - `rules/exploitability-policy-finance-v1.json`
  - `rules/exploitability-policy-healthcare-v1.json`
  - `rules/exploitability-policy-social-v1.json`

  Example:

  ```bash
  maestroid /path/to/app.apk --output-dir ./out \
    --exploitability-policy rules/exploitability-policy-finance-v1.json
  ```

6. Several apps at once, with one summary (see Batch Scanning):

  ```bash
  maestroid-batch /path/to/apks/ --output-dir ./out-batch --enable-dataflow
  ```

Run the test suite (the live aapt tests skip unless `AAPT_BIN`, `AAPT2_BIN` or `PATH` gives a real aapt or aapt2; the test-app scan also needs apksigner and the locked jadx):

```bash
make test
```

## Evaluation Harness

Use the benchmark harnesses to score detector families, existing `findings.json` artifacts, and raw synthetic dataflow behavior against expected outcomes.

Run with make:

```bash
make evaluate
```

Run detector benchmark directly:

```bash
.venv/bin/python scripts/evaluate_detectors.py \
  --manifest testdata/detectors/benchmark.json \
  --json-out out-eval/detectors-summary.json \
  --md-out out-eval/detectors-report.md
```

Run findings benchmark directly:

```bash
.venv/bin/python scripts/evaluate_findings.py \
  --manifest testdata/evaluation-benchmark.json \
  --json-out out-eval/summary.json \
  --md-out out-eval/report.md
```

Benchmark manifest:

- `testdata/evaluation-benchmark.json`
- Matching strategy: `rule_id + file_path + class_name + line_start`
- `file_path` is relative to jadx's output root (`sources/com/example/Foo.java`). `class_name` is the Java class name (`com.example.Foo`); files that are not classes, such as resources, use their path (`resources/res/values/strings.xml`). The detector and dataflow fixtures in `testdata/detectors` and `testdata/dataflow` use the same layout.
- Exploitability tier policy: required for benchmarked findings that declare `exploitability_tier`
- Strictness policy: warn-and-continue (invalid cases/items are skipped)

Outputs:

- `out-eval/detectors-summary.json`: detector-family benchmark metrics and warnings
- `out-eval/detectors-report.md`: markdown report for detector-family benchmark review
- `out-eval/summary.json`: aggregate + per-case metrics and warnings
- `out-eval/report.md`: markdown report for quick review
- `out-eval/dataflow-summary.json`: raw synthetic dataflow benchmark metrics
- `out-eval/dataflow-report.md`: markdown report for raw dataflow benchmark review

Computed metrics:

- Per-case and aggregate detector metrics: `TP`, `FP`, `FN`, `precision`, `recall`, `F1`, `ownership_accuracy`, `severity_accuracy`
- Experimental `api_misuse` benchmark metrics: `method_accuracy`, `metadata_accuracy` for method attribution and canonical API contract fields
- Findings benchmark metrics: `tier_accuracy` and `method_accuracy` when expected exploitability tiers or method names are declared
- Raw dataflow benchmark: `ownership_accuracy`, `path_accuracy`, `coverage_accuracy`, `profile_accuracy`

Raw synthetic dataflow benchmark:

```bash
.venv/bin/python scripts/evaluate_dataflow.py \
  --manifest testdata/dataflow/benchmark.json \
  --json-out out-eval/dataflow-summary.json \
  --md-out out-eval/dataflow-report.md
```

Interpretation guidance:

- detector-family and synthetic dataflow benchmarks show what the deterministic pipeline can prove on curated fixtures
- end-to-end findings benchmarks are the main quality check for real-world usefulness and prioritization quality
- improving real-world precision is a higher near-term priority than expanding detector families or agent complexity

## Determinism & Safety Guarantees

- Workflow graph is explicit and versioned.
- Every skill's inputs and output are validated against its contract (`src/maestroid/contracts.py`) before the next state runs.
- Same decompiled tree and same tools give the same artifacts, whatever Python's hash seed, apart from per-run metadata: `run_id`, timestamps, the temporary workspace path, and the artifact digests in `run_manifest.json` that depend on them.
- jadx 1.5.6 itself varies between runs on some apps: two decompilations of one APK with identical flags can differ (on one corpus app, 20 of 8,478 files differed, and still 6 with `-j 1`; a constant is inlined in one run and kept in a local in the other). The CLI decompiles afresh on every run, so two runs of one APK can differ wherever jadx's output differs.
- No LLM runs in the pipeline. The `llm-triage` stage only drops findings whose `finding_id` repeats (a deterministic step), and every finding in `findings.json` records `llm_assist.used: false` with no operations.
- Pipeline ends in review-required state before disclosure.

## Accepted Inputs

The CLI takes an APK or an `.xapk` container (version 2: a `manifest.json` listing the base APK and `config.*` splits, as published by APK mirror sites). The input is classified by its content, not its extension, reading only the zip's central directory:

- **APK**: a root `AndroidManifest.xml`, or a root `classes*.dex`. It is analyzed as it is; its members are never extracted or read during classification, so APKs that hide members with anti-analysis tricks (encrypted flag, unknown compression method, odd or duplicate names) are analyzed as before.
- **.xapk v2**: a root `manifest.json` and neither of the above. maestroid checks the container (exactly one `base` entry, only `config.*` splits, no dex in any split, no unlisted APK/dex/OBB member, no unsafe or duplicate names, size limits on the bytes actually read), extracts the base APK into the run workspace and analyzes it through the same pipeline. Splits are inventoried (id, kind: language, density, abi or other, size, SHA-256, native ABIs) and, when `apksigner` is available, checked for the base APK's signing certificate; a mismatch is a warning.
- Anything else is rejected: exit code 3, a `run_manifest.json` with `terminal_state: failed`, `apk_sha256: null` and `failure_reason: input_rejected: ...`, and no findings. This covers files that are not zip archives (which used to crash the run), bundletool `.apks`, `.apkm`, feature splits, other `.xapk` versions and malformed containers. See Exit Codes below.

`run_manifest.json` records the input in an `input` block: `kind` (`apk` or `xapk`), `sha256` of the file given, and `analyzed_apk_sha256`; for an `.xapk` also the base and split inventory, the `apksigner` record and warnings. `apk_sha256` (in `run_manifest.json` and `findings.json`) is always the SHA-256 of the analyzed APK: for an `.xapk`, its base APK. Reports of an `.xapk` show both hashes on an Input line.

Limitations: only the base APK is analyzed. Config splits' resources (translations, density variants, and resource overrides that could change manifest values on some devices) and native libraries are not.

## Keeping Decompiled Sources

By default the decompiled code is deleted with the run's temporary workspace, so the files findings point at no longer exist. `--keep-sources` keeps it:

```bash
maestroid /path/to/app.apk --output-dir ./out/app --keep-sources
```

- `<output-dir>/decompiled/` holds jadx's `sources/` (Java) and `resources/` (decoded manifest, `res/`, `assets/`, `META-INF/`) byte for byte as analyzed, plus jadx's rename map as `decompiled/jadx.jobf`. A finding's `location.file_path` is relative to `decompiled/`: `<output-dir>/decompiled/<file_path>` at `line_start` opens the cited code for code, rule-engine secret and dataflow findings. apk-obfuscan secret paths and manifest findings (which cite `AndroidManifest.xml` with aapt's line numbers) do not resolve there. `report.md` says where the sources are in its Executive Summary.
- Only the decompiled tree and the map are copied, never the APK or an `.xapk`'s extracted base. The tree comes from an untrusted APK: only regular files and directories are copied; symlinks and other entries are skipped (counted, never followed or recreated), and files are created exclusively, so a name collision (for example two names differing only in case on a case-insensitive volume) fails the copy instead of overwriting a file.
- `run_manifest.json` records `decompiled_sources`: `path` (relative to the output directory), `complete`, `files`, `bytes`, `skipped_non_regular` and `deobf_map`. Without the flag the key is absent and every artifact is unchanged. `workspace_ephemeral` stays `true`: the workspace itself is still deleted. The copy's duration is printed on stderr only.
- The tree is what that run's jadx produced. jadx 1.5.6 output can vary between runs (see Determinism & Safety Guarantees), so a fresh decompilation may not match the kept tree's lines.
- Disk use: trees are large (one corpus app produced 11.8M decompiled lines), and the workspace and the copy coexist until the run ends.
- Never commit a kept tree: it is decompiled third-party code. Only `out/` and `out-*/` are git-ignored in this repository. When the output directory is inside a git working tree and `git check-ignore` does not report `<output-dir>/decompiled` as ignored, the CLI prints a warning (also when git is missing or fails, as ignore status unknown).
- If `<output-dir>/decompiled` already exists (directory, file or symlink), `--keep-sources` refuses before any analysis with exit code 4 and writes nothing. Without the flag, an existing `decompiled/` only gets a warning on stderr: it is another run's tree and does not match the new report.
- The copy goes to `decompiled.incomplete-<run_id>/` and is renamed to `decompiled/` when complete, so `decompiled/` only ever holds a complete tree. If the copy fails (disk full, permissions, a name collision), the run fails with exit code 1: no `findings.json`, `report.md` or `apk-overview.md`, a `run_manifest.json` with `terminal_state: failed`, `failure_reason: keep_sources_failed: ...` and `decompiled_sources: {path: "decompiled.incomplete-<run_id>", complete: false}`. The partial copy is left in place for you to remove. If writing that manifest fails too, stderr says so.
- Residual race: the CLI checks that `decompiled/` does not exist just before the rename, but on Linux a rename replaces an empty directory created in between. Don't point two runs at one output directory.

## Run Completeness

A run can finish while some analyses did not run fully: jadx missing, failing or timing out, no manifest parser, aapt badging without output, apksigner missing or unable to run, dataflow without sources. Such a run still ends with `terminal_state: completed_review_required`, so maestroid says it is incomplete:

- `run_manifest.json` always has `completeness`: `complete`, `gaps` (sorted by skill and code; each with `skill`, `code`, `reason`, `affects`, and `caused_by` when an upstream gap explains it) and `not_requested` (dataflow without `--enable-dataflow`). Gap codes: `jadx_unavailable`, `jadx_launch_failed`, `jadx_failed`, `jadx_timed_out`, `jadx_no_sources`, `jadx_rejected_by_policy`, `manifest_unavailable`, `manifest_bound_by_name`, `manifest_references_unresolved`, `app_identity_unknown`, `signing_unknown`, `no_sources`, `obfuscan_failed`, `dataflow_failed`, `run_failed` (failed manifests), and `skill_partial`/`skill_failed` for any other skill that did not succeed.
- `findings.json` lists the same gaps as `<skill>:<code>` in `run.failure_reasons`.
- `report.md` and `apk-overview.md` open with an "Incomplete run" block naming each cause and which findings are missing; stderr gets one warning line.
- Reasons are fixed texts with counts or configured values only, never tool output or paths, so the record replays.
- Not gaps: jadx exiting 3 after writing sources (some classes or methods failed; the report gives the count, and it happens on nearly every real app), an APK whose signature apksigner rejects or that is unsigned (a fact about the APK, reported as `Signature: does not verify`), and dataflow that was not requested.
- `--require-complete` writes every output, then exits with code 5 when the run is incomplete. The strict container scan in CI uses it.
- A `*_BIN` variable pointing at a file that does not exist gets a warning on stderr, and the tool is looked up on `PATH`; that is not a gap when the tool found there ran. `run_manifest.json`'s `tooling` names the binary each skill ran.

### App identity

Package name, version name and code, minSdk, targetSdk and debuggable are resolved once per run, field by field: aapt badging first; for a field badging did not give, the binary manifest as aapt or aapt2 xmltree printed it (apkanalyzer binds attributes by name and does not count); then the file name for the package; otherwise the field is unknown. aapt v1 badging fails on some `.xapk` bases whose icon lives in a density split (`android:requiredSplitTypes="base__density"`; 6 of the 27 corpus `.xapk` bases), where the binary manifest still states every field. Ownership, the analysis bundle, dataflow, the reports and `findings.json` all use the resolved identity, so code is attributed against the package the report shows, whatever the input file is called. A framework-default SDK level (no `uses-sdk`) and an unresolved or configuration-dependent reference are unknown, not values. `completeness.field_sources` records each field's source when any did not come from badging; fields still unknown (or a package from the file name) are an `app_identity_unknown` gap, and the reports print them as `unknown` or `(file name; package unknown)`. `findings.json` keeps its schema's placeholders for them (`0`, `"unknown"`, `false`).

## Batch Scanning

`maestroid-batch` runs maestroid on several apps and writes one summary, so a first pass over a set of apps shows which ran fully, what each found and where to look first without opening every report:

```bash
maestroid-batch ~/apks/ extra/app.xapk --output-dir ./out-batch --enable-dataflow --keep-sources
```

Equivalent module entrypoint: `python -m maestroid.batch ...` (run `make reinstall` once to get the `maestroid-batch` script).

- Inputs: files and folders. A folder is scanned without recursion for regular `*.apk` and `*.xapk` files (suffix in any case); symlinks, subfolders, other non-regular entries and other files are skipped and counted in the summary. A file given explicitly is taken as given, whatever its name. Inputs are processed one at a time in sorted order of their absolute paths. A missing input, an explicit argument that is neither a regular file nor a folder, or a path option (`--rule-pack`, `--exploitability-policy`, `--workflow`, `--schema`) that resolves nowhere is a usage error (exit 2) before anything runs.
- Each app runs `python -m maestroid.cli` in its own subprocess with an argument list (no shell), so a crash, an out-of-memory kill or a jadx timeout ends only that app, and every app gets a fresh process and jadx run. There are no parallel jobs (jadx can use most of system memory) and no per-app timeout beyond `MAESTROID_JADX_TIMEOUT_SECONDS`; set `JADX_OPTS="-Xmx8g"` to cap jadx. The environment, including the `*_BIN` variables, is passed on.
- Single-app options pass through to every run: `--enable-dataflow`, `--strict-tools`, `--keep-sources`, `--require-complete`, `--enable-obfuscan-secrets`, `--allow-network`, `--rule-pack`, `--rule-family`, `--exploitability-policy`, `--profile`, `--dataflow-source-sink-profile`, `--workflow`, `--schema`. They are passed as `--flag=value`, with path options resolved to absolute paths the way the CLI resolves them (as given, else against the checkout). `--obfuscan-command` is not supported (it takes any number of tokens). The batch owns `--output-dir`, which is required.
- Layout of `<batch-out>/`:
  - `<app>/`: that app's normal outputs (`findings.json`, `report.md`, `apk-overview.md`, `run_manifest.json`, `decompiled/` with `--keep-sources`), plus `cli-output.log` (the single-app CLI's stdout and stderr) and `batch-run.json` (its exit code and the single-app options it ran with).
  - `summary.md`: how many apps need attention, first; an apps table with a status column (`NO MANIFEST`, `FAILED`, `REJECTED`, `UNREADABLE`, `INCOMPLETE`, `complete`; problems sorted first); failure reasons; the top 50 findings with their score.
  - `summary.json`: every app row, every finding, the options, the skipped-entry counts, and the mapping from each input (`input`, `input_path`) to its directory (`dir`).
  - `findings.csv`: every finding (priority, score, severity, app, rule_id, title, location, finding_id, input).
  - `batch.log`: what each invocation did and each app's wall time (also on stderr).
  - `.batch.lock`: held by the running batch and the app run it started; a second invocation into the same directory exits 2 while it is held, also while an app run orphaned by a killed batch still writes.
- `<app>` comes from the input file name without `.apk`/`.xapk`, made safe because APK file names are untrusted: only `A-Z a-z 0-9 . _ -` (anything else becomes `_`), no leading dot or dash, no `..`, at most 100 characters, `app` when nothing is left. Names that collide (case-insensitively, so they also hold on case-insensitive volumes) or equal a batch file get `-2`, `-3`, ... in input order. `summary.json` records the mapping.
- The summary is built only from each app's `run_manifest.json`, its `findings.json` (only when it matches the digest the manifest records) and the CLI's exit code, never from `report.md` or stderr. Per app: input, directory, package, version, exit code (negative: killed by that signal), `terminal_state`, `complete`, gap codes (`<skill>:<code>`), total findings, counts by priority and severity, and whether sources were kept. An app without a readable `run_manifest.json` (killed, crashed) gets a `NO MANIFEST` row, never no row.
- Findings are sorted by priority tier, then `exploitability.score` (highest first; findings without a score last), then severity (critical to info), so the top of the list is the riskiest findings across all apps; app, rule, location and finding_id break ties. The same order is used in `summary.md`'s top 50, `summary.json` and `findings.csv`, which also show the score. A location is `<app>/decompiled/<file_path>:<line>` when the sources were kept and the finding cites jadx's tree (code, rule-engine secret and dataflow findings under `sources/` or `resources/`), and `<file_path>:<line>` otherwise (manifest findings with aapt's line numbers, apk-obfuscan paths, runs without `--keep-sources`).
- Untrusted text is escaped in `summary.md` (control and bidi characters as `\x..`/`\u....`, Markdown punctuation), and CSV cells starting with `=`, `+`, `-` or `@` get a leading `'`; `summary.json` keeps the exact values.
- Determinism: the same per-app outputs give byte-identical `summary.json`, `summary.md` and `findings.csv` under any `PYTHONHASHSEED`; they hold no timestamps or durations.
- Resume: running the same command again into the same batch directory skips each app whose directory has a `run_manifest.json` recording the same input file (by SHA-256), and regenerates the summary from the outputs present for this invocation's inputs. A directory the batch created (it holds `cli-output.log`) without a readable `run_manifest.json` (an interrupted, killed or crashed run) is renamed to `<app>~interrupted-<n>` (lowest free `n`) and the app runs again, so `--keep-sources` never hits the exit-4 refusal; an app that crashes the same way every time reruns on every resume. A directory holding another file's run (another file with the same name, or the input changed since), a directory the batch did not create, and anything that is not a directory are left alone, and the input gets the next free name. Nothing is deleted; remove `~interrupted-*` directories yourself. Failed, rejected and incomplete runs have a manifest and are not rerun: move the app's directory out of the batch directory to retry one. Skipped apps keep the options they ran with: `summary.json` records each app's `options` (from `batch-run.json`), `dataflow_enabled` and `strict_tools`, and stderr and `summary.md` warn about apps that ran with other options than this invocation's.
- Ctrl-C, SIGTERM or SIGHUP stops the running app (SIGINT to its process group, also when the batch itself was started with SIGINT ignored, so jadx stops and its temporary workspace is removed; SIGKILL after 60 s; further signals meanwhile are ignored) and exits with 130. Summary files from an earlier invocation are left in place, possibly some of them already replaced; trust none after exit 130 and rerun to resume. A batch started with SIGHUP ignored (`nohup`) keeps running when the terminal closes, and so do its app runs.
- With `--keep-sources`, the batch prints the CLI's git-ignore warning once, for the first app's `decompiled/`; each app's CLI prints its own in `cli-output.log`.

## Exit Codes

- 0: run completed (complete or not, unless `--require-complete`).
- 1: workflow failure, or the `--keep-sources` copy failed.
- 2: usage error (argparse).
- 3: input rejected (see Accepted Inputs).
- 4: `--keep-sources` refused because `<output-dir>/decompiled` already exists.
- 5: `--require-complete` and the run is incomplete; every output was written.

`maestroid-batch`:

- 0: every app ran, complete or not (unless `--require-complete`).
- 2: usage error, no inputs found, or the batch directory is in use (another invocation or one of its app runs holds `.batch.lock`).
- 6: at least one app failed, was rejected or left no readable `run_manifest.json`, or its `findings.json` does not match the manifest.
- 7: `--require-complete`, every app ran, and at least one is incomplete.
- 130: interrupted (Ctrl-C, SIGTERM or SIGHUP); rerun to resume.

## Manifest Analysis

`manifest-analysis` reads the binary manifest through `aapt dump xmltree` (preferred) or `aapt2 dump xmltree`, with `apkanalyzer manifest print` as a last resort. Configure binaries with `AAPT_BIN`, `AAPT2_BIN` and `APKANALYZER_BIN`; otherwise `aapt`/`aapt2`/`apkanalyzer` are looked up on `PATH`.

- Framework attributes are bound by resource ID, as Android does, so manifests whose attribute names were stripped or renamed by a protector parse the same as clean ones. Name anomalies are reported under `provenance.attribute_name_anomalies`.
- Resource references (`@bool/...`, `@string/...`, `@xml/...`) are resolved from the APK resource table. Values that differ across device configurations, or cannot be resolved, are reported conservatively (as exposed) with an explicit `exported_reason`.
- Component semantics follow PackageManager: relative class names, application and activity-alias permission inheritance, provider read/write permissions, the API 31 `android:exported` rule and the legacy provider default.
- `application.allow_backup` is `android:allowBackup` with the platform default `true` when it is absent; `allow_backup_reason` says how it was decided: `default` (absent), `explicit`, `explicit_resource_reference`, `resource_reference_config_dependent` (true when any reachable device configuration allows backup), `unresolved_reference_assumed_true`, or `manifest_unavailable` (no manifest could be read; the default applies). `findings.json` `apk.allow_backup` takes this value. From targetSdk 31, `false` does not stop device-to-device transfer.
- The framework attribute table is generated from the SDK: `python scripts/generate_framework_attrs.py --aapt <build-tools>/aapt --android-jar <platforms>/android-NN/android.jar`.
- Test fixtures are real tool output for ground-truth manifests in `testdata/manifest_fixtures/src`; rebuild them with `python scripts/build_manifest_fixtures.py --build-tools <build-tools> --android-jar <platforms>/android-NN/android.jar`. Set `AAPT_BIN` to also run the live-tool tests.

## Scope

This project specification is strictly defensive and disclosure-safe:
- No exploit generation
- No offensive automation
- Human approval required before any disclosure stage

## Known Limitations

- `findings.json` does not say whether a finding sits in first-party or third-party code, so library findings cannot be filtered out. Ownership is computed (`rules/ownership/library-prefixes-v1.json`) and used to rank dataflow flows, but it is not a per-finding field.
- `dataflow-analysis` matches source and sink patterns on raw source lines, so calls named inside string literals and comments can match; helper methods are summarized by name within a file, so overloads share one summary. Propagation stays within one source file; reflection and native code are not modeled.
- Rule-pack and regex secrets findings report `method_name: "unknown"`.
- `manifest-analysis` records the network security config resource without evaluating the file.
- `deep_links` rows follow current platform semantics, and some understate what a filter matches: `pathSuffix`, `pathAdvancedPattern`, `sspSuffix` and `sspAdvancedPattern` (API 31+) are applied although devices below API 31 ignore them (a filter whose only path is a `pathSuffix` matches every path there), and a host or path given as a resource reference that differs across configurations is reported with its default value, while the framework drops such an attribute (the filter then matches more). `<uri-relative-filter-group>` (API 35) and `mimeGroup` are not modeled. Rows are listed for every VIEW + BROWSABLE filter whatever the component's type, `exported` or `enabled` state and whether the filter has `CATEGORY_DEFAULT` (join on `component` and `filter_index`). `uri_pattern` prints path values as declared, so a `pathPrefix` reads like a literal path; `path_kind` tells them apart. Rows are capped at 1,000 per filter and 10,000 per manifest, with warnings.
- There is no native binary-XML parser: a manifest crafted to make aapt and aapt2 fail falls back to apkanalyzer, or is reported as `manifest_unavailable`.
- For an `.xapk`, only the base APK is analyzed (see Accepted Inputs).
- `sample.apk` is a 183-byte placeholder with no decompilable code, so the tests that scan it (including the replay test in `tests/test_determinism.py`) do not exercise jadx; the test app covers a real scan.
- OpenClaw assets in this repository are a design and contract pack validated in CI, not the runtime execution plane for APK scanning.
- No LLM or agent analyzes APKs at runtime; any future agent use is intended to be bounded to post-analysis triage, correlation, and reporting over structured evidence.
