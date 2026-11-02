# AGENTS.md

Instructions for coding agents (Codex, Claude Code and others) working in this repository.
`CLAUDE.md` imports this file; keep shared guidance here.

## Project

maestroid is a deterministic static security analysis pipeline for Android APKs, written in Python (3.12+).
The runtime path is: CLI (`src/maestroid/cli.py`) → workflow engine (`src/maestroid/workflow_engine.py`,
`workflows/maestroid.workflow.json`) → registered skills (`src/maestroid/registry.py`, `src/maestroid/skills/`)
→ `findings.json`, `report.md`, `apk-overview.md`, `run_manifest.json`.
Every skill output is validated against `src/maestroid/contracts.py` before the next state runs.

Layout:
- `src/maestroid/android/`: binary manifest parsing (aapt/aapt2 dialects, attributes bound by resource ID), resource resolution, PackageManager semantics.
- `src/maestroid/analysis/`: shared indexes (code index, text inventory, ownership, manifest graph) and `java_source.py`, the single method segmentation used by the code index and dataflow.
- `src/maestroid/detectors/`: detector families run by the rule engine.
- `rules/`: rule families (`rules/families/*.json`, the source of truth), the generated `rules/rule-pack-v1.json`, exploitability policies, dataflow profiles, the ownership library prefix list (`rules/ownership/`).
- `schemas/`, `openclaw/`, `skills/`: OpenClaw target-state design and contract pack, validated in CI but not the runtime. The skill packages are in `openclaw/skills/packages/`; the top-level `skills/` directory holds only `skill-contracts.md` and is unrelated to `.claude/skills/`.
- `testdata/`: fixtures and benchmark manifests. `tests/`: pytest suite.
- `tools/toolchain.lock.json`: pinned external tool versions; `docker/strict-runtime.Dockerfile` builds from it.

## Setup and commands

- `make env` creates `.venv` and installs the package in editable mode; `make reinstall` after packaging or entrypoint changes.
- `make test` runs the pytest suite. Live-tool tests skip unless `AAPT_BIN` (or `AAPT2_BIN`) points at a real binary.
- `make evaluate` runs the detector, findings and dataflow evaluation harnesses.
- Validators, all expected to pass: `python scripts/validate_openclaw_contracts.py`, `python scripts/validate_skill_fixtures.py`, `python scripts/validate_skill_packages.py`, `python scripts/validate_rule_family_packs.py`.
- Run the pipeline: `.venv/bin/python -m maestroid.cli <apk> --output-dir <dir> [--enable-dataflow] [--strict-tools]`.
- Scan several apps: `.venv/bin/python -m maestroid.batch <apks or folders> --output-dir <dir> [--enable-dataflow] [--keep-sources]` (summary in `<dir>/summary.md`).

CI (`.github/workflows/`) runs the contract validators, a strict container scan and pytest on Python 3.12 and 3.15. CI has no aapt or aapt2, so the live-tool tests skip there; run `make test` with `AAPT_BIN` set before pushing manifest changes.

## External tools

- aapt (preferred) or aapt2 for manifests and resources: `AAPT_BIN`, `AAPT2_BIN`; `apkanalyzer` is a last-resort fallback (`APKANALYZER_BIN`). `apksigner`: `APKSIGNER_BIN`.
- jadx 1.5.6 is the supported decompiler (`JADX_BIN`). To change it, update `tools.jadx` in `tools/toolchain.lock.json` (version, regex, release URL, SHA-256); the image build and CI read it from there.
- jadx 1.5.6 exits with 3 when it wrote sources but some methods failed; maestroid treats that as `executed_with_errors`, not a failure. `--strict-tools` rejects any jadx version that does not match the lock.
- Decompile timeout: `MAESTROID_JADX_TIMEOUT_SECONDS` (default 1800). jadx can use most of system memory on large APKs; cap it with `JADX_OPTS="-Xmx8g"` for parallel runs.

## Working agreements

- Keep the pipeline deterministic: same decompiled tree and same tools, same artifacts apart from per-run metadata (`run_id`, timestamps, workspace path), whatever Python's hash seed. Sort outputs, never let set iteration order decide a result, and avoid timestamps and wall-clock values in payloads. jadx 1.5.6 itself varies between runs on some apps (on one corpus app, 20 of 8,478 files, still 6 with `-j 1`: constants inlined in one run, kept in locals in the other); the CLI decompiles afresh on every run, so two runs of one APK can differ where jadx's output differs.
- Contract first. Before changing a skill's output, find every consumer and the contract in `src/maestroid/contracts.py` (and `models.py`); add fields rather than change existing meanings.
- Ground format and semantics decisions in real tool output. Test fixtures that imitate aapt, aapt2 or jadx output must be produced by those tools (see `scripts/build_manifest_fixtures.py`); do not hand-write tool output.
- Validate behavior changes on real APKs, not only unit tests, and report measured effects. Never commit third-party APKs, decompiled code or dumps from them.
- Committed APKs are first-party and built from source in the repo: the test app in `testdata/apps/` (`scripts/build_test_app.sh`) and its `.xapk` (`scripts/build_test_app_xapk.py`: the committed test-app APK as base plus config splits built from `testdata/apps/maestroid-testapp-xapk/`), the resource-only manifest fixtures (`scripts/build_manifest_fixtures.py`) and the `sample.apk` placeholder; no other APK or APK container may be committed. For the test app, change its source, APK, `.xapk` and `maestroid-testapp.expected.json` together, and record planted features a detector misses as known gaps instead of changing the detector to pass.
- Rule changes go into `rules/families/*.json`, then regenerate with `python scripts/generate_rule_pack_from_families.py`; never edit `rules/rule-pack-v1.json` by hand. Severity tiers for exported components live in the rule's `exposure_policy`.
- Keep changes small and match the surrounding code's style, naming and comment density. Keep code compatible with Python 3.12, the minimum version (`requires-python` in `pyproject.toml`, and the `python3` of the strict container); CI also tests 3.15.
- When a change crosses into an area beyond the task, say so instead of expanding scope silently.
- Treat APKs as untrusted input. Scope is defensive analysis only: no exploit generation or offensive automation.

## Changes, commits and documentation

- Record user-visible changes in `CHANGELOG.md` under `[Unreleased]`, grouped as Added, Changed, Fixed or Removed.
- Update `README.md` when commands, environment variables or behavior described there change.
- Commits are authored by the maintainer. Do not add `Co-Authored-By` or other AI attribution trailers to commit messages or pull request descriptions.

## Review roles

Four review roles are defined in `.claude/agents/`. Each file is a self-contained prompt that any agent can follow:
- `maestroid-architect.md`: direction and architecture fit before implementation.
- `maestroid-breakage-reviewer.md`: premortems and patch reviews for regressions, contract drift and determinism risks.
- `maestroid-evaluator.md`: validation, fixture and benchmark plans.
- `maestroid-android-research.md`: Android detector ideas, evidence quality and false positive risk.

Review output, unless a role says otherwise: assumptions, impacted areas, breakage risks, validation plan, recommendation.
