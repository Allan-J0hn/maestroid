# Changelog

All notable changes to this project are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/). There are no tagged
releases yet; the package version is 0.1.0.

## [Unreleased]

### Added
- `maestroid.android` package for binary manifest analysis: aapt and aapt2 parsers that bind framework attributes by resource ID (obfuscated manifests parse like clean ones), typed resource values, resolution of `@bool`, `@string` and `@xml` references across device configurations, and PackageManager semantics (relative class names, permission inheritance, provider read/write permissions, the API 31 `android:exported` rule, the legacy provider default, decoded `protectionLevel`).
- Manifest fixtures built and dumped with real aapt and aapt2 (`scripts/build_manifest_fixtures.py`), including an obfuscated variant, and a framework attribute table generated from the Android SDK (`scripts/generate_framework_attrs.py`).
- Exposure-class severity for `MST-EXPORT-001` (provider, browsable deep link, no intent filter, service, receiver, launcher, disabled), defined in the rule family's `exposure_policy`.
- Shared Java method segmentation for the code index and dataflow analysis (`maestroid.analysis.java_source`).
- Run manifest artifact provenance and evidence loop, the `apk-overview.md` report, profile-backed dataflow analysis with structured flow evidence, and evaluation harnesses for detectors, findings and dataflow (`make evaluate`).
- jadx 1.5.6 support in the decompile stage: `executed_with_errors`, `no_sources` and `timed_out` outcomes, error count and failed nodes from jadx's error report, a configurable timeout (`MAESTROID_JADX_TIMEOUT_SECONDS`), and a strict-mode check against the locked jadx version.
- Reports state the decompilation status and how many classes or methods jadx could not decompile.
- CI runs the pytest suite on Python 3.12 and 3.15 (`.github/workflows/tests.yml`).
- `AGENTS.md` and `CLAUDE.md` agent instructions, Claude Code review subagents (`.claude/agents/`) and review skills (`.claude/skills/`), and this changelog.

### Changed
- Python 3.12 is the minimum supported version (was 3.11), matching the strict runtime image; the contract validation workflow runs on 3.12.
- jadx is pinned to 1.5.6. `tools/toolchain.lock.json` holds its version, release URL and SHA-256 and is the single source for the strict runtime image and CI, which no longer use the `JADX_1_5_0_SHA256` secret.
- The default decompile timeout is 1800 seconds instead of 300.
- Manifest analysis prefers aapt, falls back to aapt2, and uses apkanalyzer only when both fail; resource dumps are streamed.
- Reports list findings by priority and show each finding's location and remediation.

### Fixed
- Distinct exported-component findings were collapsed into one by the rule engine and triage deduplication keys.
- Manifest booleans, integers and flags were misread from real aapt output, and `<queries>` was read from the wrong element.
- Dataflow analysis skipped methods declaring `throws`, names containing `$`, generic or inner return types, modifier-less constructors, annotated parameters and initializer blocks, counted braces inside literals and comments, and crashed on jadx bad-code lines.
- jadx exit code 3 was treated as a failed decompilation, and runs that produced no sources were reported as successful.
- CI workflows, untracked since 42c67df, are tracked again.

### Removed
- GitHub Copilot instructions, agents and prompts, replaced by `AGENTS.md`, `CLAUDE.md` and `.claude/`.
- Hand-written manifest fixtures that did not match real aapt output.

## Earlier history

Changes before this changelog was introduced, summarized from the git history.

- 2026-03-17: Began staged work on detector depth and finding quality (01b9876). Stopped tracking local and generated files (42c67df), which also untracked the CI workflows.
- 2026-02-21: Added the evaluation harness, benchmark manifest and `make evaluate` (fbc438c); hardened manifest parsing with canonical extraction and fixture-driven tests (36b4927).
- 2026-02-19: Initial commit. Added the strict pinned runtime image, toolchain lock verification and CI strict container scan, deterministic replay tests, the declarative Rule Pack v1, and the contract validation workflow.
