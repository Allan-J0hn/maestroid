# Changelog

All notable changes to this project are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/). There are no tagged
releases yet; the package version is 0.1.0.

## [Unreleased]

### Added
- The decompile payload lists the packages jadx renamed (`package_renames`: original and jadx name, sorted), read from the deobfuscation map jadx now saves to `<workspace>/jadx.jobf`; `tooling.jadx.deobf_map` records its path and the number of renames.
- `.xapk` input (version 2, base APK plus `config.*` splits; 27 of the 47 corpus apps): the CLI classifies its input by content, checks the container, analyzes the base APK through the unchanged pipeline, and records the input kind, the container's SHA-256, the analyzed APK's SHA-256 and a split inventory (kind, native ABIs, signing against the base certificate) in a new `run_manifest.json` `input` block. Inputs that are neither an APK nor a supported `.xapk` are rejected with exit code 3 and a failed `run_manifest.json`. Split resources and native libraries are not analyzed.
- `testdata/apps/maestroid-testapp.xapk`: the test-app APK as base plus language, density and ABI config splits built with aapt2, gcc and apksigner (`scripts/build_test_app_xapk.py`); the checker binds a scan of it to the expected container and split inventory.
- `maestroid.android` package for binary manifest analysis: aapt and aapt2 parsers that bind framework attributes by resource ID (obfuscated manifests parse like clean ones), typed resource values, resolution of `@bool`, `@string` and `@xml` references across device configurations, and PackageManager semantics (relative class names, permission inheritance, provider read/write permissions, the API 31 `android:exported` rule, the legacy provider default, decoded `protectionLevel`).
- Manifest fixtures built and dumped with real aapt and aapt2 (`scripts/build_manifest_fixtures.py`), including an obfuscated variant, and a framework attribute table generated from the Android SDK (`scripts/generate_framework_attrs.py`).
- Exposure-class severity for `MST-EXPORT-001` (provider, browsable deep link, no intent filter, service, receiver, launcher, disabled), defined in the rule family's `exposure_policy`.
- Shared Java method segmentation for the code index and dataflow analysis (`maestroid.analysis.java_source`).
- Run manifest artifact provenance and evidence loop, the `apk-overview.md` report, profile-backed dataflow analysis with structured flow evidence, and evaluation harnesses for detectors, findings and dataflow (`make evaluate`).
- jadx 1.5.6 support in the decompile stage: `executed_with_errors`, `no_sources` and `timed_out` outcomes, error count and failed nodes from jadx's error report, a configurable timeout (`MAESTROID_JADX_TIMEOUT_SECONDS`), and a strict-mode check against the locked jadx version.
- Reports state the decompilation status and how many classes or methods jadx could not decompile.
- CI runs the pytest suite on Python 3.12 and 3.15 (`.github/workflows/tests.yml`).
- `AGENTS.md` and `CLAUDE.md` agent instructions, Claude Code review subagents (`.claude/agents/`) and review skills (`.claude/skills/`), and this changelog.
- Ground-truth test app (`testdata/apps/maestroid-testapp/`, Kotlin and Java, built reproducibly with `scripts/build_test_app.sh`) and its committed APK, with every detector-relevant feature planted on purpose and its expected result in `testdata/apps/maestroid-testapp.expected.json`, including negative controls and known detector gaps.
- `scripts/check_expected_findings.py` checks a strict, dataflow-enabled scan of the test app against the expectations (exit codes 0 pass, 1 violations, 2 refused input); `tests/test_test_app_expectations.py` checks the committed APK, its source and the expectations everywhere, and scans the app when aapt or aapt2, apksigner and the locked jadx are available.
- `run_manifest.json` records `dataflow_enabled` next to `strict_tools`, and `attack_surface.application` records `allow_backup` and `allow_backup_reason`. The test-app checker requires `dataflow_enabled` and refuses output files that do not match the digests in `run_manifest.json`.

### Changed
- The ownership library prefix list (`rules/ownership/library-prefixes-v1.json`, now 1.1.0) grows from 10 to 51 published-library prefixes (for example `scala.`, `io.reactivex.`, `com.newrelic.`, `com.medallia.`, `xamarin.`, and the Xamarin binding stubs of platform and listed packages under `mono.`). Classes under them are attributed `third_party` instead of `unknown`; nothing that was first-party changes.
- jadx runs with `--deobf-cfg-file <workspace>/jadx.jobf --deobf-cfg-file-mode overwrite` instead of `--deobf-cfg-file-mode ignore`: it still never reads a map (a `.jobf` next to the APK is ignored) and now saves its own to the workspace. Decompiled output is unchanged apart from jadx's run-to-run variance. `run_manifest.json` and the test-app checker write the workspace as `<workspace>` in the recorded flags.
- The library prefix list for ownership attribution moved from code into the versioned data file `rules/ownership/library-prefixes-v1.json` (same 10 prefixes), validated on load (sorted, unique, ending in `.`). Its version and sha256 are recorded in the secrets-scan and dataflow-analysis tooling in `run_manifest.json`. One `OwnershipContext` built per run is shared by the detectors, dataflow analysis and the report; attribution itself is unchanged.
- Dataflow analysis keeps flows in code of unknown ownership, ranked after first-party flows, instead of dropping them whenever a first-party flow exists. Third-party flows are still dropped when any other flow exists. The test app's `SharedIntentLogger` flow is now reported (known gap `dataflow-ownership-probe` closed).
- The generated rule pack is version 1.1.0 (`crypto-randomness` and `storage-secrets` families 1.1.0). The test-app checker tells several findings of one rule in one class apart by their markers.
- The strict container scan in CI scans the test app instead of the `sample.apk` placeholder, with `--enable-dataflow`, checks the result with `scripts/check_expected_findings.py`, records the container's tool versions and uploads `apk-overview.md` too. `sample.apk` stays the tool-free input of the determinism tests.
- Ownership attribution has one implementation (`maestroid.analysis.ownership.attribute_class`) and one library prefix list, shared by the detectors, dataflow analysis and the report. The app package matches only at a package boundary (`com.example.app` no longer matches `com.example.app2.*`). Files that are not classes are named by their path under the jadx output root (`resources/res/values/strings.xml`) and attributed `unknown` with reason `not-a-class`.
- `location.class_name` and `component.name` in `findings.json` no longer carry the `sources.` prefix. Dataflow finding IDs, `flow_id` and `path_summary` change with them; rule and secret finding IDs are seeded on `file_path` and are unchanged. apk-obfuscan matches are named the same way (`sources/...` paths become class names, other paths stay paths).
- The detector and dataflow evaluation harnesses use jadx's output layout (the source root holds `sources/`), as a real run does.
- A bare `pytest` (and `make test`) collects only `tests/` (`testpaths` in `pyproject.toml`), so test copies in git-ignored folders are not picked up.
- Python 3.12 is the minimum supported version (was 3.11), matching the strict runtime image; the contract validation workflow runs on 3.12.
- jadx is pinned to 1.5.6. `tools/toolchain.lock.json` holds its version, release URL and SHA-256 and is the single source for the strict runtime image and CI, which no longer use the `JADX_1_5_0_SHA256` secret.
- The default decompile timeout is 1800 seconds instead of 300.
- Manifest analysis prefers aapt, falls back to aapt2, and uses apkanalyzer only when both fail; resource dumps are streamed.
- Reports list findings by priority and show each finding's location and remediation.

### Fixed
- The application ID did not match classes in packages jadx `--deobf` renamed (`uk.co` becomes `uk.p3005co`, `nz` becomes `p004nz`), so such apps had no first-party classes at all. Ownership now maps jadx's package renames back to the original names before matching the application ID (reason `matches-app-package-prefix-renamed`); no other rule uses them. On the two corpus apps with renamed segments in their application ID, Santander UK and Exxon Mobil NZ, one class each (`R`) becomes first-party; their other code sits outside the application ID.
- An `.xapk` given to the CLI ran to `completed_review_required` with every manifest-derived fact and finding missing (aapt cannot read the container) while jadx decompiled the whole container; a file that is not a zip archive crashed the run with a traceback. Both now take the paths above.
- `MST-RANDOM-001` never matched maestroid's own decompiler output: jadx (`--no-imports`) prints `new java.util.Random(`, and the rule looked for `new Random(`, which there can only be a same-package class. It now matches the fully qualified form, at severity low (was medium): on 12 corpus APKs it goes from 0 to 141 findings (2 first party, 85 third party, 54 unknown ownership), and only 1 of 37 hand-checked hits used the value for anything security-related; the rule cannot see how the value is used.
- `MST-CRYPTO-002` now also matches a cipher transformation without a mode (`"AES"`, `"DES"`, `"DESede"`, `"Blowfish"`, which default to ECB) and is case-insensitive in the transformation only, so Tink's `EngineFactory.CIPHER.getInstance("AES/ECB/NoPadding")` (single-block AES inside a MAC) does not match. RSA is not matched. Corpus: +2 (`DESede/ECB` in a library).
- `MST-FILE-001` never matched after constant inlining (jadx prints `openFileOutput("x", 1)`), and its `MODE_WORLD_WRITABLE` spelling never matched the SDK's `MODE_WORLD_WRITEABLE`. It now matches world-readable or world-writeable mode values (1, 2, 3, and those with MODE_MULTI_PROCESS or MODE_APPEND) passed to `openFileOutput`, `getSharedPreferences`, `openOrCreateDatabase`, `getDir` and `setSharedPreferencesMode`, plus the constant names outside their declarations. MODE_PRIVATE (0), MODE_MULTI_PROCESS (4) and MODE_APPEND (32768) alone do not match. Corpus: no new findings.
- `apk.min_sdk` was 0 whenever aapt2 produced the badging: aapt prints `sdkVersion:'N'`, aapt2 prints `minSdkVersion:'N'`.
- `apk.allow_backup` was always `false`: nothing read `android:allowBackup`. The manifest parser now reads it like the other application flags (bound by resource ID, references resolved) with the platform default `true`; when no manifest could be read the default applies with reason `manifest_unavailable`. On 47 corpus APKs, 17 change from `false` to `true`.
- jadx read a `.jobf` deobfuscation map next to the APK when one existed, which renamed classes; maestroid now passes `--deobf-cfg-file-mode ignore`, and `run_manifest.json` records the same flags it runs.
- The digests in `run_manifest.json` of JSON artifacts were the SHA-256 of the content without its final newline; artifacts are now hashed exactly as written, so `findings.json`'s digest and `artifact_id` change.
- Dataflow results depended on Python's hash seed. Tainted variables were looked up in set order, which chose the reported `taint_chain` when two variables carried the same source line, and the source an assignment inherited when they carried different sources. Flow sources, finding IDs and flow counts could therefore change between runs on the same decompiled tree. On five corpus APKs only `taint_chain` changed (8 of 337 dataflow findings).
- Decompiled classes were named `sources.com.example.Foo` instead of `com.example.Foo`, so the detectors and the report attributed every class `unknown` (dataflow analysis stripped the prefix itself). With real names, first-party API-misuse findings keep their full confidence, the APK overview lists the manifest components backed by decompiled code, and code findings in exported components without a permission get the `attack_surface:exported_component` exploitability factor.
- Distinct exported-component findings were collapsed into one by the rule engine and triage deduplication keys.
- Manifest booleans, integers and flags were misread from real aapt output, and `<queries>` was read from the wrong element.
- Dataflow analysis skipped methods declaring `throws`, names containing `$`, generic or inner return types, modifier-less constructors, annotated parameters and initializer blocks, counted braces inside literals and comments, and crashed on jadx bad-code lines.
- jadx exit code 3 was treated as a failed decompilation, and runs that produced no sources were reported as successful.
- CI workflows, untracked since 42c67df, are tracked again.

### Removed
- `third_party_prefixes` in dataflow profiles (`android-default` is now version 1.1.0). Dataflow analysis uses the shared library prefix list; loading a profile that still has the key fails with an error naming the profile file and the key.
- GitHub Copilot instructions, agents and prompts, replaced by `AGENTS.md`, `CLAUDE.md` and `.claude/`.
- Hand-written manifest fixtures that did not match real aapt output.

## Earlier history

Changes before this changelog was introduced, summarized from the git history.

- 2026-03-17: Began staged work on detector depth and finding quality (01b9876). Stopped tracking local and generated files (42c67df), which also untracked the CI workflows.
- 2026-02-21: Added the evaluation harness, benchmark manifest and `make evaluate` (fbc438c); hardened manifest parsing with canonical extraction and fixture-driven tests (36b4927).
- 2026-02-19: Initial commit. Added the strict pinned runtime image, toolchain lock verification and CI strict container scan, deterministic replay tests, the declarative Rule Pack v1, and the contract validation workflow.
