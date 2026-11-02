# maestroid test app

A small Android app built only to be scanned by maestroid. Every detector-relevant feature in it is planted on
purpose, and the expected result of each one is recorded in
[`../maestroid-testapp.expected.json`](../maestroid-testapp.expected.json). The committed APK,
[`../maestroid-testapp.apk`](../maestroid-testapp.apk), is the fixture; this directory is its source.

Nothing here is meant to run on a device. The app has no real functionality, no network access and no real
credentials: the key literals (`MAESTROID-FAKE-KEY-0000`, `MAESTROID-FAKE-RESOURCE-KEY-0000`) are obviously fake.

## Layout

- `app/src/main/AndroidManifest.xml`: one component per MST-EXPORT-001 exposure class, plus negative controls.
  Each component carries a comment with its expected tier.
- `app/src/main/kotlin/com/maestroid/testapp/`: the application package (Kotlin). Classes are named after what
  they plant (`WeakCryptoSamples`, `DeepLinkWebActivity`, ...); classes named `Safe*` are negative controls.
  Planted calls sit in member functions of top-level classes, and component bodies that plant nothing are free of
  rule, dataflow source and sink text.
- `app/src/main/java/org/maestroidfixture/shared/`: a second first-party package outside the application ID
  (Java), for ownership ground truth.
- `app/src/main/res/`: `strings.xml` (app label, fake key probe) and `bools.xml` / `values-v31/bools.xml`
  (exported flags through resource references, one of them config dependent).
- `keystore/maestroid-testapp-THROWAWAY.jks`: the signing key, committed on purpose.

Third-party code in the APK: kotlin-stdlib 2.3.20 and its dependency org.jetbrains:annotations 13.0 (which also
contains `org.intellij.lang.annotations`), both Apache-2.0. No AndroidX or other libraries.

## Pinned toolchain

| Component | Version |
|---|---|
| Gradle (wrapper) | 9.6.0, `distributionSha256Sum` bbaeb2fe…a01; `gradle-wrapper.jar` sha256 497c8c2a…9c7, equal to Gradle's published checksum for 9.6.0 |
| Android Gradle plugin | 9.4.0 |
| Kotlin Gradle plugin (built-in Kotlin) | 2.3.20, pinned in `build.gradle.kts` (AGP 9.4.0 defaults to 2.2.10) |
| kotlin-stdlib | 2.3.20 |
| JDK | Temurin 21 (the APK was built with 21.0.12.1) |
| compileSdk / targetSdk / minSdk | 37 / 37 / 24 |

Release build, R8 off (`optimization { enable = false }`) so class and method names stay real; no VCS info and no
dependency metadata in the APK; lint is skipped for release builds because the planted findings are deliberate.

## Signing

The release build is signed with the committed throwaway key, so anyone can rebuild with the same certificate:

- keystore `keystore/maestroid-testapp-THROWAWAY.jks` (PKCS12), alias `maestroid-fixture`
- store and key password `maestroid-test-only`
- RSA 2048, valid for 100 years, subject `CN=maestroid test fixture DO NOT TRUST, O=maestroid`
- certificate SHA-256 `4053d3522b0a13372716a4e341f1acc12b49176d13a35c6f48feaf87fa6c2e7e`
- APK Signature Scheme v2 only (minSdk 24 does not need v1)

Never use this key for anything else, and never trust an APK signed with it.

## Building

Requires the Android SDK with platform `android-37.0` (`ANDROID_HOME`, default `~/Android/Sdk`) and JDK 21:

```bash
scripts/build_test_app.sh
```

The script runs `./gradlew --no-daemon --no-build-cache --no-configuration-cache clean :app:assembleRelease`
in this directory, copies `app/build/outputs/apk/release/app-release.apk` to `testdata/apps/maestroid-testapp.apk`
and prints its size and SHA-256. Pass another path as the first argument to build somewhere else. With the pinned
toolchain, clean builds reproduce the committed APK byte for byte (sha256 `e6eb4af3…562e`, 663,093 bytes); another
JDK or Kotlin version may change the dex.

## Changing the app

The expectations describe the committed APK, not this source. After any change here:

1. Rebuild with `scripts/build_test_app.sh`; it prints the APK's size and SHA-256 and the `source_tree_sha256` of
   this directory (git-listed files, `README.md` excluded). Then rebuild `maestroid-testapp.xapk` with
   `scripts/build_test_app_xapk.py`, which packages the committed APK as its base.
2. Scan a copy of the new APK with `--strict-tools --enable-dataflow` and check every planted line against the jadx
   output.
3. Update `maestroid-testapp.expected.json` (APK and .xapk SHA-256 and size, `source_tree_sha256`, markers,
   findings, known gaps) to the observed results, and run `scripts/check_expected_findings.py --output-dir <scan>` and
   `tests/test_test_app_expectations.py`.
4. Commit the source, the APK, the .xapk and the expectations together.

Planted features that a detector misses are recorded as known gaps with the observed jadx line; detectors are not
changed to make the fixture pass.
