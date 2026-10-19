#!/usr/bin/env bash
set -euo pipefail

# Builds the maestroid ground-truth test app (testdata/apps/maestroid-testapp) and copies the signed
# release APK to testdata/apps/maestroid-testapp.apk. Pinned toolchain (see the app's README.md):
# Gradle 9.6.0 wrapper (distributionSha256Sum in gradle-wrapper.properties), AGP 9.4.0, Kotlin 2.3.20,
# kotlin-stdlib 2.3.20, JDK 21, compileSdk/targetSdk 37, minSdk 24.
# A rebuilt APK replaces the committed fixture only together with a rescan and updated expectations.

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
APP_DIR="$ROOT_DIR/testdata/apps/maestroid-testapp"
OUT_APK="${1:-$ROOT_DIR/testdata/apps/maestroid-testapp.apk}"

export ANDROID_HOME="${ANDROID_HOME:-$HOME/Android/Sdk}"
if [[ ! -d "$ANDROID_HOME/platforms/android-37.0" ]]; then
  echo "ERROR: Android SDK platform android-37.0 not found under ANDROID_HOME=$ANDROID_HOME"
  exit 1
fi

cd "$APP_DIR"
./gradlew --no-daemon --no-build-cache --no-configuration-cache clean :app:assembleRelease

cp app/build/outputs/apk/release/app-release.apk "$OUT_APK"
echo "APK: $OUT_APK"
echo "size: $(stat -c %s "$OUT_APK") bytes"
sha256sum "$OUT_APK"
echo "source_tree_sha256: $(python3 "$ROOT_DIR/scripts/check_expected_findings.py" --print-source-tree-sha256)"
