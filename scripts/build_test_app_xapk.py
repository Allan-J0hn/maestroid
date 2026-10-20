#!/usr/bin/env python3
"""Build testdata/apps/maestroid-testapp.xapk: the committed test-app APK as base plus three config splits.

The splits are built with real tools from testdata/apps/maestroid-testapp-xapk/: a language and a density split
linked by aapt2 (resource IDs pinned to the base with --stable-ids), and an ABI split carrying a native library
compiled by the host gcc. Each split is aligned with zipalign and signed with the test app's throwaway key (v2 only,
like the base). The container follows the .xapk v2 layout seen in the corpus (manifest.json with split_apks, every
member stored with a data descriptor); manifest.json is written here, not by a tool.

Usage:
  python scripts/build_test_app_xapk.py --build-tools ~/Android/Sdk/build-tools/36.0.0 \
    --android-jar ~/Android/Sdk/platforms/android-37.0/android.jar
"""
from __future__ import annotations

import argparse
import hashlib
import io
import json
import pathlib
import subprocess
import sys
import tempfile
import zipfile

ROOT = pathlib.Path(__file__).resolve().parents[1]
APPS = ROOT / "testdata" / "apps"
BASE_APK = APPS / "maestroid-testapp.apk"
SOURCES = APPS / "maestroid-testapp-xapk"
APP_RES = APPS / "maestroid-testapp" / "app" / "src" / "main" / "res"
KEYSTORE = APPS / "maestroid-testapp" / "keystore" / "maestroid-testapp-THROWAWAY.jks"
OUTPUT = APPS / "maestroid-testapp.xapk"
PACKAGE = "com.maestroid.testapp"
FIXED_DATE = (1980, 1, 1, 0, 0, 0)


def run(command: list[str]) -> str:
    completed = subprocess.run(command, capture_output=True, text=True, check=False)
    if completed.returncode != 0:
        raise RuntimeError(f"command failed: {' '.join(command)}\n{completed.stdout}{completed.stderr}")
    return completed.stdout


def stable_ids(aapt2: str, workdir: pathlib.Path) -> pathlib.Path:
    # The splits override base resources, so their IDs must be the ones the base was built with.
    lines = []
    for line in run([aapt2, "dump", "resources", str(BASE_APK)]).splitlines():
        parts = line.split()
        if len(parts) >= 3 and parts[0] == "resource" and parts[1].startswith("0x"):
            lines.append(f"{PACKAGE}:{parts[2]} = {parts[1]}")
    path = workdir / "ids.txt"
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return path


def resource_splits(aapt2: str, android_jar: str, workdir: pathlib.Path) -> dict[str, pathlib.Path]:
    run([aapt2, "compile", "--dir", str(APP_RES), "-o", str(workdir / "app-res.zip")])
    run([aapt2, "compile", "--dir", str(SOURCES / "res"), "-o", str(workdir / "split-res.zip")])
    splits = {"config.fr": workdir / "config.fr.apk", "config.xxhdpi": workdir / "config.xxhdpi.apk"}
    run([
        aapt2, "link", "-o", str(workdir / "discarded-base.apk"), "-I", android_jar,
        "--manifest", str(SOURCES / "LinkManifest.xml"), "--stable-ids", str(stable_ids(aapt2, workdir)),
        "--split", f"{splits['config.fr']}:fr", "--split", f"{splits['config.xxhdpi']}:xxhdpi",
        str(workdir / "app-res.zip"), str(workdir / "split-res.zip"),
    ])
    return splits


def abi_split(aapt2: str, android_jar: str, workdir: pathlib.Path) -> pathlib.Path:
    library = workdir / "libmaestroidfixture.so"
    run([
        "gcc", "-shared", "-fPIC", "-O2", "-nostdlib", "-fno-ident", "-Wl,--build-id=none", "-s",
        "-o", str(library), str(SOURCES / "abi" / "fixture.c"),
    ])
    linked = workdir / "config.x86_64.linked.apk"
    run([aapt2, "link", "-o", str(linked), "-I", android_jar, "--manifest", str(SOURCES / "abi" / "AndroidManifest.xml")])
    split = workdir / "config.x86_64.apk"
    with zipfile.ZipFile(linked) as source, zipfile.ZipFile(split, "w") as target:
        for info in source.infolist():
            target.writestr(_stored(info.filename), source.read(info))
        target.writestr(_stored("lib/x86_64/libmaestroidfixture.so"), library.read_bytes())
    return split


def sign(build_tools: pathlib.Path, unsigned: pathlib.Path, workdir: pathlib.Path) -> bytes:
    aligned = workdir / f"{unsigned.stem}.aligned.apk"
    run([str(build_tools / "zipalign"), "-p", "-f", "4", str(unsigned), str(aligned)])
    run([
        str(build_tools / "apksigner"), "sign", "--ks", str(KEYSTORE), "--ks-pass", "pass:maestroid-test-only",
        "--ks-key-alias", "maestroid-fixture", "--key-pass", "pass:maestroid-test-only", "--min-sdk-version", "24",
        "--v1-signing-enabled", "false", "--v2-signing-enabled", "true", "--v3-signing-enabled", "false",
        "--v4-signing-enabled", "false", str(aligned),
    ])
    return aligned.read_bytes()


def _stored(name: str) -> zipfile.ZipInfo:
    info = zipfile.ZipInfo(name, date_time=FIXED_DATE)
    info.compress_type = zipfile.ZIP_STORED
    return info


class _Unseekable(io.RawIOBase):
    """Write-only stream without seek, so zipfile writes data descriptors like the corpus containers have."""

    def __init__(self) -> None:
        self.buffer = bytearray()

    def writable(self) -> bool:
        return True

    def write(self, data) -> int:
        self.buffer.extend(data)
        return len(data)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--build-tools", required=True, help="Android SDK build-tools directory (aapt2, zipalign, apksigner)")
    parser.add_argument("--android-jar", required=True, help="platforms/android-NN/android.jar used for linking")
    args = parser.parse_args()
    build_tools = pathlib.Path(args.build_tools).expanduser()
    aapt2 = str(build_tools / "aapt2")

    with tempfile.TemporaryDirectory() as temp:
        workdir = pathlib.Path(temp)
        unsigned = resource_splits(aapt2, args.android_jar, workdir)
        unsigned["config.x86_64"] = abi_split(aapt2, args.android_jar, workdir)
        splits = {split_id: sign(build_tools, path, workdir) for split_id, path in sorted(unsigned.items())}

    base_name = f"{PACKAGE}.apk"
    members = {base_name: BASE_APK.read_bytes(), **{f"{split_id}.apk": data for split_id, data in splits.items()}}
    manifest = {
        "xapk_version": 2,
        "package_name": PACKAGE,
        "name": "maestroid fixture",
        "version_code": "1",
        "version_name": "1.0-fixture",
        "min_sdk_version": "24",
        "target_sdk_version": "37",
        "permissions": [],
        "split_configs": sorted(splits),
        "total_size": sum(len(data) for data in members.values()),
        "split_apks": [{"file": base_name, "id": "base"}, *({"file": f"{split_id}.apk", "id": split_id} for split_id in sorted(splits))],
    }
    stream = _Unseekable()
    with zipfile.ZipFile(stream, "w") as container:
        for name, data in members.items():
            container.writestr(_stored(name), data)
        container.writestr(_stored("manifest.json"), json.dumps(manifest, indent=2) + "\n")
    OUTPUT.write_bytes(bytes(stream.buffer))
    print(f"{OUTPUT}: {OUTPUT.stat().st_size} bytes, sha256 {hashlib.sha256(OUTPUT.read_bytes()).hexdigest()}")
    print(f"gcc: {run(['gcc', '--version']).splitlines()[0]}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
