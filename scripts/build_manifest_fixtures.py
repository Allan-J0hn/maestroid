#!/usr/bin/env python3
"""Build manifest test fixtures from ground-truth sources with real Android tools.

For each directory in testdata/manifest_fixtures/src, link a resources-only APK
with aapt2 and record what both aapt and aapt2 print for its manifest and
resource table. An "obfuscated" variant of the semantics fixture patches the
binary manifest's string pool the way APK protectors do (blanking or renaming
attribute names while keeping resource IDs), so tests can assert that the
parsed semantics do not change.

Outputs (committed) go to testdata/manifest_fixtures/generated/<fixture>/.

Usage:
  python scripts/build_manifest_fixtures.py --build-tools ~/Android/Sdk/build-tools/36.0.0 \
    --android-jar ~/Android/Sdk/platforms/android-36/android.jar
"""
from __future__ import annotations

import argparse
import hashlib
import io
import json
import pathlib
import shutil
import struct
import subprocess
import sys
import tempfile
import zipfile

ROOT = pathlib.Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "testdata" / "manifest_fixtures"
SOURCES = FIXTURES / "src"
GENERATED = FIXTURES / "generated"

RES_XML_TYPE = 0x0003
RES_STRING_POOL_TYPE = 0x0001
UTF8_FLAG = 0x100

# String-pool rewrites for the obfuscated variant: blank names, a renamed name and a shortened class name.
OBFUSCATED_VARIANTS = {
    "semantics_obfuscated": (
        "semantics",
        {
            "name": "",
            "exported": "",
            "authorities": "",
            "enabled": "xnabled",
            "com.example.fixture.DeepLinkActivity": ".DeepLinkActivity",
        },
    ),
}


def run(command: list[str]) -> str:
    completed = subprocess.run(command, capture_output=True, text=True, check=False)
    if completed.returncode != 0:
        raise RuntimeError(f"command failed: {' '.join(command)}\n{completed.stderr}")
    return completed.stdout


def tool_version(binary: str) -> str:
    # aapt prints its version on stdout, aapt2 on stderr.
    completed = subprocess.run([binary, "version"], capture_output=True, text=True, check=False)
    return (completed.stdout or completed.stderr).strip()


def link_apk(aapt2: str, android_jar: str, source: pathlib.Path, output: pathlib.Path, workdir: pathlib.Path) -> None:
    command = [aapt2, "link", "-I", android_jar, "--manifest", str(source / "AndroidManifest.xml"), "-o", str(output)]
    res_dir = source / "res"
    if res_dir.is_dir():
        compiled = workdir / f"{source.name}-res.zip"
        run([aapt2, "compile", "--dir", str(res_dir), "-o", str(compiled)])
        command.append(str(compiled))
    run(command)


def patch_string_pool(axml: bytes, replacements: dict[str, str]) -> bytes:
    """Rewrite strings in place; replacements must not be longer than the originals."""
    data = bytearray(axml)
    file_type, file_header_size, _ = struct.unpack_from("<HHI", data, 0)
    if file_type != RES_XML_TYPE:
        raise ValueError("not a binary XML document")
    pool = file_header_size
    pool_type, pool_header_size, _ = struct.unpack_from("<HHI", data, pool)
    if pool_type != RES_STRING_POOL_TYPE:
        raise ValueError("binary XML does not start with a string pool")
    string_count, _, flags, strings_start, _ = struct.unpack_from("<IIIII", data, pool + 8)
    offsets = struct.unpack_from(f"<{string_count}I", data, pool + pool_header_size)
    utf8 = bool(flags & UTF8_FLAG)
    applied: set[str] = set()
    for offset in offsets:
        position = pool + strings_start + offset
        if utf8:
            current, header = _read_utf8(data, position)
        else:
            current, header = _read_utf16(data, position)
        if current not in replacements:
            continue
        replacement = replacements[current]
        if len(replacement) > len(current):
            raise ValueError(f"replacement for {current!r} is longer than the original")
        if utf8:
            _write_utf8(data, position, header, replacement)
        else:
            _write_utf16(data, position, replacement)
        applied.add(current)
    missing = set(replacements) - applied
    if missing:
        raise ValueError(f"strings not found in pool: {sorted(missing)}")
    return bytes(data)


def _read_utf16(data: bytearray, position: int) -> tuple[str, int]:
    length = struct.unpack_from("<H", data, position)[0]
    header = 2
    if length & 0x8000:
        length = ((length & 0x7FFF) << 16) | struct.unpack_from("<H", data, position + 2)[0]
        header = 4
    start = position + header
    return data[start : start + length * 2].decode("utf-16-le"), header


def _write_utf16(data: bytearray, position: int, text: str) -> None:
    encoded = text.encode("utf-16-le")
    struct.pack_into("<H", data, position, len(text))
    data[position + 2 : position + 2 + len(encoded) + 2] = encoded + b"\x00\x00"


def _read_utf8(data: bytearray, position: int) -> tuple[str, tuple[int, int]]:
    char_width = 2 if data[position] & 0x80 else 1
    byte_position = position + char_width
    byte_width = 2 if data[byte_position] & 0x80 else 1
    if byte_width == 2:
        length = ((data[byte_position] & 0x7F) << 8) | data[byte_position + 1]
    else:
        length = data[byte_position]
    start = byte_position + byte_width
    return data[start : start + length].decode("utf-8"), (char_width, byte_width)


def _write_utf8(data: bytearray, position: int, widths: tuple[int, int], text: str) -> None:
    encoded = text.encode("utf-8")
    cursor = position
    for width, value in zip(widths, (len(text), len(encoded))):
        if width == 2:
            data[cursor : cursor + 2] = bytes([0x80 | (value >> 8), value & 0xFF])
        else:
            data[cursor] = value
        cursor += width
    data[cursor : cursor + len(encoded) + 1] = encoded + b"\x00"


def rewrite_manifest(apk: pathlib.Path, output: pathlib.Path, replacements: dict[str, str]) -> None:
    buffer = io.BytesIO()
    with zipfile.ZipFile(apk) as source, zipfile.ZipFile(buffer, "w") as target:
        for info in source.infolist():
            content = source.read(info)
            if info.filename == "AndroidManifest.xml":
                content = patch_string_pool(content, replacements)
            target.writestr(info, content)
    output.write_bytes(buffer.getvalue())


def dump(build_tools: pathlib.Path, apk: pathlib.Path, destination: pathlib.Path) -> None:
    aapt = str(build_tools / "aapt")
    aapt2 = str(build_tools / "aapt2")
    outputs = {
        "aapt.xmltree.txt": [aapt, "dump", "xmltree", str(apk), "AndroidManifest.xml"],
        "aapt2.xmltree.txt": [aapt2, "dump", "xmltree", "--file", "AndroidManifest.xml", str(apk)],
        "aapt.resources.txt": [aapt, "dump", "--values", "resources", str(apk)],
        "aapt2.resources.txt": [aapt2, "dump", "resources", str(apk)],
    }
    for name, command in outputs.items():
        text = run(command)
        # Dumps print the APK path; keep committed fixtures independent of the build machine.
        (destination / name).write_text(text.replace(str(apk), "fixture.apk"), encoding="utf-8")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--build-tools", required=True, help="Android SDK build-tools directory (aapt, aapt2)")
    parser.add_argument("--android-jar", required=True, help="platforms/android-NN/android.jar used for linking")
    args = parser.parse_args()
    build_tools = pathlib.Path(args.build_tools).expanduser()
    aapt2 = str(build_tools / "aapt2")

    record: dict[str, object] = {
        "aapt_version": tool_version(str(build_tools / "aapt")),
        "aapt2_version": tool_version(aapt2),
        "android_jar": pathlib.Path(args.android_jar).parent.name,
        "fixtures": {},
    }
    with tempfile.TemporaryDirectory() as temp:
        workdir = pathlib.Path(temp)
        built: dict[str, pathlib.Path] = {}
        for source in sorted(path for path in SOURCES.iterdir() if path.is_dir()):
            apk = workdir / f"{source.name}.apk"
            link_apk(aapt2, args.android_jar, source, apk, workdir)
            built[source.name] = apk
        for name, (base, replacements) in OBFUSCATED_VARIANTS.items():
            apk = workdir / f"{name}.apk"
            rewrite_manifest(built[base], apk, replacements)
            built[name] = apk

        for name, apk in sorted(built.items()):
            destination = GENERATED / name
            if destination.exists():
                shutil.rmtree(destination)
            destination.mkdir(parents=True)
            shutil.copyfile(apk, destination / "fixture.apk")
            dump(build_tools, destination / "fixture.apk", destination)
            record["fixtures"][name] = {  # type: ignore[index]
                "apk_sha256": hashlib.sha256(apk.read_bytes()).hexdigest(),
                "source": f"src/{OBFUSCATED_VARIANTS[name][0]}" if name in OBFUSCATED_VARIANTS else f"src/{name}",
            }
    (GENERATED / "fixtures.json").write_text(json.dumps(record, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(f"Generated {len(record['fixtures'])} fixtures in {GENERATED}")  # type: ignore[arg-type]
    return 0


if __name__ == "__main__":
    sys.exit(main())
