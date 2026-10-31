"""Resolve the CLI input to the APK the pipeline analyzes.

An APK is analyzed as it is. An .xapk v2 container (the base APK plus `config.*` splits, as published by APK mirrors)
is checked, its base APK is extracted into the workspace and analyzed, and its splits are inventoried. Anything else is
rejected. Classification reads only the zip central directory (entry names), so APKs that hide their members with
anti-analysis tricks (encrypted flag, unknown compression method) take exactly today's path.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import subprocess
import zipfile
import zlib
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Any

EXIT_INPUT_REJECTED = 3
# --keep-sources refused: <output-dir>/decompiled already exists (maestroid.kept_sources).
EXIT_OUTPUT_CONFLICT = 4
# --require-complete: the run finished, wrote every output, and is incomplete (maestroid.completeness).
EXIT_INCOMPLETE = 5

XAPK_VERSION = 2
MAX_MEMBER_BYTES = 1 << 30
MAX_CONTAINER_BYTES = 4 << 30
MAX_ENTRIES = 256
MAX_MANIFEST_JSON_BYTES = 1 << 20
# Stored members (all of the corpus) have a ratio of 1; only large, highly compressed members look like a zip bomb.
RATIO_CHECK_FLOOR_BYTES = 64 << 20
MAX_COMPRESSION_RATIO = 100
ALLOWED_UNLISTED_MEMBERS = {"manifest.json", "icon.png"}
REFUSED_UNLISTED_SUFFIXES = (".apk", ".dex", ".obb")
CHUNK_BYTES = 1 << 20

_ROOT_DEX = re.compile(r"classes\d*\.dex")
_SIGNER_DIGEST = re.compile(r"^Signer #\d+ certificate SHA-256 digest: ([0-9a-f]{64})$", re.MULTILINE)
_ABIS = {"armeabi", "armeabi_v7a", "arm64_v8a", "x86", "x86_64", "mips", "mips64", "riscv64"}
_DENSITIES = {"ldpi", "mdpi", "tvdpi", "hdpi", "xhdpi", "xxhdpi", "xxxhdpi", "nodpi", "anydpi"}
_LANGUAGE = re.compile(r"[a-z]{2,3}(?:_[A-Za-z0-9]{2,8})?")
# Zip and JSON failures while reading a container; any of them means the container cannot be trusted.
_READ_ERRORS = (zipfile.BadZipFile, zipfile.LargeZipFile, RuntimeError, NotImplementedError, zlib.error, EOFError,
                OSError, ValueError, RecursionError)


class InputRejected(Exception):
    """The input is neither an APK nor a supported .xapk container."""


@dataclass(frozen=True)
class ResolvedInput:
    analyzed_path: Path
    summary: dict[str, Any]


def resolve_input(path: Path, input_sha256: str, workspace: Path, apksigner: str | None) -> ResolvedInput:
    names = _central_directory_names(path)
    if "AndroidManifest.xml" in names or any(_ROOT_DEX.fullmatch(name) for name in names):
        return ResolvedInput(path, {"kind": "apk", "sha256": input_sha256, "analyzed_apk_sha256": input_sha256})
    if "manifest.json" in names:
        return _resolve_xapk(path, input_sha256, workspace, apksigner)
    if "toc.pb" in names:
        raise InputRejected("bundletool .apks archives are not supported; pass the base APK or an .xapk v2 container")
    raise InputRejected("neither an APK (no root AndroidManifest.xml or classes.dex) nor an .xapk container (no root manifest.json)")


def _central_directory_names(path: Path) -> list[str]:
    # Opening the archive reads only the central directory; member data is never read for classification.
    try:
        with zipfile.ZipFile(path) as archive:
            return archive.namelist()
    except (zipfile.BadZipFile, zipfile.LargeZipFile, OSError) as error:
        raise InputRejected(f"not a readable zip archive ({error})") from error


def _resolve_xapk(path: Path, input_sha256: str, workspace: Path, apksigner: str | None) -> ResolvedInput:
    try:
        with zipfile.ZipFile(path) as archive:
            return _resolve_open_xapk(archive, path, input_sha256, workspace, apksigner)
    except InputRejected:
        raise
    except _READ_ERRORS as error:
        raise InputRejected(f".xapk container could not be read ({type(error).__name__}: {error})") from error


def _resolve_open_xapk(
    archive: zipfile.ZipFile, path: Path, input_sha256: str, workspace: Path, apksigner: str | None
) -> ResolvedInput:
    infos = archive.infolist()
    if len(infos) > MAX_ENTRIES:
        raise InputRejected(f".xapk has {len(infos)} entries (limit {MAX_ENTRIES})")
    names = sorted(info.filename for info in infos)
    duplicates = sorted({name for name in names if names.count(name) > 1})
    if duplicates:
        raise InputRejected(f".xapk has duplicate entries: {', '.join(duplicates)}")
    unsafe = [name for name in names if _unsafe_name(name)]
    if unsafe:
        raise InputRejected(f".xapk has unsafe entry names: {', '.join(unsafe)}")
    by_name = {info.filename: info for info in infos}

    manifest = _read_manifest_json(archive, by_name["manifest.json"])
    if manifest.get("xapk_version") != XAPK_VERSION:
        raise InputRejected(f"unsupported xapk_version {manifest.get('xapk_version')!r} (only {XAPK_VERSION})")
    entries = manifest.get("split_apks")
    if not isinstance(entries, list) or not all(
        isinstance(entry, dict) and isinstance(entry.get("id"), str) and isinstance(entry.get("file"), str)
        for entry in entries
    ):
        raise InputRejected("manifest.json split_apks must be a list of {id, file} entries")
    ids = [entry["id"] for entry in entries]
    files = [entry["file"] for entry in entries]
    if len(set(ids)) != len(ids) or len(set(files)) != len(files):
        raise InputRejected("manifest.json lists a split id or file twice")
    if ids.count("base") != 1:
        raise InputRejected(f"manifest.json must list exactly one base APK (found {ids.count('base')})")
    unsupported = sorted(split_id for split_id in ids if split_id != "base" and not split_id.startswith("config."))
    if unsupported:
        raise InputRejected(f"only config splits are supported; found {', '.join(unsupported)}")
    for file_name in files:
        if "/" in file_name or not file_name.endswith(".apk") or file_name not in by_name:
            raise InputRejected(f"manifest.json lists {file_name!r}, which is not a root .apk member of the container")
    unlisted = sorted(name for name in names if name not in files and name not in ALLOWED_UNLISTED_MEMBERS)
    refused = [name for name in unlisted if name.lower().endswith(REFUSED_UNLISTED_SUFFIXES) or name.startswith("Android/obb/")]
    if refused:
        raise InputRejected(f".xapk has unlisted APK, dex or OBB members: {', '.join(refused)}")

    budget = [MAX_CONTAINER_BYTES]
    input_dir = workspace / "input"
    input_dir.mkdir(parents=True, exist_ok=True)
    base_entry = next(entry for entry in entries if entry["id"] == "base")
    # The extracted base is named after the CLI argument, never after an archive member.
    base_path = input_dir / f"{path.stem}.apk"
    base = _extract(archive, by_name[base_entry["file"]], base_path, budget)
    base_names = _member_names(base_path, "base APK")
    if "AndroidManifest.xml" not in base_names:
        raise InputRejected(f"the base APK {base_entry['file']!r} has no AndroidManifest.xml")

    split_entries = sorted((entry for entry in entries if entry["id"] != "base"), key=lambda entry: entry["id"])
    splits = []
    split_paths = []
    for index, entry in enumerate(split_entries):
        split_path = input_dir / f"split-{index}.apk"
        extracted = _extract(archive, by_name[entry["file"]], split_path, budget)
        split_names = _member_names(split_path, f"split {entry['id']!r}")
        if any(name.endswith(".dex") for name in split_names):
            raise InputRejected(f"split {entry['id']!r} contains dex; only resource and native-library config splits are supported")
        splits.append(
            {
                "id": entry["id"],
                "file": entry["file"],
                "kind": _split_kind(entry["id"]),
                "size": extracted["size"],
                "sha256": extracted["sha256"],
                "contains_dex": False,
                "native_abis": sorted({PurePosixPath(name).parts[1] for name in split_names
                                       if name.startswith("lib/") and len(PurePosixPath(name).parts) >= 3}),
            }
        )
        split_paths.append(split_path)

    warnings: list[str] = []
    signing = _check_split_signatures(apksigner, base_path, split_paths, splits, warnings)
    declared_package = manifest.get("package_name") if isinstance(manifest.get("package_name"), str) else None
    summary = {
        "kind": "xapk",
        "sha256": input_sha256,
        "analyzed_apk_sha256": base["sha256"],
        "xapk": {
            "version": XAPK_VERSION,
            "declared_package_name": declared_package,
            "base": {"id": "base", "file": base_entry["file"], "size": base["size"], "sha256": base["sha256"]},
            "splits": splits,
            "unlisted_members": [name for name in unlisted],
            "limitations": "Only the base APK is analyzed; config splits' resources and native libraries are not.",
        },
        "tooling": {"apksigner": signing},
        "warnings": warnings,
    }
    return ResolvedInput(base_path, summary)


def _unsafe_name(name: str) -> bool:
    parts = PurePosixPath(name).parts
    return name.startswith("/") or "\\" in name or ".." in parts or bool(re.match(r"^[A-Za-z]:", name)) or not name


def _read_manifest_json(archive: zipfile.ZipFile, info: zipfile.ZipInfo) -> dict[str, Any]:
    if info.file_size > MAX_MANIFEST_JSON_BYTES:
        raise InputRejected(f"manifest.json is {info.file_size} bytes (limit {MAX_MANIFEST_JSON_BYTES})")
    with archive.open(info) as stream:
        data = stream.read(MAX_MANIFEST_JSON_BYTES + 1)
    if len(data) > MAX_MANIFEST_JSON_BYTES:
        raise InputRejected(f"manifest.json exceeds {MAX_MANIFEST_JSON_BYTES} bytes")
    try:
        manifest = json.loads(data.decode("utf-8"))
    except (ValueError, RecursionError) as error:
        raise InputRejected(f"manifest.json is not valid JSON ({error})") from error
    if not isinstance(manifest, dict):
        raise InputRejected("manifest.json is not a JSON object")
    return manifest


def _extract(archive: zipfile.ZipFile, info: zipfile.ZipInfo, destination: Path, budget: list[int]) -> dict[str, Any]:
    # Limits apply to the bytes actually read, not to the sizes the archive declares.
    digest = hashlib.sha256()
    size = 0
    with archive.open(info) as stream, destination.open("wb") as out:
        while chunk := stream.read(CHUNK_BYTES):
            size += len(chunk)
            budget[0] -= len(chunk)
            if size > MAX_MEMBER_BYTES:
                raise InputRejected(f"{info.filename} exceeds {MAX_MEMBER_BYTES} bytes")
            if budget[0] < 0:
                raise InputRejected(f".xapk exceeds {MAX_CONTAINER_BYTES} bytes uncompressed")
            if size > RATIO_CHECK_FLOOR_BYTES and size > MAX_COMPRESSION_RATIO * max(info.compress_size, 1):
                raise InputRejected(f"{info.filename} expands more than {MAX_COMPRESSION_RATIO}x")
            digest.update(chunk)
            out.write(chunk)
    return {"size": size, "sha256": digest.hexdigest()}


def _member_names(path: Path, label: str) -> list[str]:
    try:
        with zipfile.ZipFile(path) as archive:
            return archive.namelist()
    except (zipfile.BadZipFile, zipfile.LargeZipFile, OSError) as error:
        raise InputRejected(f"the {label} is not a readable zip archive ({error})") from error


def _split_kind(split_id: str) -> str:
    qualifier = split_id.removeprefix("config.")
    if qualifier in _ABIS:
        return "abi"
    if qualifier in _DENSITIES:
        return "density"
    if _LANGUAGE.fullmatch(qualifier):
        return "language"
    return "other"


def _check_split_signatures(
    apksigner: str | None, base_path: Path, split_paths: list[Path], splits: list[dict[str, Any]], warnings: list[str]
) -> dict[str, Any]:
    # API 24 verification accepts v2-only splits; the result is only compared, never used to reject the input.
    command = ["verify", "--print-certs", "--min-sdk-version", "24", "<apk>"]
    if not apksigner or not shutil.which(apksigner) and not os.path.exists(apksigner):
        for split in splits:
            split["signed_by_base_certificate"] = None
        if splits:
            warnings.append("apksigner unavailable: split signatures were not compared with the base APK")
        return {"binary": None, "command": command, "executed": False}
    base_certificates = _signer_certificates(apksigner, base_path)
    for split, split_path in zip(splits, split_paths):
        certificates = _signer_certificates(apksigner, split_path)
        if not base_certificates or not certificates:
            split["signed_by_base_certificate"] = None
            warnings.append(f"split {split['id']!r}: signature could not be read")
        else:
            split["signed_by_base_certificate"] = certificates == base_certificates
            if certificates != base_certificates:
                warnings.append(f"split {split['id']!r} is not signed with the base APK's certificate")
    return {"binary": apksigner, "command": command, "executed": True}


def _signer_certificates(apksigner: str, apk: Path) -> frozenset[str]:
    try:
        completed = subprocess.run(
            [apksigner, "verify", "--print-certs", "--min-sdk-version", "24", str(apk)],
            capture_output=True, text=True, errors="replace", timeout=120, check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return frozenset()
    # Certificate lines are printed whatever the verdict; source-stamp lines are not signers.
    return frozenset(_SIGNER_DIGEST.findall(completed.stdout))
