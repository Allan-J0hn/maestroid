from __future__ import annotations

import os
import re
import shutil
import subprocess
import tempfile
import threading
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from maestroid.android.manifest import build_manifest_payload
from maestroid.android.resources import ResourceTable, parse_resource_dump
from maestroid.android.xmltree import (
    DIALECT_AAPT,
    DIALECT_AAPT2,
    XmlTreeDocument,
    parse_decoded_manifest_xml,
    parse_xmltree,
)
from maestroid.models import ManifestAnalysisPayload, SkillResult
from maestroid.skills.base import Skill, SkillMeta

XMLTREE_TIMEOUT_SECONDS = 60
RESOURCES_TIMEOUT_SECONDS = 180
VERSION_TIMEOUT_SECONDS = 15

_AAPT2_VERSION = re.compile(r"\(aapt\) 2\.")
_AAPT_VERSION = re.compile(r"\bv0\.\d")


@dataclass(frozen=True)
class AaptTool:
    binary: str
    dialect: str
    version: str | None

    def xmltree_command(self, apk_path: Path) -> list[str]:
        if self.dialect == DIALECT_AAPT2:
            return [self.binary, "dump", "xmltree", "--file", "AndroidManifest.xml", str(apk_path)]
        return [self.binary, "dump", "xmltree", str(apk_path), "AndroidManifest.xml"]

    def resources_command(self, apk_path: Path) -> list[str]:
        if self.dialect == DIALECT_AAPT2:
            return [self.binary, "dump", "resources", str(apk_path)]
        return [self.binary, "dump", "--values", "resources", str(apk_path)]


class ManifestAnalysisSkill(Skill):
    meta = SkillMeta(name="manifest-analysis")

    def __init__(self, apk_path: Path) -> None:
        self.apk_path = apk_path

    def run(self, context) -> SkillResult:
        min_sdk_hint, target_sdk_hint = self._sdk_hints(context)
        tooling: dict[str, Any] = {}

        tools = self._discover_aapt_tools()
        document, xmltree_tool = self._load_with_aapt(tools, tooling)
        source, confidence = "none", "low"
        if document is not None and xmltree_tool is not None:
            source, confidence = f"{xmltree_tool.dialect}-xmltree", "high"
        else:
            document = self._load_with_apkanalyzer(tooling)
            if document is not None:
                source = "apkanalyzer-manifest-print"

        payload = self._default_payload()
        if document is None or document.manifest is None:
            payload["notes"] = "aapt/aapt2/apkanalyzer unavailable or failed; manifest analysis is partial."
            payload["application"] = {"allow_backup": True, "allow_backup_reason": "manifest_unavailable"}
            payload["tooling"] = tooling
            return SkillResult(status="partial", structured_payload=payload, meta=self._meta("manifest-parser-partial"))

        resource_tool = xmltree_tool or (tools[0] if tools else None)
        built = build_manifest_payload(
            document,
            table_loader=lambda: self._load_resource_table(resource_tool, tooling),
            min_sdk_hint=min_sdk_hint,
            target_sdk_hint=target_sdk_hint,
            include_app_identity=self._badging_incomplete(context),
        )
        resolution_stats = built.pop("resolution_stats")
        sdk_mismatch = built.pop("sdk_mismatch")
        payload.update(built)
        payload["provenance"] = {
            "source": source,
            "confidence": confidence,
            "mismatch": sdk_mismatch,
            "attribute_name_anomalies": document.stats.anomalies(),
            "reference_resolution": resolution_stats,
        }
        payload["warnings"] = sorted(set(payload["warnings"] + self._document_warnings(document)))
        payload["tooling"] = tooling

        if source == "apkanalyzer-manifest-print":
            payload["notes"] = (
                "Parsed decoded XML from apkanalyzer; attributes are bound by name because resource IDs are unavailable."
            )
            return SkillResult(status="partial", structured_payload=payload, meta=self._meta("manifest-apkanalyzer"))
        payload["notes"] = f"Parsed {xmltree_tool.dialect} xmltree output with attributes bound by resource ID."
        return SkillResult(status="success", structured_payload=payload, meta=self._meta(f"manifest-{source}"))

    def _default_payload(self) -> ManifestAnalysisPayload:
        payload: ManifestAnalysisPayload = {
            "exported_components": [],
            "component_details": [],
            "intent_filters": [],
            "deep_links": [],
            "custom_permissions": [],
            "provider_authorities": [],
            "file_provider": None,
            "queries_visibility": [],
            "cleartext_traffic_permitted": None,
            "network_security_config": None,
            "provenance": {
                "source": "none",
                "confidence": "low",
                "mismatch": False,
            },
            "warnings": [],
            "notes": "",
            "tooling": {},
        }
        return payload

    def _badging_incomplete(self, context) -> bool:
        # The binary manifest's identity facts are recorded only for fields badging did not supply.
        sources = (context.payloads.get("apk-unpack") or {}).get("field_sources") or {}
        return any(source != "badging" for source in sources.values())

    def _sdk_hints(self, context) -> tuple[int | None, int | None]:
        apk_unpack = context.payloads.get("apk-unpack", {})
        return _positive_int(apk_unpack.get("min_sdk")), _positive_int(apk_unpack.get("target_sdk"))

    def _document_warnings(self, document: XmlTreeDocument) -> list[str]:
        warnings: list[str] = []
        anomalies = document.stats.anomalies()
        renamed = anomalies["stripped_attribute_names"] + anomalies["mismatched_attribute_names"]
        if renamed:
            warnings.append(
                f"manifest: {renamed} framework attribute name(s) are stripped or do not match their resource ID "
                "(manifest obfuscation); attributes were bound by resource ID"
            )
        if anomalies["unbound_android_attributes"]:
            warnings.append(
                f"manifest: {anomalies['unbound_android_attributes']} android: attribute(s) have no resource ID "
                "and are ignored by the Android framework"
            )
        if anomalies["duplicate_attributes"]:
            warnings.append(
                f"manifest: {anomalies['duplicate_attributes']} duplicated attribute(s) on one element; "
                "the first occurrence was used"
            )
        if document.stats.unparsed_lines or document.stats.unparsed_values:
            warnings.append(
                f"manifest: {document.stats.unparsed_lines} line(s) and {document.stats.unparsed_values} value(s) "
                f"could not be parsed; samples: {document.stats.unparsed_samples}"
            )
        return warnings

    def _discover_aapt_tools(self) -> list[AaptTool]:
        candidates: list[str] = []
        for env_name in ("AAPT_BIN", "AAPT2_BIN"):
            configured = _resolve_configured(os.getenv(env_name))
            if configured:
                candidates.append(configured)
        for name in ("aapt", "aapt2"):
            resolved = shutil.which(name)
            if resolved:
                candidates.append(resolved)

        tools: list[AaptTool] = []
        seen: set[str] = set()
        for binary in candidates:
            real = os.path.realpath(binary)
            if real in seen:
                continue
            seen.add(real)
            version = _first_line(_run([binary, "version"], VERSION_TIMEOUT_SECONDS)[1])
            dialect = _aapt_dialect(binary, version)
            if dialect:
                tools.append(AaptTool(binary=binary, dialect=dialect, version=version))
        # aapt (v1) first: it prints value types explicitly and escapes strings unambiguously.
        return sorted(tools, key=lambda tool: tool.dialect != DIALECT_AAPT)

    def _load_with_aapt(
        self, tools: list[AaptTool], tooling: dict[str, Any]
    ) -> tuple[XmlTreeDocument | None, AaptTool | None]:
        attempts: list[dict[str, Any]] = []
        tooling["xmltree"] = {"binary": None, "dialect": None, "version": None, "command": None, "executed": False, "attempts": attempts}
        for tool in tools:
            command = tool.xmltree_command(self.apk_path)
            returncode, stdout, stderr = _run(command, XMLTREE_TIMEOUT_SECONDS)
            document = parse_xmltree(stdout, tool.dialect) if returncode == 0 and stdout.strip() else None
            ok = document is not None and document.manifest is not None
            attempts.append(
                {
                    "binary": tool.binary,
                    "dialect": tool.dialect,
                    "returncode": returncode,
                    "parsed": ok,
                    "stderr": _first_line(stderr),
                }
            )
            if ok:
                tooling["xmltree"].update(
                    {"binary": tool.binary, "dialect": tool.dialect, "version": tool.version, "command": command, "executed": True}
                )
                return document, tool
        return None, None

    def _load_with_apkanalyzer(self, tooling: dict[str, Any]) -> XmlTreeDocument | None:
        binary = _resolve_configured(os.getenv("APKANALYZER_BIN")) or shutil.which("apkanalyzer")
        tooling["apkanalyzer"] = {"binary": binary, "command": None, "executed": False, "parsed": False}
        if not binary:
            return None
        command = [binary, "manifest", "print", str(self.apk_path)]
        returncode, stdout, _ = _run(command, XMLTREE_TIMEOUT_SECONDS)
        tooling["apkanalyzer"].update({"command": command, "executed": returncode == 0})
        if returncode != 0 or not stdout.strip():
            return None
        document = parse_decoded_manifest_xml(stdout)
        tooling["apkanalyzer"]["parsed"] = document is not None
        return document

    def _load_resource_table(self, tool: AaptTool | None, tooling: dict[str, Any]) -> ResourceTable | None:
        tooling["resources"] = {"binary": None, "dialect": None, "command": None, "executed": False, "entries": 0}
        if tool is None:
            return None
        command = tool.resources_command(self.apk_path)
        tooling["resources"].update({"binary": tool.binary, "dialect": tool.dialect, "command": command})
        table, returncode, stderr = _stream_resource_dump(command, tool.dialect, RESOURCES_TIMEOUT_SECONDS)
        if table is None:
            # A truncated dump can miss configuration variants, so it is never used.
            tooling["resources"].update({"returncode": returncode, "stderr": _first_line(stderr)})
            return None
        tooling["resources"].update({"executed": True, "entries": len(table.entries)})
        return table


def _run(command: list[str], timeout: int) -> tuple[int | None, str, str]:
    try:
        completed = subprocess.run(command, capture_output=True, text=True, errors="replace", timeout=timeout, check=False)
    except (OSError, subprocess.SubprocessError) as exc:
        return None, "", str(exc)
    return completed.returncode, completed.stdout, completed.stderr


def _stream_resource_dump(command: list[str], dialect: str, timeout: int) -> tuple[ResourceTable | None, int | None, str]:
    """Parse a resource dump while it is produced; large apps print well over 100 MB."""
    with tempfile.TemporaryFile(mode="w+", encoding="utf-8", errors="replace") as stderr_file:
        try:
            process = subprocess.Popen(
                command, stdout=subprocess.PIPE, stderr=stderr_file, text=True, errors="replace"
            )
        except OSError as exc:
            return None, None, str(exc)
        timer = threading.Timer(timeout, process.kill)
        timer.start()
        try:
            assert process.stdout is not None
            table = parse_resource_dump(process.stdout, dialect)
            returncode = process.wait()
        finally:
            timer.cancel()
            if process.poll() is None:
                process.kill()
                process.wait()
        stderr_file.seek(0)
        stderr = stderr_file.read(4096)
    if returncode != 0:
        return None, returncode, stderr
    return table, returncode, stderr


def _resolve_configured(configured: str | None) -> str | None:
    if not configured:
        return None
    if Path(configured).exists():
        return configured
    return shutil.which(configured)


def _aapt_dialect(binary: str, version: str | None) -> str | None:
    if version and _AAPT2_VERSION.search(version):
        return DIALECT_AAPT2
    if version and _AAPT_VERSION.search(version):
        return DIALECT_AAPT
    name = Path(binary).name
    if name.startswith("aapt2"):
        return DIALECT_AAPT2
    if name.startswith("aapt"):
        return DIALECT_AAPT
    return None


def _first_line(text: str | None) -> str | None:
    if not text:
        return None
    stripped = text.strip()
    return stripped.splitlines()[0][:300] if stripped else None


def _positive_int(value: object) -> int | None:
    try:
        number = int(value)  # type: ignore[arg-type]
    except (TypeError, ValueError):
        return None
    return number if number > 0 else None
