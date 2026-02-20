from __future__ import annotations

import re
import shutil
import subprocess
import os
from pathlib import Path

from maestroid.models import SkillResult
from maestroid.skills.base import Skill, SkillMeta


class ManifestAnalysisSkill(Skill):
    meta = SkillMeta(name="manifest-analysis")

    def __init__(self, apk_path: Path) -> None:
        self.apk_path = apk_path

    def run(self, context) -> SkillResult:
        aapt_bin = self._resolve_aapt_bin()
        xmltree, command = self._dump_manifest_xmltree(aapt_bin)
        payload = self._default_payload()

        if xmltree:
            payload.update(self._parse_manifest_xmltree(xmltree))
            payload["notes"] = "Parsed with aapt xmltree adapter."
            status = "success"
            signature = "manifest-aapt-xmltree"
        else:
            payload["notes"] = "aapt/apkanalyzer unavailable; manifest analysis is partial."
            status = "partial"
            signature = "manifest-parser-partial"

        payload["tooling"] = {
            "aapt": {
                "binary": aapt_bin,
                "command": command,
                "executed": bool(xmltree),
            }
        }

        return SkillResult(
            status=status,
            structured_payload=payload,
            meta=self._meta(signature),
        )

    def _default_payload(self) -> dict:
        payload = {
            "exported_components": [],
            "intent_filters": [],
            "deep_links": [],
            "custom_permissions": [],
            "provider_authorities": [],
            "file_provider": None,
            "queries_visibility": [],
            "cleartext_traffic_permitted": None,
            "network_security_config": None,
            "notes": "",
        }
        return payload

    def _resolve_aapt_bin(self) -> str | None:
        configured = os.getenv("AAPT_BIN")
        if configured:
            configured_path = Path(configured)
            if configured_path.exists():
                return configured
            resolved = shutil.which(configured)
            if resolved:
                return resolved
        for name in ["aapt", "aapt2"]:
            resolved = shutil.which(name)
            if resolved:
                return resolved
        return None

    def _dump_manifest_xmltree(self, aapt_bin: str | None) -> tuple[str, list[str] | None]:
        if not aapt_bin:
            return "", None
        command = [aapt_bin, "dump", "xmltree", str(self.apk_path), "AndroidManifest.xml"]
        try:
            completed = subprocess.run(
                command,
                capture_output=True,
                text=True,
                timeout=60,
                check=False,
            )
            if completed.returncode == 0:
                return completed.stdout, command
        except subprocess.SubprocessError:
            return "", command
        return "", command

    def _parse_manifest_xmltree(self, xmltree: str) -> dict:
        lines = xmltree.splitlines()
        component_blocks = self._extract_component_blocks(lines)
        exported_components = []
        provider_authorities = []
        deep_links = []
        intent_filters = []
        file_provider = None

        for component_type, block in component_blocks:
            name = self._extract_attr(block, "android:name") or "unknown"
            exported = self._extract_bool_attr(block, "android:exported")
            permission = self._extract_attr(block, "android:permission")
            authorities = self._extract_attr(block, "android:authorities")
            if authorities:
                provider_authorities.append(authorities)
            if component_type == "provider" and ("FileProvider" in name or "FileProvider" in "\n".join(block)):
                file_provider = {
                    "name": name,
                    "authorities": authorities,
                }

            exported_components.append(
                {
                    "component_type": component_type,
                    "name": name,
                    "exported": bool(exported),
                    "permission": permission,
                }
            )

            intent_count = sum(1 for row in block if "E: intent-filter" in row)
            if intent_count:
                intent_filters.append(
                    {
                        "component": name,
                        "count": intent_count,
                    }
                )

            schemes = re.findall(r'android:scheme\([^\)]*\)=\"([^\"]+)\"', "\n".join(block))
            hosts = re.findall(r'android:host\([^\)]*\)=\"([^\"]+)\"', "\n".join(block))
            for scheme in schemes:
                deep_links.append(
                    {
                        "component": name,
                        "scheme": scheme,
                        "hosts": hosts,
                    }
                )

        custom_permissions = self._extract_custom_permissions(lines)
        queries_visibility = self._extract_queries(lines)
        cleartext = self._extract_bool_attr(lines, "android:usesCleartextTraffic")
        network_security_config = self._extract_attr(lines, "android:networkSecurityConfig")

        return {
            "exported_components": sorted(exported_components, key=lambda item: (item["component_type"], item["name"])),
            "intent_filters": sorted(intent_filters, key=lambda item: item["component"]),
            "deep_links": sorted(deep_links, key=lambda item: (item["component"], item["scheme"])),
            "custom_permissions": custom_permissions,
            "provider_authorities": sorted(set(provider_authorities)),
            "file_provider": file_provider,
            "queries_visibility": queries_visibility,
            "cleartext_traffic_permitted": cleartext,
            "network_security_config": {"resource": network_security_config} if network_security_config else None,
        }

    def _extract_component_blocks(self, lines: list[str]) -> list[tuple[str, list[str]]]:
        blocks = []
        component_pattern = re.compile(r"^\s*E:\s+(activity|service|receiver|provider)\b")
        indexes = []
        for index, line in enumerate(lines):
            match = component_pattern.match(line)
            if match:
                indexes.append((index, match.group(1)))

        for offset, (start, component_type) in enumerate(indexes):
            end = indexes[offset + 1][0] if offset + 1 < len(indexes) else len(lines)
            blocks.append((component_type, lines[start:end]))
        return blocks

    def _extract_attr(self, lines: list[str], attr_name: str) -> str | None:
        pattern = re.compile(rf"{re.escape(attr_name)}\([^\)]*\)=\"([^\"]+)\"")
        for line in lines:
            match = pattern.search(line)
            if match:
                return match.group(1)
            raw_match = re.search(r'Raw:\s*"([^"]+)"', line)
            if raw_match and attr_name in line:
                return raw_match.group(1)
        return None

    def _extract_bool_attr(self, lines: list[str], attr_name: str) -> bool | None:
        for line in lines:
            if attr_name not in line:
                continue
            lowered = line.lower()
            if "true" in lowered or "0xffffffff" in lowered:
                return True
            if "false" in lowered or "0x0" in lowered:
                return False
        return None

    def _extract_custom_permissions(self, lines: list[str]) -> list[dict]:
        permissions = []
        permission_blocks = []
        start_indexes = [index for index, line in enumerate(lines) if re.match(r"^\s*E:\s+permission\b", line)]
        for offset, start in enumerate(start_indexes):
            end = start_indexes[offset + 1] if offset + 1 < len(start_indexes) else len(lines)
            permission_blocks.append(lines[start:end])

        for block in permission_blocks:
            name = self._extract_attr(block, "android:name")
            protection_level = self._extract_attr(block, "android:protectionLevel")
            if name:
                permissions.append(
                    {
                        "name": name,
                        "protection_level": protection_level,
                    }
                )
        return sorted(permissions, key=lambda item: item["name"])

    def _extract_queries(self, lines: list[str]) -> list[dict]:
        query_entries = []
        for line in lines:
            if re.search(r"E:\s+(package|provider|intent)\b", line):
                query_entries.append({"entry": line.strip()})
        return query_entries
