from __future__ import annotations

import os
import re
import shutil
import subprocess
import xml.etree.ElementTree as ET
from pathlib import Path

from maestroid.models import ManifestAnalysisPayload, SkillResult
from maestroid.skills.base import Skill, SkillMeta


class ManifestAnalysisSkill(Skill):
    meta = SkillMeta(name="manifest-analysis")
    ANDROID_NS = "http://schemas.android.com/apk/res/android"

    def __init__(self, apk_path: Path) -> None:
        self.apk_path = apk_path

    def run(self, context) -> SkillResult:
        target_sdk = self._extract_target_sdk(context)

        aapt_bin = self._resolve_aapt_bin()
        xmltree, command = self._dump_manifest_xmltree(aapt_bin)

        apkanalyzer_bin = self._resolve_apkanalyzer_bin()
        manifest_xml, apkanalyzer_command = self._dump_manifest_xml(apkanalyzer_bin)

        payload = self._default_payload()

        if xmltree:
            payload.update(self._parse_manifest_xmltree(xmltree, target_sdk))
            payload["notes"] = "Parsed with aapt xmltree adapter."
            status = "success"
            signature = "manifest-aapt-xmltree"
        elif manifest_xml:
            payload.update(self._parse_manifest_xml(manifest_xml, target_sdk))
            payload["notes"] = "Parsed with apkanalyzer manifest adapter."
            status = "success"
            signature = "manifest-apkanalyzer"
        else:
            payload["notes"] = "aapt/apkanalyzer unavailable; manifest analysis is partial."
            status = "partial"
            signature = "manifest-parser-partial"

        payload["tooling"] = {
            "aapt": {
                "binary": aapt_bin,
                "command": command,
                "executed": bool(xmltree),
            },
            "apkanalyzer": {
                "binary": apkanalyzer_bin,
                "command": apkanalyzer_command,
                "executed": bool(manifest_xml),
            }
        }

        return SkillResult(
            status=status,
            structured_payload=payload,
            meta=self._meta(signature),
        )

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

    def _extract_target_sdk(self, context) -> int:
        apk_unpack = context.payloads.get("apk-unpack", {})
        target_sdk = apk_unpack.get("target_sdk", 0)
        try:
            return int(target_sdk)
        except (TypeError, ValueError):
            return 0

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

    def _resolve_apkanalyzer_bin(self) -> str | None:
        configured = os.getenv("APKANALYZER_BIN")
        if configured:
            configured_path = Path(configured)
            if configured_path.exists():
                return configured
            resolved = shutil.which(configured)
            if resolved:
                return resolved

        resolved = shutil.which("apkanalyzer")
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

    def _dump_manifest_xml(self, apkanalyzer_bin: str | None) -> tuple[str, list[str] | None]:
        if not apkanalyzer_bin:
            return "", None

        command = [apkanalyzer_bin, "manifest", "print", str(self.apk_path)]
        try:
            completed = subprocess.run(
                command,
                capture_output=True,
                text=True,
                timeout=60,
                check=False,
            )
            if completed.returncode == 0 and completed.stdout.strip():
                return completed.stdout, command
        except subprocess.SubprocessError:
            return "", command
        return "", command

    def _parse_manifest_xmltree(self, xmltree: str, target_sdk: int) -> dict:
        lines = xmltree.splitlines()
        tree = self._build_xmltree_tree(lines)
        payload = self._extract_payload_from_xmltree(tree, target_sdk)
        payload["provenance"] = {
            "source": "aapt-xmltree",
            "confidence": "high",
            "mismatch": False,
        }
        return payload

    def _parse_manifest_xml(self, manifest_xml: str, target_sdk: int) -> dict:
        root = ET.fromstring(manifest_xml)
        payload = self._extract_payload_from_xml(root, target_sdk)
        payload["provenance"] = {
            "source": "apkanalyzer-manifest-print",
            "confidence": "medium",
            "mismatch": False,
        }
        return payload

    def _build_xmltree_tree(self, lines: list[str]) -> dict:
        root = {"kind": "root", "attrs": {}, "children": []}
        stack: list[tuple[int, dict]] = [(-1, root)]

        element_pattern = re.compile(r"^(\s*)E:\s+([^\s\(]+)")
        attr_pattern = re.compile(r"^\s*A:\s+([^\(]+)\([^\)]*\)=\s*(.+)$")

        for line in lines:
            element_match = element_pattern.match(line)
            if element_match:
                indent = len(element_match.group(1))
                kind = element_match.group(2)
                node = {"kind": kind, "attrs": {}, "children": []}
                while stack and indent <= stack[-1][0]:
                    stack.pop()
                stack[-1][1]["children"].append(node)
                stack.append((indent, node))
                continue

            attr_match = attr_pattern.match(line)
            if attr_match and stack:
                attr_name = attr_match.group(1).strip()
                attr_value = self._parse_attr_value(attr_match.group(2).strip())
                stack[-1][1]["attrs"][attr_name] = attr_value

        return root

    def _extract_payload_from_xmltree(self, tree: dict, target_sdk: int) -> dict:
        manifest = self._find_first_child(tree, "manifest") or tree
        application = self._find_first_child(manifest, "application")

        return self._build_payload(
            component_nodes=self._children_of_kinds(
                application,
                {"activity", "service", "receiver", "provider", "activity-alias"},
            )
            if application
            else [],
            permission_nodes=self._children_of_kinds(manifest, {"permission"}),
            query_node=self._find_first_child(application, "queries") if application else None,
            cleartext=self._attr_bool(application, "android:usesCleartextTraffic") if application else None,
            network_security_config=self._attr_str(application, "android:networkSecurityConfig") if application else None,
            target_sdk=target_sdk,
        )

    def _extract_payload_from_xml(self, root: ET.Element, target_sdk: int) -> dict:
        application = root.find("application")
        component_tags = {"activity", "service", "receiver", "provider", "activity-alias"}

        component_nodes: list[dict] = []
        permission_nodes: list[dict] = []
        query_node: dict | None = None

        for child in list(root):
            tag = self._strip_tag(child.tag)
            if tag in component_tags and application is None:
                component_nodes.append(self._etree_to_node(child))
            if tag == "permission":
                permission_nodes.append(self._etree_to_node(child))

        if application is not None:
            app_node = self._etree_to_node(application)
            component_nodes = self._children_of_kinds(app_node, component_tags)
            query_node = self._find_first_child(app_node, "queries")
            cleartext = self._attr_bool(app_node, "android:usesCleartextTraffic")
            network_security_config = self._attr_str(app_node, "android:networkSecurityConfig")
        else:
            cleartext = None
            network_security_config = None

        return self._build_payload(
            component_nodes=component_nodes,
            permission_nodes=permission_nodes,
            query_node=query_node,
            cleartext=cleartext,
            network_security_config=network_security_config,
            target_sdk=target_sdk,
        )

    def _etree_to_node(self, element: ET.Element) -> dict:
        attrs: dict[str, str] = {}
        for key, value in element.attrib.items():
            normalized_key = self._normalize_etree_attr_key(key)
            attrs[normalized_key] = value
        return {
            "kind": self._strip_tag(element.tag),
            "attrs": attrs,
            "children": [self._etree_to_node(child) for child in list(element)],
        }

    def _normalize_etree_attr_key(self, key: str) -> str:
        if key.startswith("{"):
            namespace, local = key[1:].split("}", 1)
            if namespace == self.ANDROID_NS:
                return f"android:{local}"
            return local
        return key

    def _strip_tag(self, tag: str) -> str:
        if tag.startswith("{"):
            return tag.split("}", 1)[1]
        return tag

    def _build_payload(
        self,
        component_nodes: list[dict],
        permission_nodes: list[dict],
        query_node: dict | None,
        cleartext: bool | None,
        network_security_config: str | None,
        target_sdk: int,
    ) -> dict:
        exported_components = []
        component_details = []
        intent_filters = []
        deep_links = []
        provider_authorities: list[str] = []
        file_provider = None
        warnings: list[str] = []

        for node in component_nodes:
            component_type = node["kind"]
            name = self._attr_str(node, "android:name") or "unknown"
            permission = self._attr_str(node, "android:permission")
            has_intent_filter = bool(self._children_of_kinds(node, {"intent-filter"}))

            exported_attr = self._attr_bool(node, "android:exported")
            resolved_exported, exported_reason, exported_warning = self._resolve_exported(
                component_type=component_type,
                explicit_exported=exported_attr,
                has_intent_filter=has_intent_filter,
                target_sdk=target_sdk,
            )
            if exported_warning:
                warnings.append(f"{name}: {exported_warning}")

            enabled_attr = self._attr_bool(node, "android:enabled")
            enabled = True if enabled_attr is None else enabled_attr
            enabled_reason = "default" if enabled_attr is None else "explicit"

            authorities = self._attr_str(node, "android:authorities")
            if authorities:
                provider_authorities.append(authorities)

            exported_components.append(
                {
                    "component_type": component_type,
                    "name": name,
                    "exported": resolved_exported,
                    "permission": permission,
                }
            )

            component_details.append(
                {
                    "component_type": component_type,
                    "class_name": name,
                    "target_activity": self._attr_str(node, "android:targetActivity"),
                    "exported": resolved_exported,
                    "exported_reason": exported_reason,
                    "enabled": enabled,
                    "enabled_reason": enabled_reason,
                    "permission": permission,
                    "read_permission": self._attr_str(node, "android:readPermission"),
                    "write_permission": self._attr_str(node, "android:writePermission"),
                    "process": self._attr_str(node, "android:process"),
                    "warnings": [exported_warning] if exported_warning else [],
                }
            )

            if component_type == "provider" and (
                "fileprovider" in name.lower() or "fileprovider" in (authorities or "").lower()
            ):
                file_provider = {
                    "name": name,
                    "authorities": authorities,
                }

            filter_entries, deep_link_entries = self._extract_intent_filters(name, node)
            intent_filters.extend(filter_entries)
            deep_links.extend(deep_link_entries)

        custom_permissions = self._extract_custom_permissions_from_nodes(permission_nodes)
        queries_visibility = self._extract_queries_from_node(query_node)

        return {
            "exported_components": sorted(exported_components, key=lambda item: (item["component_type"], item["name"])),
            "component_details": sorted(component_details, key=lambda item: (item["component_type"], item["class_name"])),
            "intent_filters": sorted(intent_filters, key=lambda item: (item["component"], item["index"])),
            "deep_links": sorted(
                deep_links,
                key=lambda item: (
                    item.get("component", ""),
                    str(item.get("scheme", "")),
                    str(item.get("host", "")),
                    str(item.get("path_kind", "")),
                    str(item.get("path_value", "")),
                ),
            ),
            "custom_permissions": custom_permissions,
            "provider_authorities": sorted(set(provider_authorities)),
            "file_provider": file_provider,
            "queries_visibility": queries_visibility,
            "cleartext_traffic_permitted": cleartext,
            "network_security_config": {"resource": network_security_config} if network_security_config else None,
            "warnings": sorted(set(warnings)),
        }

    def _extract_intent_filters(self, component_name: str, component_node: dict) -> tuple[list[dict], list[dict]]:
        filter_nodes = self._children_of_kinds(component_node, {"intent-filter"})
        filters: list[dict] = []
        deep_links: list[dict] = []

        for index, filter_node in enumerate(filter_nodes):
            actions = sorted(
                set(
                    filter(
                        None,
                        [
                            self._attr_str(action_node, "android:name")
                            for action_node in self._children_of_kinds(filter_node, {"action"})
                        ],
                    )
                )
            )
            categories = sorted(
                set(
                    filter(
                        None,
                        [
                            self._attr_str(category_node, "android:name")
                            for category_node in self._children_of_kinds(filter_node, {"category"})
                        ],
                    )
                )
            )

            data_nodes = self._children_of_kinds(filter_node, {"data"})
            data_entries = [
                {
                    "scheme": self._attr_str(data_node, "android:scheme"),
                    "host": self._attr_str(data_node, "android:host"),
                    "port": self._attr_str(data_node, "android:port"),
                    "path": self._attr_str(data_node, "android:path"),
                    "path_prefix": self._attr_str(data_node, "android:pathPrefix"),
                    "path_pattern": self._attr_str(data_node, "android:pathPattern"),
                    "mime_type": self._attr_str(data_node, "android:mimeType"),
                }
                for data_node in data_nodes
            ]

            auto_verify = bool(self._attr_bool(filter_node, "android:autoVerify"))
            filter_entry = {
                "component": component_name,
                "index": index,
                "actions": actions,
                "categories": categories,
                "data": data_entries,
                "auto_verify": auto_verify,
            }
            filters.append(filter_entry)

            is_view_browsable = (
                "android.intent.action.VIEW" in actions
                and "android.intent.category.BROWSABLE" in categories
            )
            if not is_view_browsable:
                continue

            for data in data_entries:
                deep_links.append(
                    {
                        "component": component_name,
                        "scheme": data.get("scheme"),
                        "host": data.get("host"),
                        "port": data.get("port"),
                        "path": data.get("path"),
                        "path_prefix": data.get("path_prefix"),
                        "path_pattern": data.get("path_pattern"),
                        "path_kind": self._path_kind(data),
                        "path_value": self._path_value(data),
                        "auto_verify": auto_verify,
                        "uri_pattern": self._build_uri_pattern(data),
                    }
                )

        return filters, deep_links

    def _path_kind(self, data: dict) -> str:
        if data.get("path"):
            return "path"
        if data.get("path_prefix"):
            return "pathPrefix"
        if data.get("path_pattern"):
            return "pathPattern"
        return "none"

    def _path_value(self, data: dict) -> str | None:
        return data.get("path") or data.get("path_prefix") or data.get("path_pattern")

    def _build_uri_pattern(self, data: dict) -> str:
        scheme = data.get("scheme") or "*"
        host = data.get("host") or "*"
        port = data.get("port")
        path_value = self._path_value(data) or ""
        port_part = f":{port}" if port else ""
        return f"{scheme}://{host}{port_part}{path_value}"

    def _resolve_exported(
        self,
        component_type: str,
        explicit_exported: bool | None,
        has_intent_filter: bool,
        target_sdk: int,
    ) -> tuple[bool, str, str | None]:
        if explicit_exported is not None:
            return explicit_exported, "explicit", None

        if component_type == "provider":
            if target_sdk and target_sdk <= 16:
                return True, "implicit_default", None
            return False, "implicit_default", None

        if has_intent_filter:
            if target_sdk >= 31:
                return False, "api31_requirement", "missing explicit android:exported with intent-filter (API 31+)"
            return True, "implicit_intent_filter", None

        return False, "implicit_default", None

    def _children_of_kinds(self, node: dict | None, kinds: set[str]) -> list[dict]:
        if node is None:
            return []
        return [child for child in node.get("children", []) if child.get("kind") in kinds]

    def _find_first_child(self, node: dict | None, kind: str) -> dict | None:
        if node is None:
            return None
        for child in node.get("children", []):
            if child.get("kind") == kind:
                return child
        return None

    def _attr_str(self, node: dict | None, attr_name: str) -> str | None:
        if node is None:
            return None
        value = node.get("attrs", {}).get(attr_name)
        if value is None:
            return None
        if isinstance(value, bool):
            return "true" if value else "false"
        return str(value)

    def _attr_bool(self, node: dict | None, attr_name: str) -> bool | None:
        if node is None:
            return None
        value = node.get("attrs", {}).get(attr_name)
        if isinstance(value, bool):
            return value
        if value is None:
            return None
        lowered = str(value).strip().lower()
        if lowered in {"true", "1", "0xffffffff", "0x1"}:
            return True
        if lowered in {"false", "0", "0x0"}:
            return False
        return None

    def _parse_attr_value(self, value: str) -> str | bool:
        normalized = value.strip()
        if normalized.startswith('"') and normalized.endswith('"') and len(normalized) >= 2:
            normalized = normalized[1:-1]

        lowered = normalized.lower()
        if lowered in {"true", "0xffffffff", "0x1"}:
            return True
        if lowered in {"false", "0x0"}:
            return False
        return normalized

    def _extract_custom_permissions_from_nodes(self, permission_nodes: list[dict]) -> list[dict]:
        permissions = []
        for node in permission_nodes:
            name = self._attr_str(node, "android:name")
            protection_level = self._attr_str(node, "android:protectionLevel")
            if name:
                permissions.append(
                    {
                        "name": name,
                        "protection_level": protection_level,
                    }
                )
        return sorted(permissions, key=lambda item: item["name"])

    def _extract_queries_from_node(self, query_node: dict | None) -> list[dict]:
        if query_node is None:
            return []

        entries: list[dict] = []
        for child in query_node.get("children", []):
            kind = child.get("kind")
            if kind == "package":
                entries.append({"type": "package", "name": self._attr_str(child, "android:name")})
            elif kind == "provider":
                entries.append({"type": "provider", "authorities": self._attr_str(child, "android:authorities")})
            elif kind == "intent":
                actions = sorted(
                    set(
                        filter(
                            None,
                            [
                                self._attr_str(action_node, "android:name")
                                for action_node in self._children_of_kinds(child, {"action"})
                            ],
                        )
                    )
                )
                categories = sorted(
                    set(
                        filter(
                            None,
                            [
                                self._attr_str(category_node, "android:name")
                                for category_node in self._children_of_kinds(child, {"category"})
                            ],
                        )
                    )
                )
                entries.append({"type": "intent", "actions": actions, "categories": categories})

        return sorted(entries, key=lambda item: (item.get("type", ""), str(item.get("name") or item.get("authorities") or item.get("actions"))))
