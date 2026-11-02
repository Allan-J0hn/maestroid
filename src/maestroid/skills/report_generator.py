from __future__ import annotations

from collections import Counter
from datetime import datetime, timezone
from typing import Any, cast

from maestroid.analysis.app_identity import FILE_NAME, UNKNOWN, resolve_app_identity
from maestroid.analysis.code_index import build_code_index
from maestroid.analysis.ownership import OwnershipContext, build_ownership_index
from maestroid.completeness import assess_completeness, gap_strings, report_block
from maestroid.models import ApkUnpackPayload, DecompileAnalysisPayload, LLMTriagePayload, ManifestAnalysisPayload, ReportGeneratorPayload, SkillResult, TriagedFinding
from maestroid.skills.base import Skill, SkillMeta


class ReportGeneratorSkill(Skill):
    meta = SkillMeta(name="report-generator")

    def run(self, context) -> SkillResult:
        apk_payload = cast(ApkUnpackPayload, context.payloads["apk-unpack"])
        attack_surface_payload = cast(ManifestAnalysisPayload, context.payloads["manifest-analysis"])
        decompile_payload = cast(DecompileAnalysisPayload | None, context.payloads.get("decompile-analysis"))
        triage_payload = cast(LLMTriagePayload, context.payloads["llm-triage"])
        findings: list[TriagedFinding] = list(triage_payload["findings"])

        by_severity = {"info": 0, "low": 0, "medium": 0, "high": 0, "critical": 0}
        confidence_band = {"low": 0, "medium": 0, "high": 0}
        priority_band = {"P1": 0, "P2": 0, "P3": 0}
        for finding in findings:
            severity = finding.get("severity", "info")
            by_severity[severity] = by_severity.get(severity, 0) + 1
            confidence = float(finding.get("confidence", 0.0))
            if confidence < 0.4:
                confidence_band["low"] += 1
            elif confidence < 0.75:
                confidence_band["medium"] += 1
            else:
                confidence_band["high"] += 1

            priority = str(finding.get("exploitability", {}).get("tier", "P3"))
            if priority not in priority_band:
                priority = "P3"
            priority_band[priority] += 1

        # Badging, else the binary manifest, else the file name: the identity ownership attributed code against.
        identity = resolve_app_identity(context.payloads)
        # Computed once: findings.json, both reports and run_manifest.json all show this record.
        completeness = assess_completeness(
            context.skill_runs,
            context.payloads,
            enable_dataflow=bool(context.enable_dataflow),
            enable_obfuscan=bool(getattr(context, "enable_obfuscan_secrets", False)),
        )
        findings_json: dict[str, Any] = {
            "schema_version": "1.0.0",
            "run": {
                "run_id": context.run_id,
                "started_at": datetime.now(timezone.utc).isoformat(),
                "ended_at": datetime.now(timezone.utc).isoformat(),
                "status": "blocked_review_required",
                "failure_reasons": gap_strings(completeness),
                "exploitability_policy": {
                    "profile": context.exploitability_profile,
                    "path": context.exploitability_policy_path,
                },
            },
            "apk": {
                "sha256": context.apk_sha256,
                "package_name": identity["package_name"],
                "version_name": identity["version_name"],
                "version_code": identity["version_code"],
                "min_sdk": int(identity["min_sdk"]),
                "target_sdk": int(identity["target_sdk"]),
                "debuggable": bool(identity["debuggable"]),
                "allow_backup": _allow_backup(apk_payload, attack_surface_payload),
                "signing": apk_payload["signing"],
            },
            "toolchain": [
                {"name": "maestroid", "version": "0.1.0", "config_digest": "scaffold"},
                {"name": "jadx", "version": "pinned-required", "config_digest": "pending"},
                {"name": "flowdroid", "version": "optional", "config_digest": "pending"},
            ],
            "attack_surface": attack_surface_payload,
            "findings": findings,
            "summary": {
                "total_findings": len(findings),
                "by_severity": by_severity,
                "by_confidence_band": confidence_band,
                "by_priority": priority_band,
            },
        }

        overview = self._build_overview(apk_payload, attack_surface_payload, decompile_payload, OwnershipContext.from_payloads(context.payloads))
        overview["input_line"] = _input_line(getattr(context, "input_summary", None), identity["package_name"])
        overview["identity_display"] = _identity_display(identity)
        overview["keep_sources"] = bool(getattr(context, "keep_sources", False))
        overview["completeness_block"] = report_block(completeness)
        overview["signature_line"] = _signature_line(apk_payload.get("signature_verification"))
        overview_md = self._build_overview_markdown(findings_json["apk"], overview)
        report_md = self._build_markdown(findings_json, overview)
        payload: ReportGeneratorPayload = {
            "findings_json": findings_json,
            "report_md": report_md,
            "overview_md": overview_md,
            "completeness": completeness,
        }
        return SkillResult(
            status="success",
            produced_artifact_refs=[
                "artifact:report-generator:findings-json",
                "artifact:report-generator:report-md",
                "artifact:report-generator:overview-md",
            ],
            structured_payload=payload,
            meta=self._meta("report-v1"),
        )

    def _build_overview(
        self,
        apk_payload: ApkUnpackPayload,
        manifest_payload: ManifestAnalysisPayload,
        decompile_payload: DecompileAnalysisPayload | None,
        ownership_context: OwnershipContext,
    ) -> dict[str, Any]:
        component_details = [item for item in manifest_payload.get("component_details", []) if isinstance(item, dict)]
        deep_links = [item for item in manifest_payload.get("deep_links", []) if isinstance(item, dict)]
        queries_visibility = [item for item in manifest_payload.get("queries_visibility", []) if isinstance(item, dict)]
        exported_components = [item for item in manifest_payload.get("exported_components", []) if isinstance(item, dict)]

        component_counts = Counter(str(item.get("component_type", "unknown")) for item in component_details)
        exported_without_permission = sorted(
            str(item.get("name", "unknown"))
            for item in exported_components
            if item.get("exported") and not item.get("permission")
        )

        component_map: dict[str, dict[str, Any]] = {
            str(item.get("class_name", "unknown")): item for item in component_details if item.get("class_name")
        }
        deep_link_map: dict[str, list[str]] = {}
        for entry in deep_links:
            component_name = str(entry.get("component", "unknown"))
            uri_pattern = str(entry.get("uri_pattern") or "unspecified")
            deep_link_map.setdefault(component_name, []).append(uri_pattern)

        declared_interactions: list[dict[str, Any]] = []
        for component_name, details in sorted(component_map.items()):
            interaction: dict[str, Any] = {
                "component": component_name,
                "type": str(details.get("component_type", "unknown")),
                "exported": bool(details.get("exported", False)),
                "permission": details.get("permission"),
                "process": details.get("process"),
                "deep_links": sorted(set(deep_link_map.get(component_name, []))),
            }
            declared_interactions.append(interaction)

        code_summary: dict[str, Any] = {
            "available": False,
            "total_files": 0,
            "total_lines": 0,
            "languages": {},
            "ownership": {},
            "first_party_packages": [],
            "manifest_backed_components": [],
        }
        if decompile_payload:
            code_index = build_code_index(decompile_payload)
            ownership_index = build_ownership_index(code_index, ownership_context)
            language_counts = Counter(code_file.language for code_file in code_index.iter_files())
            ownership_counts = Counter(attribution.kind for attribution in ownership_index.attributions)
            first_party_packages = sorted(
                {
                    attribution.package_prefix
                    for attribution in ownership_index.attributions
                    if attribution.kind == "first_party" and attribution.package_prefix
                }
            )
            indexed_classes = {code_file.class_name for code_file in code_index.iter_files()}
            manifest_backed_components = sorted(
                component_name for component_name in component_map.keys() if component_name in indexed_classes
            )
            code_summary = {
                "available": True,
                "total_files": len(code_index.iter_files()),
                "total_lines": sum(code_file.line_count for code_file in code_index.iter_files()),
                "languages": dict(sorted(language_counts.items())),
                "ownership": dict(sorted(ownership_counts.items())),
                "first_party_packages": first_party_packages[:8],
                "manifest_backed_components": manifest_backed_components,
            }

        return {
            "component_counts": dict(sorted(component_counts.items())),
            "exported_without_permission": exported_without_permission,
            "deep_link_count": len(deep_links),
            "queries_visibility_count": len(queries_visibility),
            "custom_permission_count": len(manifest_payload.get("custom_permissions", [])),
            "provider_authority_count": len(manifest_payload.get("provider_authorities", [])),
            "cleartext_traffic_permitted": manifest_payload.get("cleartext_traffic_permitted"),
            "network_security_config": manifest_payload.get("network_security_config"),
            "file_provider": manifest_payload.get("file_provider"),
            "warnings": list(manifest_payload.get("warnings", [])),
            "declared_interactions": declared_interactions,
            "code_summary": code_summary,
            "decompilation": _decompilation_summary(decompile_payload),
        }

    def _build_markdown(self, findings_json: dict, overview: dict[str, Any]) -> str:
        apk = findings_json["apk"]
        shown = {**apk, **overview.get("identity_display", {})}
        summary = findings_json["summary"]
        lines = [
            "# Maestroid Static Security Report",
            "",
            *overview.get("completeness_block", []),
            "## Executive Summary",
            f"- Package: {shown['package_name']}",
            f"- SHA-256: {apk['sha256']}",
            *([f"- Input: {overview['input_line']}"] if overview.get("input_line") else []),
            *([f"- Decompiled sources: {KEPT_SOURCES_LINE}"] if overview.get("keep_sources") else []),
            *([overview["signature_line"]] if overview.get("signature_line") else []),
            f"- Total findings: {summary['total_findings']}",
            f"- Severity breakdown: {summary['by_severity']}",
            f"- Priority breakdown: {summary.get('by_priority', {'P1': 0, 'P2': 0, 'P3': 0})}",
            "",
            "## APK Technical Overview",
            f"- Runtime identity: package={shown['package_name']} version={apk['version_name']} ({apk['version_code']})",
            f"- Platform targeting: minSdk={shown['min_sdk']} targetSdk={shown['target_sdk']}",
            f"- Component mix: {overview['component_counts']}",
            f"- Exported components without permission: {len(overview['exported_without_permission'])}",
            f"- Deep link URIs: {overview['deep_link_count']}",
            f"- Content provider authorities: {overview['provider_authority_count']}",
            f"- Package visibility declarations: {overview['queries_visibility_count']}",
            f"- Cleartext traffic permitted: {overview['cleartext_traffic_permitted']}",
            f"- Network security config: {overview['network_security_config'] or 'none declared'}",
        ]

        if overview["file_provider"]:
            lines.append(f"- FileProvider: {overview['file_provider']}")

        code_summary = overview["code_summary"]
        if code_summary["available"]:
            lines.extend(
                [
                    f"- Decompiled source footprint: {code_summary['total_files']} files / {code_summary['total_lines']} lines",
                    f"- Language mix: {code_summary['languages']}",
                    f"- Ownership mix: {code_summary['ownership']}",
                ]
            )
            if code_summary["first_party_packages"]:
                lines.append(f"- First-party package prefixes: {code_summary['first_party_packages']}")
            if code_summary["manifest_backed_components"]:
                lines.append(f"- Manifest components backed by decompiled code: {code_summary['manifest_backed_components']}")
        else:
            lines.append("- Decompiled source footprint: unavailable")
        lines.append(f"- Decompilation: {_decompilation_line(overview['decompilation'])}")

        if overview["warnings"]:
            lines.append(f"- Manifest warnings: {overview['warnings']}")

        lines.extend(
            [
                "",
                "## Declared Interaction Points",
            ]
        )

        if not overview["declared_interactions"]:
            lines.append("- No component interaction points recovered from the manifest.")
        else:
            for interaction in overview["declared_interactions"][:12]:
                descriptor = (
                    f"- {interaction['type']} {interaction['component']}"
                    f" exported={interaction['exported']} permission={interaction['permission'] or 'none'}"
                )
                if interaction.get("process"):
                    descriptor += f" process={interaction['process']}"
                lines.append(descriptor)
                if interaction["deep_links"]:
                    lines.append(_deep_links_line(interaction["deep_links"]))

        lines.extend(
            [
                "",
                "## Technical Findings",
            ]
        )
        if not findings_json["findings"]:
            lines.append("- No findings detected in scaffold run.")
        else:
            for finding in sorted(findings_json["findings"], key=_report_order):
                location = finding.get("location", {})
                lines.extend(
                    [
                        f"### {finding['title']}",
                        f"- Location: {location.get('class_name', 'unknown')} "
                        f"({location.get('file_path', 'unknown')}:{location.get('line_start', 0)})",
                        f"- Severity: {finding['severity']}",
                        f"- Confidence: {finding['confidence']}",
                        f"- Priority: {finding.get('exploitability', {}).get('tier', 'P3')}",
                        f"- Exploitability: {finding.get('exploitability', {}).get('score', 0)}",
                        f"- Category: {finding['category']}",
                        f"- Evidence: {finding['evidence']['summary']}",
                        f"- Rationale: {finding.get('exploitability', {}).get('rationale', 'n/a')}",
                        f"- Remediation: {finding.get('remediation', {}).get('summary', 'n/a')}",
                        "",
                    ]
                )

        lines.extend(
            [
                "## Remediation Guidance",
                "- Prioritize high-confidence, high-severity findings.",
                "- Validate manifest/network controls and exported component exposure.",
                "- Require human review before disclosure workflow progression.",
            ]
        )
        return "\n".join(lines) + "\n"

    def _build_overview_markdown(self, apk: dict[str, Any], overview: dict[str, Any]) -> str:
        shown = {**apk, **overview.get("identity_display", {})}
        lines = [
            "# APK Technical Overview",
            "",
            *overview.get("completeness_block", []),
            "## Identity",
            f"- Package: {shown['package_name']}",
            f"- Version: {apk['version_name']} ({apk['version_code']})",
            f"- SDK: minSdk={shown['min_sdk']} targetSdk={shown['target_sdk']}",
            *([overview["signature_line"]] if overview.get("signature_line") else []),
            *([f"- Input: {overview['input_line']}"] if overview.get("input_line") else []),
            "",
            "## Attack Surface Summary",
            f"- Component mix: {overview['component_counts']}",
            f"- Exported components without permission: {len(overview['exported_without_permission'])}",
            f"- Deep link URIs: {overview['deep_link_count']}",
            f"- Content provider authorities: {overview['provider_authority_count']}",
            f"- Custom permissions declared: {overview['custom_permission_count']}",
            f"- Package visibility declarations: {overview['queries_visibility_count']}",
            f"- Cleartext traffic permitted: {overview['cleartext_traffic_permitted']}",
            f"- Network security config: {overview['network_security_config'] or 'none declared'}",
        ]

        if overview["file_provider"]:
            lines.append(f"- FileProvider: {overview['file_provider']}")

        if overview["warnings"]:
            lines.append(f"- Manifest warnings: {overview['warnings']}")

        code_summary = overview["code_summary"]
        lines.extend(["", "## Code Footprint"])
        if code_summary["available"]:
            lines.extend(
                [
                    f"- Decompiled files: {code_summary['total_files']}",
                    f"- Decompiled lines: {code_summary['total_lines']}",
                    f"- Language mix: {code_summary['languages']}",
                    f"- Ownership mix: {code_summary['ownership']}",
                ]
            )
            if code_summary["first_party_packages"]:
                lines.append(f"- First-party package prefixes: {code_summary['first_party_packages']}")
            if code_summary["manifest_backed_components"]:
                lines.append(f"- Manifest components backed by decompiled code: {code_summary['manifest_backed_components']}")
        else:
            lines.append("- Decompiled source footprint unavailable")
        lines.append(f"- Decompilation: {_decompilation_line(overview['decompilation'])}")

        lines.extend(["", "## Declared Interaction Points"])
        if not overview["declared_interactions"]:
            lines.append("- No component interaction points recovered from the manifest.")
        else:
            for interaction in overview["declared_interactions"][:20]:
                lines.append(
                    f"- {interaction['type']} {interaction['component']} exported={interaction['exported']} permission={interaction['permission'] or 'none'}"
                )
                if interaction.get("process"):
                    lines.append(f"  process={interaction['process']}")
                if interaction["deep_links"]:
                    lines.append(_deep_links_line(interaction["deep_links"]))

        if overview["exported_without_permission"]:
            lines.extend(["", "## Priority Review Targets"])
            for component_name in overview["exported_without_permission"][:20]:
                lines.append(f"- Review exported component without permission: {component_name}")

        return "\n".join(lines) + "\n"


def _deep_links_line(uri_patterns: list[str]) -> str:
    # A component can match hundreds of URI combinations; the full list stays in findings.json.
    shown = uri_patterns[:DEEP_LINKS_SHOWN_PER_COMPONENT]
    more = len(uri_patterns) - len(shown)
    return f"  deep_links={shown}" + (f" (+{more} more)" if more else "")


def _input_line(input_summary: dict[str, Any] | None, analyzed_package: str) -> str | None:
    # Only containers need saying: for an APK the SHA-256 above is the input file's.
    xapk = (input_summary or {}).get("xapk")
    if not xapk:
        return None
    kinds = sorted({split["kind"] for split in xapk["splits"]})
    line = (
        f".xapk container sha256 {input_summary['sha256']}; analyzed base APK {xapk['base']['file']} "
        f"sha256 {input_summary['analyzed_apk_sha256']}; {len(xapk['splits'])} config splits not analyzed"
    )
    if kinds:
        line += f" ({', '.join(kinds)})"
    warnings = list(input_summary.get("warnings") or [])
    declared = xapk.get("declared_package_name")
    if declared and declared != analyzed_package:
        warnings.append(f"manifest.json declares package {declared}, the base APK is {analyzed_package}")
    if warnings:
        line += f"; input warnings: {'; '.join(warnings)}"
    return line


def _identity_display(identity: dict[str, Any]) -> dict[str, Any]:
    # Values that are not facts about the APK say so; findings.json keeps its schema's integers and strings.
    sources = identity["field_sources"]
    shown: dict[str, Any] = {}
    if sources["package_name"] == FILE_NAME:
        shown["package_name"] = f"{identity['package_name']} (file name; package unknown)"
    elif sources["package_name"] == UNKNOWN:
        shown["package_name"] = "unknown"
    for field in ("min_sdk", "target_sdk"):
        if sources[field] == UNKNOWN:
            shown[field] = "unknown"
    return shown


def _signature_line(verification: str | None) -> str | None:
    # A verified signature is shown in findings.json; the zero certificate of the other cases is not a real one.
    if verification == "does_not_verify":
        return "- Signature: does not verify (apksigner rejected the APK's signature, or it is unsigned)"
    if verification == "unavailable":
        return "- Signature: unknown (apksigner was not found)"
    if verification == "failed":
        return "- Signature: unknown (apksigner could not run)"
    return None


def _decompilation_summary(decompile_payload: DecompileAnalysisPayload | None) -> dict[str, Any]:
    if not decompile_payload:
        return {"status": "unavailable", "jadx_version": None, "errors_count": 0}
    jadx = decompile_payload.get("tooling", {}).get("jadx", {})
    return {
        "status": decompile_payload.get("status", "unknown"),
        "jadx_version": jadx.get("version"),
        "errors_count": int(jadx.get("errors_count", 0) or 0),
    }


def _decompilation_line(summary: dict[str, Any]) -> str:
    # Findings only cover code jadx managed to decompile, so failures belong next to the footprint.
    line = f"{summary['status']} (jadx {summary['jadx_version'] or 'unknown'})"
    if summary["errors_count"]:
        line += f"; {summary['errors_count']} classes or methods failed to decompile and were not analyzed"
    return line


def _allow_backup(apk_payload: dict[str, Any], attack_surface: dict[str, Any]) -> bool:
    # Badging never shows allowBackup, so the manifest decides; without it, report the platform default (true).
    application = attack_surface.get("application") or {}
    if isinstance(application.get("allow_backup"), bool):
        return application["allow_backup"]
    return True if apk_payload.get("allow_backup") is None else bool(apk_payload["allow_backup"])


# --keep-sources: where Location paths resolve. apk-obfuscan reports its own paths, and manifest findings cite aapt's
# line numbers, which jadx's decoded resources/AndroidManifest.xml does not share.
KEPT_SOURCES_LINE = (
    "decompiled/ next to this report; Location paths of code, rule-engine secret and dataflow findings are relative "
    "to it (apk-obfuscan secret and manifest locations are not)"
)
_SEVERITY_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
DEEP_LINKS_SHOWN_PER_COMPONENT = 10


def _report_order(finding: dict[str, Any]) -> tuple[str, float, int, str]:
    # Highest priority first; finding_id keeps the order deterministic.
    exploitability = finding.get("exploitability", {})
    return (
        str(exploitability.get("tier", "P3")),
        -float(exploitability.get("score", 0.0)),
        _SEVERITY_RANK.get(str(finding.get("severity")), len(_SEVERITY_RANK)),
        str(finding.get("finding_id", "")),
    )
