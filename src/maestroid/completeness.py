"""Whether a run analyzed everything it was asked to, and what is missing when it did not.

One pure function over the skill runs and payloads, so report.md, apk-overview.md, findings.json's
run.failure_reasons and run_manifest.json's completeness all come from the same computation. Reasons are fixed
templates filled with numbers from configuration or counts, never tool output: a workspace path or a tool's
error text would make two runs of one APK differ.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import Any

from maestroid.analysis.app_identity import BADGING, resolve_app_identity, unresolved_fields

CODE_FINDINGS = "code findings"
SECRET_FINDINGS = "secret findings"
DATAFLOW_FINDINGS = "dataflow findings"
MANIFEST_FINDINGS = "manifest findings"

# Decompile payload outcome -> gap code. "executed" and "executed_with_errors" are complete: jadx wrote sources
# and the report states how many classes or methods failed, which happens on nearly every real app.
_DECOMPILE_GAPS = {
    "jadx_missing": "jadx_unavailable",
    "launch_failed": "jadx_launch_failed",
    "failed_exit": "jadx_failed",
    "timed_out": "jadx_timed_out",
    "no_sources": "jadx_no_sources",
    "failed_policy": "jadx_rejected_by_policy",
}
_DECOMPILE_REASONS = {
    "jadx_unavailable": "jadx was not found; nothing was decompiled",
    "jadx_launch_failed": "jadx could not be started; nothing was decompiled",
    "jadx_failed": "jadx failed; {java_files} source files were written",
    "jadx_no_sources": "jadx produced no source files",
    "jadx_rejected_by_policy": "--strict-tools rejected the jadx version; nothing was decompiled",
}

# Report labels for the skill that owns a gap; anything else is labelled with its skill name.
REPORT_LABELS = {
    "apk-unpack": "App identity",
    "manifest-analysis": "Manifest",
    "decompile-analysis": "Decompilation",
    "rule-engine": "Code rules",
    "secrets-scan": "Secrets",
    "dataflow-analysis": "Dataflow",
    "run": "Run",
}
# Gap codes whose label is not their skill's.
_CODE_LABELS = {"signing_unknown": "Signature"}


def assess_completeness(
    skill_runs: Sequence[Mapping[str, Any]],
    payloads: Mapping[str, Any],
    *,
    enable_dataflow: bool,
    enable_obfuscan: bool,
    run_failed: bool = False,
) -> dict[str, Any]:
    """The run_manifest.json `completeness` record. Never raises on partial or missing inputs."""
    statuses = {str(run.get("skill")): str(run.get("status")) for run in skill_runs if isinstance(run, Mapping)}
    gaps: list[dict[str, Any]] = []
    handled = {"apk-unpack", "manifest-analysis", "decompile-analysis", "rule-engine", "secrets-scan", "dataflow-analysis"}

    identity = resolve_app_identity(payloads)
    gaps.extend(_apk_unpack_gaps(statuses, _payload(payloads, "apk-unpack"), identity))
    gaps.extend(_manifest_gaps(statuses, _payload(payloads, "manifest-analysis")))
    decompile_gap = _decompile_gap(statuses, _payload(payloads, "decompile-analysis"), enable_dataflow)
    if decompile_gap:
        gaps.append(decompile_gap)
    cause = "decompile-analysis" if decompile_gap else None
    for skill, affects in (("rule-engine", [CODE_FINDINGS]), ("secrets-scan", [SECRET_FINDINGS])):
        if statuses.get(skill) == "partial":
            gaps.append(_gap(skill, "no_sources", "no decompiled sources to analyze", affects, cause))
        elif skill in statuses and statuses[skill] != "success":
            gaps.append(_gap(skill, "skill_failed", "the analysis failed", affects))
    if enable_obfuscan and "secrets-scan" in statuses:
        obfuscan = _payload(_payload(payloads, "secrets-scan").get("tooling"), "obfuscan")
        if obfuscan.get("status") != "success":
            gaps.append(_gap("secrets-scan", "obfuscan_failed", "apk-obfuscan was requested but did not run successfully", [SECRET_FINDINGS]))

    not_requested = []
    if not enable_dataflow:
        not_requested.append("dataflow-analysis")
    elif statuses.get("dataflow-analysis") == "partial":
        gaps.append(_gap("dataflow-analysis", "no_sources", "no decompiled sources to analyze", [DATAFLOW_FINDINGS], cause))
    elif statuses.get("dataflow-analysis", "missing" if not run_failed else "success") != "success":
        gaps.append(_gap("dataflow-analysis", "dataflow_failed", "dataflow analysis failed", [DATAFLOW_FINDINGS]))

    # Catch-all: a skill without a rule above that did not succeed (a parallel branch, llm-triage, a new skill).
    for skill, status in sorted(statuses.items()):
        if skill in handled or status == "success":
            continue
        code = "skill_partial" if status == "partial" else "skill_failed"
        reason = "the skill returned a partial result" if status == "partial" else "the skill failed"
        gaps.append(_gap(skill, code, reason, []))
    if run_failed:
        gaps.append(_gap("run", "run_failed", "the run stopped before writing findings", []))

    gaps.sort(key=lambda gap: (gap["skill"], gap["code"]))
    record: dict[str, Any] = {"complete": not gaps, "gaps": gaps, "not_requested": sorted(not_requested)}
    sources = identity["field_sources"]
    if "apk-unpack" in statuses and any(source != BADGING for source in sources.values()):
        # Only when something did not come from badging, so a complete run's record stays as it was.
        record["field_sources"] = dict(sorted(sources.items()))
    return record


def gap_strings(completeness: Mapping[str, Any]) -> list[str]:
    """findings.json run.failure_reasons: "<skill>:<code>" per gap, sorted."""
    return sorted(f"{gap['skill']}:{gap['code']}" for gap in completeness.get("gaps", []))


def report_block(completeness: Mapping[str, Any]) -> list[str]:
    """Markdown lines placed after a report's title when the run is incomplete; empty when it is complete."""
    if completeness.get("complete", True):
        return []
    lines = ["> **Incomplete run.** Some analyses did not run fully; missing findings are not evidence of absence."]
    for gap in completeness.get("gaps", []):
        if gap.get("caused_by"):
            # Folded into its cause's line, which already lists what is missing downstream.
            continue
        label = _CODE_LABELS.get(gap["code"]) or REPORT_LABELS.get(gap["skill"], gap["skill"])
        line = f"> - {label}: {gap['reason']}."
        if gap.get("affects"):
            line += f" Missing or incomplete: {', '.join(gap['affects'])}."
        lines.append(line)
    return [*lines, ""]


def stderr_line(completeness: Mapping[str, Any]) -> str | None:
    if completeness.get("complete", True):
        return None
    return f"Warning: incomplete run: {', '.join(gap_strings(completeness))} (see completeness in run_manifest.json)"


def _apk_unpack_gaps(
    statuses: Mapping[str, str], payload: Mapping[str, Any], identity: Mapping[str, Any]
) -> list[dict[str, Any]]:
    if "apk-unpack" not in statuses:
        return []
    gaps = []
    # Per field: a field badging missed is no gap when the binary manifest states it.
    missing = unresolved_fields(identity)
    if missing:
        affects = ["first-party attribution"] if "package_name" in missing else []
        reason = "neither aapt badging nor the binary manifest gave: " + ", ".join(missing)
        gaps.append(_gap("apk-unpack", "app_identity_unknown", reason, affects))
    explained = any(source != BADGING for source in identity["field_sources"].values())
    if statuses["apk-unpack"] != "success" and not explained:
        # A partial or failed apk-unpack is explained by badging falling back; anything else is the catch-all.
        code = "skill_partial" if statuses["apk-unpack"] == "partial" else "skill_failed"
        gaps.append(_gap("apk-unpack", code, "the skill returned a partial result" if code == "skill_partial" else "the skill failed", []))
    verification = payload.get("signature_verification")
    if verification in {"unavailable", "failed"}:
        reason = "apksigner was not found" if verification == "unavailable" else "apksigner could not run"
        gaps.append(_gap("apk-unpack", "signing_unknown", f"{reason}; the signing certificate is unknown", ["signing certificate"]))
    return gaps


def _manifest_gaps(statuses: Mapping[str, str], payload: Mapping[str, Any]) -> list[dict[str, Any]]:
    if "manifest-analysis" not in statuses:
        return []
    affects = [MANIFEST_FINDINGS, "exported components", "deep links"]
    provenance = _payload(payload, "provenance")
    source = provenance.get("source")
    if not source or source == "none":
        return [_gap("manifest-analysis", "manifest_unavailable", "no manifest parser produced output", affects)]
    gaps = []
    if source == "apkanalyzer-manifest-print":
        gaps.append(
            _gap(
                "manifest-analysis",
                "manifest_bound_by_name",
                "only apkanalyzer was available; attributes were bound by name, not resource ID",
                affects,
            )
        )
    resolution = _payload(provenance, "reference_resolution")
    if resolution.get("references_unresolved") and resolution.get("resource_table_loaded") is False:
        gaps.append(
            _gap(
                "manifest-analysis",
                "manifest_references_unresolved",
                "the resource table could not be loaded; {count} manifest references are unresolved".format(
                    count=int(resolution["references_unresolved"])
                ),
                affects,
            )
        )
    if not gaps and statuses["manifest-analysis"] != "success":
        gaps.append(_gap("manifest-analysis", "skill_partial", "the skill returned a partial result", affects))
    return gaps


def _decompile_gap(statuses: Mapping[str, str], payload: Mapping[str, Any], enable_dataflow: bool) -> dict[str, Any] | None:
    if "decompile-analysis" not in statuses:
        return None
    affects = [CODE_FINDINGS, SECRET_FINDINGS] + ([DATAFLOW_FINDINGS] if enable_dataflow else [])
    jadx = _payload(_payload(payload, "tooling"), "jadx")
    java_files = int(jadx.get("java_files") or 0)
    code = _DECOMPILE_GAPS.get(str(payload.get("outcome")))
    if code == "jadx_timed_out":
        seconds = int(jadx.get("timeout_seconds") or 0)
        if java_files:
            reason = f"jadx timed out after {seconds} s; analyses cover only the {java_files} source files written before it stopped"
        else:
            reason = f"jadx timed out after {seconds} s; no source files were written"
        return _gap("decompile-analysis", code, reason, affects)
    if code:
        return _gap("decompile-analysis", code, _DECOMPILE_REASONS[code].format(java_files=java_files), affects)
    if statuses["decompile-analysis"] != "success":
        return _gap("decompile-analysis", "skill_partial", "the skill returned a partial result", affects)
    return None


def _gap(skill: str, code: str, reason: str, affects: list[str], caused_by: str | None = None) -> dict[str, Any]:
    gap: dict[str, Any] = {"skill": skill, "code": code, "reason": reason, "affects": sorted(affects)}
    if caused_by:
        gap["caused_by"] = caused_by
    return gap


def _payload(container: Any, key: str) -> Mapping[str, Any]:
    value = container.get(key) if isinstance(container, Mapping) else None
    return value if isinstance(value, Mapping) else {}
