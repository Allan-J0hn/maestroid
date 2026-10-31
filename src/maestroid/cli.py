from __future__ import annotations

import argparse
import importlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import uuid
from dataclasses import replace
from datetime import datetime, timezone
from importlib.util import find_spec
from pathlib import Path

from maestroid.artifacts import sha256_file, write_json_artifact, write_text_artifact
from maestroid.config import RunConfig
from maestroid.completeness import assess_completeness, stderr_line
from maestroid.input_resolution import (
    EXIT_INCOMPLETE,
    EXIT_INPUT_REJECTED,
    EXIT_OUTPUT_CONFLICT,
    InputRejected,
    resolve_input,
)
from maestroid.kept_sources import (
    KeepSourcesFailed,
    git_ignore_warning,
    keep_decompiled_sources,
    kept_dir,
    kept_dir_exists,
)
from maestroid.models import RunContext
from maestroid.registry import build_skill_registry
from maestroid.skills.decompile_analysis import JADX_DECOMPILE_FLAGS
from maestroid.workflow_engine import WorkflowEngine


REPO_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_WORKFLOW_PATH = REPO_ROOT / "workflows" / "maestroid.workflow.json"
DEFAULT_SCHEMA_PATH = REPO_ROOT / "schemas" / "findings.schema.json"
DEFAULT_POLICY_PATH = REPO_ROOT / "rules" / "exploitability-policy-v1.json"
DEFAULT_POLICY_FINANCE_PATH = REPO_ROOT / "rules" / "exploitability-policy-finance-v1.json"
DEFAULT_POLICY_HEALTHCARE_PATH = REPO_ROOT / "rules" / "exploitability-policy-healthcare-v1.json"
DEFAULT_POLICY_SOCIAL_PATH = REPO_ROOT / "rules" / "exploitability-policy-social-v1.json"


PROFILE_TO_POLICY = {
    "default": DEFAULT_POLICY_PATH,
    "finance": DEFAULT_POLICY_FINANCE_PATH,
    "healthcare": DEFAULT_POLICY_HEALTHCARE_PATH,
    "social": DEFAULT_POLICY_SOCIAL_PATH,
}


def _parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Maestroid deterministic static analysis scaffold")
    parser.add_argument("apk", type=Path, help="Path to APK file")
    parser.add_argument("--output-dir", type=Path, default=Path("./out"), help="Output directory")
    parser.add_argument(
        "--workflow",
        type=Path,
        default=DEFAULT_WORKFLOW_PATH,
        help="Workflow JSON path",
    )
    parser.add_argument(
        "--schema",
        type=Path,
        default=DEFAULT_SCHEMA_PATH,
        help="Findings schema path",
    )
    parser.add_argument(
        "--rule-pack",
        type=Path,
        default=None,
        help="Override the canonical static rule pack JSON path for rule-engine",
    )
    parser.add_argument(
        "--rule-family",
        action="append",
        default=None,
        help="Enable one or more static rule families from rules/families for rule-engine (repeatable)",
    )
    parser.add_argument(
        "--exploitability-policy",
        type=Path,
        default=None,
        help="Exploitability scoring policy JSON path",
    )
    parser.add_argument(
        "--profile",
        choices=sorted(PROFILE_TO_POLICY.keys()),
        default="default",
        help="Exploitability profile shortcut (maps to a policy file)",
    )
    parser.add_argument(
        "--dataflow-source-sink-profile",
        default="android-default",
        help="Versioned dataflow source/sink profile id (default: android-default)",
    )
    parser.add_argument("--enable-dataflow", action="store_true", help="Enable optional dataflow stage")
    parser.add_argument(
        "--enable-obfuscan-secrets",
        action="store_true",
        help="Enable apk-obfuscan assisted secret scanning",
    )
    parser.add_argument(
        "--obfuscan-command",
        nargs="+",
        default=None,
        help="Override apk-obfuscan command tokens (advanced)",
    )
    parser.add_argument("--allow-network", action="store_true", help="Allow outbound network (default false)")
    parser.add_argument(
        "--strict-tools",
        action="store_true",
        help="Fail closed when tool versions violate reproducibility policy (jadx dev builds or a version other than tools/toolchain.lock.json)",
    )
    parser.add_argument(
        "--keep-sources",
        action="store_true",
        help="Keep the decompiled sources and resources in <output-dir>/decompiled/ (large; third-party code)",
    )
    parser.add_argument(
        "--require-complete",
        action="store_true",
        help=f"Exit with code {EXIT_INCOMPLETE} after writing every output when the run is incomplete",
    )
    return parser.parse_args()


def main() -> None:
    args = _parse_args()
    strict_tools = args.strict_tools or os.getenv("MAESTROID_STRICT_TOOLS", "0") == "1"
    policy_path = _resolve_exploitability_policy_path(args.exploitability_policy, args.profile)
    workflow_path = _resolve_cli_path(args.workflow)
    schema_path = _resolve_cli_path(args.schema)
    rule_pack_path = _resolve_cli_path(args.rule_pack) if args.rule_pack is not None else None
    config = RunConfig(
        apk_path=args.apk,
        output_dir=args.output_dir,
        workflow_path=workflow_path,
        schema_path=schema_path,
        rule_pack_path=rule_pack_path,
        static_rule_families=tuple(args.rule_family) if args.rule_family else None,
        exploitability_profile=args.profile,
        dataflow_source_sink_profile=args.dataflow_source_sink_profile,
        exploitability_policy_path=policy_path,
        enable_dataflow=args.enable_dataflow,
        enable_obfuscan_secrets=args.enable_obfuscan_secrets,
        obfuscan_command=tuple(args.obfuscan_command) if args.obfuscan_command else None,
        allow_network=args.allow_network,
        strict_tools=strict_tools,
        keep_sources=args.keep_sources,
    )

    if not config.apk_path.exists():
        raise SystemExit(f"APK not found: {config.apk_path}")
    _check_kept_sources_target(config)
    _warn_on_missing_tool_paths()

    input_sha256 = sha256_file(config.apk_path)
    run_id = f"run-{uuid.uuid4()}"

    with tempfile.TemporaryDirectory(prefix="maestroid-") as workspace:
        apksigner_bin = os.getenv("APKSIGNER_BIN") or shutil.which("apksigner")
        try:
            resolved = resolve_input(config.apk_path, input_sha256, Path(workspace), apksigner_bin)
        except InputRejected as error:
            # Nothing was analyzed: apk_sha256 stays null and the input file's hash is recorded on its own.
            rejected_context = RunContext(
                run_id=run_id,
                apk_sha256="",
                workspace=workspace,
                output_dir=str(config.output_dir),
                allow_network=config.allow_network,
                enable_dataflow=config.enable_dataflow,
                strict_tools=config.strict_tools,
                input_summary={"kind": None, "sha256": input_sha256, "analyzed_apk_sha256": None},
            )
            _write_failed_manifest(config, rejected_context, "failed", None, f"input_rejected: {error}")
            print(f"Input rejected: {error}", file=sys.stderr)
            raise SystemExit(EXIT_INPUT_REJECTED)
        # Every skill receives the APK to analyze: the input itself, or the base APK extracted from an .xapk.
        config = replace(config, apk_path=resolved.analyzed_path)
        apk_sha256 = resolved.summary["analyzed_apk_sha256"]
        context = RunContext(
            run_id=run_id,
            apk_sha256=apk_sha256,
            workspace=workspace,
            output_dir=str(config.output_dir),
            allow_network=config.allow_network,
            enable_dataflow=config.enable_dataflow,
            strict_tools=config.strict_tools,
            exploitability_profile=config.exploitability_profile,
            dataflow_source_sink_profile=config.dataflow_source_sink_profile,
            exploitability_policy_path=str(config.exploitability_policy_path),
            input_summary=resolved.summary,
            keep_sources=config.keep_sources,
            enable_obfuscan_secrets=config.enable_obfuscan_secrets,
        )

        registry = build_skill_registry(config)
        engine = WorkflowEngine(config.workflow_path, registry)
        terminal_state = engine.run(context)

        findings_payload = context.payloads.get("report-generator", {}).get("findings_json")
        if findings_payload is None:
            _write_failed_manifest(config, context, terminal_state, apk_sha256, "Workflow did not produce findings payload")
            raise SystemExit(f"Workflow failed before artifact generation (terminal_state={terminal_state})")

        schema = json.loads(config.schema_path.read_text(encoding="utf-8"))
        _validate_schema(findings_payload, schema)

        decompiled_sources = None
        if config.keep_sources:
            # After the workflow, before any output: skills only read the tree, so it is the tree as analyzed, and a
            # failed copy leaves no findings that point at missing files.
            started = time.monotonic()
            try:
                decompiled_sources = keep_decompiled_sources(Path(workspace), config.output_dir, run_id)
            except KeepSourcesFailed as error:
                _fail_keep_sources(config, context, apk_sha256, error)
            # Wall-clock time goes to stderr only; the manifest stays deterministic.
            print(f"Kept decompiled sources in {time.monotonic() - started:.1f}s", file=sys.stderr)

        findings_artifact = write_json_artifact(config.output_dir, "findings.json", findings_payload)
        _register_persisted_artifact(
            context,
            artifact_ref="artifact:report-generator:findings-json",
            artifact=findings_artifact,
            producer_skill="report-generator",
        )
        report_markdown = context.payloads.get("report-generator", {}).get("report_md", "# Maestroid Report\n")
        report_artifact = write_text_artifact(config.output_dir, "report.md", report_markdown)
        _register_persisted_artifact(
            context,
            artifact_ref="artifact:report-generator:report-md",
            artifact=report_artifact,
            producer_skill="report-generator",
        )
        overview_markdown = context.payloads.get("report-generator", {}).get("overview_md", "# APK Technical Overview\n")
        overview_artifact = write_text_artifact(config.output_dir, "apk-overview.md", overview_markdown)
        _register_persisted_artifact(
            context,
            artifact_ref="artifact:report-generator:overview-md",
            artifact=overview_artifact,
            producer_skill="report-generator",
        )
        artifact_loop = _build_artifact_loop(context, findings_payload)
        # The record report-generator computed and showed in findings.json and both reports.
        completeness = context.payloads["report-generator"]["completeness"]
        _warn_on_declared_package(context.input_summary, findings_payload["apk"]["package_name"])

        run_manifest = {
            "run_id": run_id,
            "terminal_state": terminal_state,
            "apk_sha256": apk_sha256,
            "created_at": datetime.now(timezone.utc).isoformat(),
            "artifacts": {
                "findings": findings_artifact.__dict__,
                "report": report_artifact.__dict__,
                "apk_overview": overview_artifact.__dict__,
            },
            "workspace_ephemeral": True,
            "network_allowed": config.allow_network,
            "strict_tools": config.strict_tools,
            "dataflow_enabled": config.enable_dataflow,
            "exploitability_policy": {
                "profile": config.exploitability_profile,
                "path": str(config.exploitability_policy_path),
            },
            "dataflow_source_sink_profile": config.dataflow_source_sink_profile,
            "input": context.input_summary,
            "tooling": _collect_tooling_snapshot(context),
            "artifact_loop": artifact_loop,
            "completeness": completeness,
        }
        if decompiled_sources is not None:
            run_manifest["decompiled_sources"] = decompiled_sources
        write_json_artifact(config.output_dir, "run_manifest.json", run_manifest)

        print(f"Run completed: {run_id}")
        print(f"Terminal state: {terminal_state}")
        print(f"Findings: {findings_artifact.path}")
        print(f"Report: {report_artifact.path}")
        print(f"APK overview: {overview_artifact.path}")
        if decompiled_sources is not None:
            print(f"Decompiled sources: {kept_dir(config.output_dir)}")
        warning = stderr_line(completeness)
        if warning:
            print(warning, file=sys.stderr)
            if args.require_complete:
                raise SystemExit(EXIT_INCOMPLETE)


# Every *_BIN a skill reads; each skill falls back to PATH when the configured file does not exist.
TOOL_ENV_VARS = ("AAPT_BIN", "AAPT2_BIN", "APKANALYZER_BIN", "APKSIGNER_BIN", "JADX_BIN")


def _warn_on_missing_tool_paths() -> None:
    for name in TOOL_ENV_VARS:
        value = os.getenv(name)
        if value and not Path(value).exists() and shutil.which(value) is None:
            print(f"Warning: {name}={value} does not exist; the tool is looked up on PATH instead.", file=sys.stderr)


def _check_kept_sources_target(config: RunConfig) -> None:
    # Before anything is hashed, extracted or written, so a refused run leaves the output directory as it was.
    if not config.keep_sources:
        if kept_dir_exists(config.output_dir):
            print(
                f"Warning: {kept_dir(config.output_dir)} is from another run and does not match this run's findings or report.",
                file=sys.stderr,
            )
        return
    if kept_dir_exists(config.output_dir):
        print(
            f"Refusing --keep-sources: {kept_dir(config.output_dir)} already exists; "
            "choose another --output-dir or move it away.",
            file=sys.stderr,
        )
        raise SystemExit(EXIT_OUTPUT_CONFLICT)
    warning = git_ignore_warning(config.output_dir, shutil.which("git"))
    if warning:
        print(warning, file=sys.stderr)


def _fail_keep_sources(config: RunConfig, context: RunContext, apk_sha256: str, error: KeepSourcesFailed) -> None:
    # The workflow completed, but the run did not: no outputs, a failed manifest, and the partial copy left in place.
    location = config.output_dir / error.incomplete_path
    incomplete = {"path": error.incomplete_path, "complete": False}
    try:
        _write_failed_manifest(
            config, context, "failed", apk_sha256, f"keep_sources_failed: {error}", decompiled_sources=incomplete
        )
    except OSError as manifest_error:
        print(
            f"Keeping decompiled sources failed ({error}); writing run_manifest.json failed too ({manifest_error}). "
            f"The partial copy, if any, is in {location}.",
            file=sys.stderr,
        )
        raise SystemExit(1)
    print(f"Keeping decompiled sources failed: {error}. The partial copy, if any, is in {location}.", file=sys.stderr)
    raise SystemExit(1)


def _write_failed_manifest(
    config: RunConfig,
    context: RunContext,
    terminal_state: str,
    apk_sha256: str | None,
    failure_reason: str,
    decompiled_sources: dict | None = None,
) -> None:
    failed_manifest = {
        "run_id": context.run_id,
        "terminal_state": terminal_state,
        "apk_sha256": apk_sha256,
        "created_at": datetime.now(timezone.utc).isoformat(),
        "artifacts": {},
        "workspace_ephemeral": True,
        "network_allowed": config.allow_network,
        "strict_tools": config.strict_tools,
        "dataflow_enabled": config.enable_dataflow,
        "exploitability_policy": {
            "profile": config.exploitability_profile,
            "path": str(config.exploitability_policy_path),
        },
        "dataflow_source_sink_profile": config.dataflow_source_sink_profile,
        "input": context.input_summary,
        "tooling": _collect_tooling_snapshot(context),
        "artifact_loop": _build_artifact_loop(context, {"findings": []}),
        "failure_reason": failure_reason,
        "completeness": assess_completeness(
            context.skill_runs,
            context.payloads,
            enable_dataflow=config.enable_dataflow,
            enable_obfuscan=config.enable_obfuscan_secrets,
            run_failed=True,
        ),
    }
    if decompiled_sources is not None:
        failed_manifest["decompiled_sources"] = decompiled_sources
    write_json_artifact(config.output_dir, "run_manifest.json", failed_manifest)


def _warn_on_declared_package(input_summary: dict | None, analyzed_package: str) -> None:
    # manifest.json is a declaration by whoever built the container; the analyzed APK is authoritative.
    xapk = (input_summary or {}).get("xapk")
    declared = xapk.get("declared_package_name") if xapk else None
    if declared and declared != analyzed_package:
        input_summary["warnings"].append(
            f"manifest.json declares package {declared!r}, but the analyzed base APK is {analyzed_package!r}"
        )


def _resolve_exploitability_policy_path(explicit_path: Path | None, profile: str) -> Path:
    if explicit_path is not None:
        return _resolve_cli_path(explicit_path)
    return PROFILE_TO_POLICY.get(profile, PROFILE_TO_POLICY["default"])


def _resolve_cli_path(path: Path) -> Path:
    if path.is_absolute():
        return path

    cwd_candidate = Path.cwd() / path
    if cwd_candidate.exists():
        return cwd_candidate.resolve()

    repo_candidate = REPO_ROOT / path
    if repo_candidate.exists():
        return repo_candidate.resolve()

    return cwd_candidate.resolve()


def _validate_schema(instance: dict, schema: dict) -> None:
    module = find_spec("jsonschema")
    if module is None:
        print("Warning: jsonschema not installed; skipping schema validation")
        return
    jsonschema = importlib.import_module("jsonschema")
    jsonschema.validate(instance=instance, schema=schema)


def _register_persisted_artifact(context: RunContext, artifact_ref: str, artifact, producer_skill: str) -> None:
    context.artifacts[artifact.artifact_id] = artifact
    context.artifact_registry[artifact_ref] = {
        "artifact_id": artifact_ref,
        "producer_skill": producer_skill,
        "persisted": True,
        "kind": "published-output",
        "name": artifact.name,
        "path": artifact.path,
        "digest": artifact.digest,
    }


def _build_artifact_loop(context: RunContext, findings_payload: dict) -> dict:
    registry = {key: dict(value) for key, value in sorted(context.artifact_registry.items())}
    referenced_refs: set[str] = set()
    findings_with_unresolved_refs: list[str] = []
    by_finding: list[dict[str, object]] = []

    for finding in findings_payload.get("findings", []):
        if not isinstance(finding, dict):
            continue
        finding_id = str(finding.get("finding_id", "unknown"))
        evidence = finding.get("evidence", {}) if isinstance(finding.get("evidence", {}), dict) else {}
        provenance = finding.get("provenance", {}) if isinstance(finding.get("provenance", {}), dict) else {}
        finding_refs = set()
        for ref in evidence.get("artifact_refs", []):
            if isinstance(ref, str) and ref:
                finding_refs.add(ref)
        artifact_id = provenance.get("artifact_id")
        if isinstance(artifact_id, str) and artifact_id:
            finding_refs.add(artifact_id)
        for ref in provenance.get("parent_artifacts", []):
            if isinstance(ref, str) and ref:
                finding_refs.add(ref)

        sorted_refs = sorted(finding_refs)
        unresolved = [ref for ref in sorted_refs if ref not in registry]
        referenced_refs.update(sorted_refs)
        if unresolved:
            findings_with_unresolved_refs.append(finding_id)
        by_finding.append(
            {
                "finding_id": finding_id,
                "artifact_refs": sorted_refs,
                "unresolved_artifact_refs": unresolved,
            }
        )

    return {
        "artifact_registry": registry,
        "skill_runs": list(context.skill_runs),
        "evidence_coverage": {
            "referenced_artifact_refs": sorted(referenced_refs),
            "resolved_artifact_refs": sorted(ref for ref in referenced_refs if ref in registry),
            "unresolved_artifact_refs": sorted(ref for ref in referenced_refs if ref not in registry),
            "findings_with_unresolved_artifact_refs": sorted(findings_with_unresolved_refs),
            "by_finding": sorted(by_finding, key=lambda item: str(item["finding_id"])),
        },
    }


def _collect_tooling_snapshot(context: RunContext) -> dict:
    # The binary each skill actually ran, which can differ from the environment when it fell back to PATH.
    apk_tooling = (context.payloads.get("apk-unpack") or {}).get("tooling") or {}
    decompile_tooling = (context.payloads.get("decompile-analysis") or {}).get("tooling") or {}
    used_binaries = {
        name: record.get("binary")
        for name, record in (
            ("aapt", apk_tooling.get("aapt")),
            ("apksigner", apk_tooling.get("apksigner")),
            ("jadx", decompile_tooling.get("jadx")),
        )
        if isinstance(record, dict)
    }
    tool_specs = [
        {
            "name": "aapt",
            "env": "AAPT_BIN",
            "fallbacks": ["aapt", "aapt2"],
            "version_args": ["version"],
            "commands": {
                "badging": ["dump", "badging", "<apk>"],
                "xmltree": ["dump", "xmltree", "<apk>", "AndroidManifest.xml"],
                "resources": ["dump", "--values", "resources", "<apk>"],
            },
        },
        {
            "name": "jadx",
            "env": "JADX_BIN",
            "fallbacks": ["jadx"],
            "version_args": ["--version"],
            "commands": {
                "decompile": [*JADX_DECOMPILE_FLAGS, "-d", "<out_dir>", "<apk>"],
            },
        },
        {
            "name": "apksigner",
            "env": "APKSIGNER_BIN",
            "fallbacks": ["apksigner"],
            "version_args": ["--version"],
            "commands": {
                "verify": ["verify", "--print-certs", "<apk>"],
            },
        },
    ]

    result = {}
    for spec in tool_specs:
        if spec["name"] in used_binaries:
            binary = used_binaries[spec["name"]]
        else:
            binary = os.getenv(spec["env"])
            if not binary:
                for fallback in spec["fallbacks"]:
                    resolved = shutil.which(fallback)
                    if resolved:
                        binary = resolved
                        break

        version = None
        if binary:
            try:
                completed = subprocess.run(
                    [binary, *spec["version_args"]],
                    capture_output=True,
                    text=True,
                    timeout=15,
                    check=False,
                )
                output = (completed.stdout or completed.stderr).strip()
                version = output.splitlines()[0] if output else None
            except (OSError, subprocess.SubprocessError):
                # A configured binary that does not exist or cannot run: the run goes on and records no version.
                version = None

        result[spec["name"]] = {
            "binary": binary,
            "version": version,
            "commands": spec["commands"],
        }

    skill_payload_tooling = {}
    for skill_name, payload in context.payloads.items():
        tooling = payload.get("tooling") if isinstance(payload, dict) else None
        if tooling:
            skill_payload_tooling[skill_name] = tooling

    if skill_payload_tooling:
        result["skill_payloads"] = skill_payload_tooling

    secrets_tooling = skill_payload_tooling.get("secrets-scan", {}) if skill_payload_tooling else {}
    if isinstance(secrets_tooling, dict):
        obfuscan = secrets_tooling.get("obfuscan")
        if isinstance(obfuscan, dict):
            result["obfuscan"] = {
                "integration": obfuscan.get("integration"),
                "status": obfuscan.get("status"),
                "executed": obfuscan.get("executed"),
                "module": obfuscan.get("module"),
                "module_version": obfuscan.get("module_version"),
                "binary": obfuscan.get("binary"),
                "returncode": obfuscan.get("returncode"),
            }
    return result


if __name__ == "__main__":
    main()
