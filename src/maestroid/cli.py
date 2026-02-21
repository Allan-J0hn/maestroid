from __future__ import annotations

import argparse
import importlib
import json
import os
import shutil
import subprocess
import tempfile
import uuid
from datetime import datetime, timezone
from importlib.util import find_spec
from pathlib import Path

from maestroid.artifacts import sha256_file, write_json_artifact, write_text_artifact
from maestroid.config import RunConfig
from maestroid.models import RunContext
from maestroid.registry import build_skill_registry
from maestroid.workflow_engine import WorkflowEngine


PROFILE_TO_POLICY = {
    "default": Path("rules/exploitability-policy-v1.json"),
    "finance": Path("rules/exploitability-policy-finance-v1.json"),
    "healthcare": Path("rules/exploitability-policy-healthcare-v1.json"),
    "social": Path("rules/exploitability-policy-social-v1.json"),
}


def _parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Maestroid deterministic static analysis scaffold")
    parser.add_argument("apk", type=Path, help="Path to APK file")
    parser.add_argument("--output-dir", type=Path, default=Path("./out"), help="Output directory")
    parser.add_argument(
        "--workflow",
        type=Path,
        default=Path("workflows/maestroid.workflow.json"),
        help="Workflow JSON path",
    )
    parser.add_argument(
        "--schema",
        type=Path,
        default=Path("schemas/findings.schema.json"),
        help="Findings schema path",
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
        help="Fail closed when tool versions violate reproducibility policy (e.g., jadx dev builds)",
    )
    return parser.parse_args()


def main() -> None:
    args = _parse_args()
    strict_tools = args.strict_tools or os.getenv("MAESTROID_STRICT_TOOLS", "0") == "1"
    policy_path = _resolve_exploitability_policy_path(args.exploitability_policy, args.profile)
    config = RunConfig(
        apk_path=args.apk,
        output_dir=args.output_dir,
        workflow_path=args.workflow,
        schema_path=args.schema,
        exploitability_profile=args.profile,
        exploitability_policy_path=policy_path,
        enable_dataflow=args.enable_dataflow,
        enable_obfuscan_secrets=args.enable_obfuscan_secrets,
        obfuscan_command=tuple(args.obfuscan_command) if args.obfuscan_command else None,
        allow_network=args.allow_network,
        strict_tools=strict_tools,
    )

    if not config.apk_path.exists():
        raise SystemExit(f"APK not found: {config.apk_path}")

    apk_sha256 = sha256_file(config.apk_path)
    run_id = f"run-{uuid.uuid4()}"

    with tempfile.TemporaryDirectory(prefix="maestroid-") as workspace:
        context = RunContext(
            run_id=run_id,
            apk_sha256=apk_sha256,
            workspace=workspace,
            output_dir=str(config.output_dir),
            allow_network=config.allow_network,
            enable_dataflow=config.enable_dataflow,
            strict_tools=config.strict_tools,
            exploitability_profile=config.exploitability_profile,
            exploitability_policy_path=str(config.exploitability_policy_path),
        )

        registry = build_skill_registry(config)
        engine = WorkflowEngine(config.workflow_path, registry)
        terminal_state = engine.run(context)

        findings_payload = context.payloads.get("report-generator", {}).get("findings_json")
        if findings_payload is None:
            failed_manifest = {
                "run_id": run_id,
                "terminal_state": terminal_state,
                "apk_sha256": apk_sha256,
                "created_at": datetime.now(timezone.utc).isoformat(),
                "artifacts": {},
                "workspace_ephemeral": True,
                "network_allowed": config.allow_network,
                "strict_tools": config.strict_tools,
                "exploitability_policy": {
                    "profile": config.exploitability_profile,
                    "path": str(config.exploitability_policy_path),
                },
                "tooling": _collect_tooling_snapshot(context),
                "failure_reason": "Workflow did not produce findings payload",
            }
            write_json_artifact(config.output_dir, "run_manifest.json", failed_manifest)
            raise SystemExit(f"Workflow failed before artifact generation (terminal_state={terminal_state})")

        schema = json.loads(config.schema_path.read_text(encoding="utf-8"))
        _validate_schema(findings_payload, schema)

        findings_artifact = write_json_artifact(config.output_dir, "findings.json", findings_payload)
        report_markdown = context.payloads.get("report-generator", {}).get("report_md", "# Maestroid Report\n")
        report_artifact = write_text_artifact(config.output_dir, "report.md", report_markdown)

        run_manifest = {
            "run_id": run_id,
            "terminal_state": terminal_state,
            "apk_sha256": apk_sha256,
            "created_at": datetime.now(timezone.utc).isoformat(),
            "artifacts": {
                "findings": findings_artifact.__dict__,
                "report": report_artifact.__dict__,
            },
            "workspace_ephemeral": True,
            "network_allowed": config.allow_network,
            "strict_tools": config.strict_tools,
            "exploitability_policy": {
                "profile": config.exploitability_profile,
                "path": str(config.exploitability_policy_path),
            },
            "tooling": _collect_tooling_snapshot(context),
        }
        write_json_artifact(config.output_dir, "run_manifest.json", run_manifest)

        print(f"Run completed: {run_id}")
        print(f"Terminal state: {terminal_state}")
        print(f"Findings: {findings_artifact.path}")
        print(f"Report: {report_artifact.path}")


def _resolve_exploitability_policy_path(explicit_path: Path | None, profile: str) -> Path:
    if explicit_path is not None:
        return explicit_path
    return PROFILE_TO_POLICY.get(profile, PROFILE_TO_POLICY["default"])


def _validate_schema(instance: dict, schema: dict) -> None:
    module = find_spec("jsonschema")
    if module is None:
        print("Warning: jsonschema not installed; skipping schema validation")
        return
    jsonschema = importlib.import_module("jsonschema")
    jsonschema.validate(instance=instance, schema=schema)


def _collect_tooling_snapshot(context: RunContext) -> dict:
    tool_specs = [
        {
            "name": "aapt",
            "env": "AAPT_BIN",
            "fallbacks": ["aapt", "aapt2"],
            "version_args": ["version"],
            "commands": {
                "badging": ["dump", "badging", "<apk>"],
                "xmltree": ["dump", "xmltree", "<apk>", "AndroidManifest.xml"],
            },
        },
        {
            "name": "jadx",
            "env": "JADX_BIN",
            "fallbacks": ["jadx"],
            "version_args": ["--version"],
            "commands": {
                "decompile": ["--show-bad-code", "--no-imports", "--deobf", "-d", "<out_dir>", "<apk>"],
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
            except subprocess.SubprocessError:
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
