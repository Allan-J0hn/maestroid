from __future__ import annotations

import copy
import importlib.util
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path
from typing import Any

import pytest


REPO_ROOT = Path(__file__).resolve().parents[1]
EXPECTED_PATH = REPO_ROOT / "testdata" / "apps" / "maestroid-testapp.expected.json"
EXPECTED: dict[str, Any] = json.loads(EXPECTED_PATH.read_text(encoding="utf-8"))
APK_PATH = REPO_ROOT / EXPECTED["apk"]["path"]


def _load_module(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Unable to load {path}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


checker = _load_module("check_expected_findings", REPO_ROOT / "scripts" / "check_expected_findings.py")


# Integrity of the committed fixture: these run everywhere, without aapt or jadx.


def test_committed_apk_matches_expectations() -> None:
    assert APK_PATH.stat().st_size == EXPECTED["apk"]["size_bytes"]
    assert checker.sha256_file(APK_PATH) == EXPECTED["apk"]["sha256"]


def test_apk_contains_planted_markers() -> None:
    with zipfile.ZipFile(APK_PATH) as apk:
        names = apk.namelist()
        assert {"AndroidManifest.xml", "classes.dex", "resources.arsc"} <= set(names)
        dex = b"".join(apk.read(name) for name in names if re.fullmatch(r"classes\d*\.dex", name))
        arsc = apk.read("resources.arsc")
    assert [marker for marker in EXPECTED["dex_markers"] if marker.encode("utf-8") not in dex] == []
    assert [marker for marker in EXPECTED["arsc_markers"] if marker.encode("utf-8") not in arsc] == []


def test_no_jadx_map_next_to_the_apk() -> None:
    # jadx reads <apk>.jobf when present, which would change the decompiled names it reports.
    assert sorted(APK_PATH.parent.glob("*.jobf")) == []


def test_app_source_matches_expectations() -> None:
    actual = checker.source_tree_sha256(REPO_ROOT / EXPECTED["build"]["source_dir"])
    assert actual == EXPECTED["source_tree_sha256"], (
        "The test app source changed: rebuild with scripts/build_test_app.sh, rescan, and update the APK and "
        "testdata/apps/maestroid-testapp.expected.json together"
    )


def test_expectations_follow_the_rule_pack() -> None:
    pack = json.loads((REPO_ROOT / "rules" / "rule-pack-v1.json").read_text(encoding="utf-8"))
    rules = {rule["rule_id"]: rule for rule in pack["rules"]}
    known = set(rules) | {"MST-SECRET-001", "MST-SECRET-002", "MST-SECRET-003", checker.DATAFLOW_RULE}
    entries = EXPECTED["findings"] + EXPECTED["negative_controls"] + EXPECTED["known_gaps"]
    assert sorted({entry["rule_id"] for entry in entries} - known) == []

    classes = rules["MST-EXPORT-001"]["exposure_policy"]["classes"]
    for entry in EXPECTED["findings"]:
        if entry["rule_id"] == "MST-EXPORT-001":
            policy = classes[entry["exposure_class"]]
            assert (entry["severity"], entry["title"]) == (policy["severity"], policy["title"]), entry["component"]


def test_expected_negative_and_gap_entries_do_not_overlap() -> None:
    def keys(entries: list[dict[str, Any]]) -> set[tuple[str, str]]:
        return {checker.expected_key(entry) for entry in entries if "component" in entry or "class_name" in entry}

    expected = keys(EXPECTED["findings"])
    assert expected & keys(EXPECTED["negative_controls"]) == set()
    # A gap may share a class with an expected finding only when a marker tells them apart.
    unmarked_gaps = [gap for gap in EXPECTED["known_gaps"] if "marker" not in gap and "source" not in gap]
    assert expected & keys(unmarked_gaps) == set()


def test_summary_without_dataflow_matches_expected_findings() -> None:
    counts = {severity: 0 for severity in ("critical", "high", "medium", "low", "info")}
    for entry in EXPECTED["findings"] + EXPECTED["third_party_findings"]:
        counts[entry["severity"]] += entry["count"]
    summary = EXPECTED["summary"]["without_dataflow"]
    assert summary == {"total_findings": sum(counts.values()), "by_severity": counts}


# Checker behavior on scans assembled from the expectations (maestroid output shapes, not tool output).


def _finding(rule_id: str, name: str, *, severity: str, title: str, confidence: float = 0.8, snippet: str = "",
             manifest: bool = False, source: str | None = None, sink: str | None = None) -> dict[str, Any]:
    evidence: dict[str, Any] = {"code_snippet": snippet}
    if source is not None:
        evidence.update({"source": source, "sink": sink})
    file_path = "AndroidManifest.xml" if manifest else "sources/" + name.replace(".", "/") + ".java"
    return {
        "detector": {"rule_id": rule_id},
        "severity": severity,
        "title": title,
        "confidence": confidence,
        "location": {"file_path": file_path, "class_name": name},
        "component": {"name": name},
        "evidence": evidence,
    }


def _flow(class_name: str, source: str = "intent", sink: str = "logs") -> dict[str, Any]:
    return _finding(checker.DATAFLOW_RULE, class_name, severity="high", title=f"Potential {source} to {sink} data flow",
                    source=source, sink=sink)


def _scan() -> tuple[dict[str, Any], dict[str, Any]]:
    findings = []
    for entry in EXPECTED["findings"] + EXPECTED["third_party_findings"]:
        for _ in range(entry["count"]):
            findings.append(
                _finding(
                    entry["rule_id"],
                    entry.get("component") or entry["class_name"],
                    severity=entry["severity"],
                    title=entry["title"],
                    confidence=entry.get("confidence", 0.8),
                    snippet=entry.get("marker", ""),
                    manifest="component" in entry,
                )
            )
    for flow in EXPECTED["dataflow"]["expected_flows"]:
        findings.append(_flow(flow["class_name"], flow["source"], flow["sink"]))

    apk = EXPECTED["apk"]
    facts = EXPECTED["manifest_facts"]
    findings_doc = {
        "apk": {
            **{key: value for key, value in apk.items() if key not in {"path", "size_bytes", "signing"}},
            "signing": {"cert_sha256": apk["signing"]["cert_sha256"], "cert_subject": apk["signing"]["cert_subject"]},
        },
        "attack_surface": {
            "provenance": {"source": "aapt-xmltree", "reference_resolution": facts["reference_resolution"]},
            "warnings": [],
            "cleartext_traffic_permitted": facts["cleartext_traffic_permitted"],
            "application": dict(facts["application"]),
            "component_details": [
                {
                    "class_name": name,
                    "component_type": fact["type"],
                    "exported": fact["exported"],
                    "exported_reason": fact["exported_reason"],
                    "enabled": fact["enabled"],
                    "permission": fact["permission"],
                }
                for name, fact in facts["components"].items()
            ],
        },
        "findings": findings,
        "summary": {"total_findings": len(findings)},
    }
    decompile = EXPECTED["run"]["decompile"]
    skill_runs = []
    for skill, want in EXPECTED["run"]["skill_runs"].items():
        signature = want.get("command_signature")
        skill_runs.append(
            {"skill": skill, "status": want["status"], "meta": {"command_signature": signature[0] if isinstance(signature, list) else signature}}
        )
    manifest = {
        "apk_sha256": apk["sha256"],
        "strict_tools": True,
        "dataflow_enabled": True,
        "terminal_state": EXPECTED["run"]["terminal_state"],
        "exploitability_policy": {"profile": EXPECTED["scan"]["exploitability_profile"]},
        "dataflow_source_sink_profile": EXPECTED["scan"]["dataflow_profile"],
        "artifact_loop": {"skill_runs": skill_runs},
        "tooling": {
            "jadx": {
                "version": EXPECTED["scan"]["jadx_version"],
                "commands": {"decompile": [*decompile["jadx_flags"], "-d", "<out_dir>", "<apk>"]},
            },
            "skill_payloads": {
                "apk-unpack": {"aapt": {"binary": "/sdk/build-tools/aapt"}},
                "decompile-analysis": {
                    "jadx": {
                        "command": ["/usr/local/bin/jadx", *decompile["jadx_flags"], "-d", "/tmp/w/decompiled", "/tmp/app.apk"],
                        "exit_code": decompile["exit_code"],
                        "java_files": decompile["java_files"],
                        "load_errors_count": decompile["load_errors_count"],
                        "errors_count": 6,
                        "failed_nodes": list(decompile["failed_nodes"]),
                    }
                },
            },
        },
    }
    return findings_doc, manifest


def _check(findings_doc: dict[str, Any], manifest: dict[str, Any], apk: Path = APK_PATH) -> tuple[list[str], list[str]]:
    return checker.check(EXPECTED, findings_doc, manifest, apk)


def _add(findings_doc: dict[str, Any], finding: dict[str, Any]) -> None:
    findings_doc["findings"].append(finding)
    findings_doc["summary"]["total_findings"] += 1


def test_checker_passes_on_the_expected_scan() -> None:
    assert _check(*_scan()) == ([], [])


def test_checker_matches_class_names_with_or_without_sources_prefix() -> None:
    findings_doc, manifest = _scan()
    for finding in findings_doc["findings"]:
        if finding["location"]["file_path"] != "AndroidManifest.xml":
            finding["location"]["class_name"] = "sources." + finding["location"]["class_name"]
    assert _check(findings_doc, manifest) == ([], [])


def test_checker_fails_on_a_missing_finding() -> None:
    findings_doc, manifest = _scan()
    findings_doc["findings"] = [item for item in findings_doc["findings"] if item["detector"]["rule_id"] != "MST-CRYPTO-001"]
    findings_doc["summary"]["total_findings"] -= 1
    errors, _ = _check(findings_doc, manifest)
    assert errors == ["missing finding: MST-CRYPTO-001 com.maestroid.testapp.WeakCryptoSamples (expected 1, found 0)"]


def test_checker_fails_on_an_unexpected_finding_of_any_severity() -> None:
    findings_doc, manifest = _scan()
    _add(findings_doc, _finding("MST-LOG-001", "kotlin.io.ConsoleKt", severity="info", title="Potential sensitive logging"))
    errors, _ = _check(findings_doc, manifest)
    assert errors == ["unexpected finding: MST-LOG-001 kotlin.io.ConsoleKt (expected 0, found 1)"]


def test_checker_fails_on_a_wrong_severity_or_marker() -> None:
    findings_doc, manifest = _scan()
    log_finding = next(item for item in findings_doc["findings"] if item["detector"]["rule_id"] == "MST-LOG-001")
    log_finding["severity"] = "low"
    assert _check(findings_doc, manifest)[0] == [
        "finding MST-LOG-001 com.maestroid.testapp.TokenLogger: severity 'low', expected 'medium'"
    ]
    log_finding["severity"] = "medium"
    log_finding["evidence"]["code_snippet"] = "android.util.Log.d(TAG, message);"
    assert _check(findings_doc, manifest)[0] == [
        "finding MST-LOG-001 com.maestroid.testapp.TokenLogger: snippet lacks '\"session token=\"'"
    ]


def test_checker_matches_markers_one_to_one_within_a_class() -> None:
    # WeakCryptoSamples has two MST-CRYPTO-002 findings (explicit AES/ECB and bare "AES"); each needs its own marker.
    findings_doc, manifest = _scan()
    crypto = [item for item in findings_doc["findings"] if item["detector"]["rule_id"] == "MST-CRYPTO-002"]
    assert len(crypto) == 2
    crypto.reverse()
    findings_doc["findings"] = [item for item in findings_doc["findings"] if item["detector"]["rule_id"] != "MST-CRYPTO-002"] + crypto
    assert _check(findings_doc, manifest) == ([], [])
    crypto[0]["evidence"]["code_snippet"] = crypto[1]["evidence"]["code_snippet"]
    errors, _ = _check(findings_doc, manifest)
    assert len(errors) == 1 and errors[0].startswith("finding MST-CRYPTO-002 com.maestroid.testapp.WeakCryptoSamples: snippet lacks")


def test_checker_fails_on_a_negative_control_hit() -> None:
    findings_doc, manifest = _scan()
    _add(findings_doc, _finding("MST-EXPORT-001", "com.maestroid.testapp.InternalActivity", severity="low",
                                title="Exported activity without permission", manifest=True))
    errors, _ = _check(findings_doc, manifest)
    assert "negative control hit: MST-EXPORT-001 com.maestroid.testapp.InternalActivity " \
           "(android:exported=\"false\" overrides its intent filter)" in errors


def test_checker_treats_a_rule_only_negative_control_as_anywhere() -> None:
    findings_doc, manifest = _scan()
    _add(findings_doc, _finding("MST-SECRET-002", "kotlin.text.StringsKt", severity="high", title="Potential AWS access key"))
    errors, _ = _check(findings_doc, manifest)
    assert any(error.startswith("negative control hit: MST-SECRET-002 any location") for error in errors)


def test_checker_fails_when_a_known_gap_is_detected() -> None:
    findings_doc, manifest = _scan()
    _add(findings_doc, _finding("MST-SECRET-001", "resources/res/values/strings.xml", severity="high",
                                title="Potential hardcoded credential",
                                snippet='<string name="fixture_api_key">MAESTROID-FAKE-RESOURCE-KEY-0000</string>'))
    errors, _ = _check(findings_doc, manifest)
    assert "known gap now detected, update expectations: secret-001-string-resource (MST-SECRET-001)" in errors


def test_checker_fails_on_an_extra_first_party_flow_and_warns_on_a_third_party_flow() -> None:
    findings_doc, manifest = _scan()
    _add(findings_doc, _flow("org.maestroidfixture.shared.SharedIntentLogger"))
    errors, _ = _check(findings_doc, manifest)
    assert errors == [
        "unexpected first-party flow: intent -> logs in org.maestroidfixture.shared.SharedIntentLogger (1 more than expected)",
    ]

    findings_doc, manifest = _scan()
    _add(findings_doc, _flow("kotlin.io.ConsoleKt", source="user_input"))
    errors, warnings = _check(findings_doc, manifest)
    assert errors == []
    assert warnings == ["unexpected third-party flow: user_input -> logs in kotlin.io.ConsoleKt (1 more than expected)"]


def test_checker_fails_on_a_missing_flow() -> None:
    findings_doc, manifest = _scan()
    missing = "com.maestroid.testapp.ShareTargetActivity"
    findings_doc["findings"] = [
        item for item in findings_doc["findings"]
        if not (item["detector"]["rule_id"] == checker.DATAFLOW_RULE and item["location"]["class_name"] == missing)
    ]
    findings_doc["summary"]["total_findings"] -= 1
    errors, _ = _check(findings_doc, manifest)
    assert errors == ["missing flow: intent -> logs in com.maestroid.testapp.ShareTargetActivity (expected 1, found 0)"]


def _with_known_issue(**issue: Any) -> dict[str, Any]:
    # The committed expectations list no pipeline issue today; the mechanism stays for the next one.
    expected = copy.deepcopy(EXPECTED)
    expected["pipeline_known_issues"] = [issue]
    return expected


def test_checker_applies_a_known_issue_by_badging_tool() -> None:
    expected = _with_known_issue(
        id="min-sdk-issue", field="apk.min_sdk", condition={"badging_tool": "aapt2"}, observed=0, correct=24
    )
    findings_doc, manifest = _scan()
    manifest["tooling"]["skill_payloads"]["apk-unpack"]["aapt"]["binary"] = "/sdk/build-tools/aapt2"
    assert checker.check(expected, findings_doc, manifest, APK_PATH)[0] == [
        "pipeline known issue fixed, update expectations: min-sdk-issue (apk.min_sdk is now 24)"
    ]
    findings_doc["apk"]["min_sdk"] = 0
    assert checker.check(expected, findings_doc, manifest, APK_PATH) == ([], [])
    manifest["tooling"]["skill_payloads"]["apk-unpack"]["aapt"]["binary"] = "/sdk/build-tools/aapt"
    assert checker.check(expected, findings_doc, manifest, APK_PATH)[0] == ["apk: min_sdk 0, expected 24"]


def test_checker_reports_a_fixed_pipeline_issue() -> None:
    expected = _with_known_issue(id="backup-issue", field="apk.allow_backup", observed=False, correct=True)
    findings_doc, manifest = _scan()
    assert checker.check(expected, findings_doc, manifest, APK_PATH)[0] == [
        "pipeline known issue fixed, update expectations: backup-issue (apk.allow_backup is now True)"
    ]
    findings_doc["apk"]["allow_backup"] = False
    assert checker.check(expected, findings_doc, manifest, APK_PATH) == ([], [])


def test_checker_fails_on_other_jadx_flags() -> None:
    findings_doc, manifest = _scan()
    jadx = manifest["tooling"]["skill_payloads"]["decompile-analysis"]["jadx"]
    jadx["command"] = [item for item in jadx["command"] if item not in {"--deobf-cfg-file-mode", "overwrite"}]
    errors, _ = _check(findings_doc, manifest)
    assert errors == [
        "decompile: executed jadx flags ['--show-bad-code', '--no-imports', '--deobf', '--deobf-cfg-file', "
        "'<workspace>/jadx.jobf', '--log-level', 'error'], expected ['--show-bad-code', '--no-imports', '--deobf', "
        "'--deobf-cfg-file', '<workspace>/jadx.jobf', '--deobf-cfg-file-mode', 'overwrite', '--log-level', 'error']"
    ]


def test_checker_fails_on_first_party_decompile_failures_and_warns_on_others() -> None:
    findings_doc, manifest = _scan()
    jadx = manifest["tooling"]["skill_payloads"]["decompile-analysis"]["jadx"]
    jadx["failed_nodes"].append("Method: kotlin.text.StringsKt.split(java.lang.String):java.util.List")
    assert _check(findings_doc, manifest) == (
        [], ["decompile: unexpected failed node: Method: kotlin.text.StringsKt.split(java.lang.String):java.util.List"]
    )
    jadx["failed_nodes"].append("Class: com.maestroid.testapp.WeakCryptoSamples")
    errors, _ = _check(findings_doc, manifest)
    assert errors == ["decompile: first-party node failed to decompile: Class: com.maestroid.testapp.WeakCryptoSamples"]


@pytest.mark.parametrize(
    ("change", "reason"),
    [
        (lambda doc, manifest: manifest.update(apk_sha256="0" * 64), "not of the expected APK"),
        (lambda doc, manifest: manifest.update(strict_tools=False), "--strict-tools"),
        (lambda doc, manifest: manifest.update(dataflow_enabled=False), "--enable-dataflow"),
        (lambda doc, manifest: manifest["artifact_loop"]["skill_runs"].pop(5), "dataflow-analysis"),
        (lambda doc, manifest: manifest["exploitability_policy"].update(profile="aggressive"), "exploitability profile"),
        (lambda doc, manifest: manifest["tooling"]["jadx"].update(version="1.5.0"), "jadx 1.5.6"),
    ],
)
def test_checker_refuses_scans_that_do_not_meet_the_preconditions(change, reason: str) -> None:
    findings_doc, manifest = _scan()
    assert manifest["artifact_loop"]["skill_runs"][5]["skill"] == "dataflow-analysis"
    change(findings_doc, manifest)
    with pytest.raises(checker.Refused, match=re.escape(reason)):
        _check(findings_doc, manifest)


def _xapk_input(sha256: str) -> dict[str, Any]:
    splits = [{**split, "signed_by_base_certificate": True} for split in EXPECTED["xapk"]["splits"]]
    return {"kind": "xapk", "sha256": sha256, "analyzed_apk_sha256": EXPECTED["apk"]["sha256"],
            "xapk": {"base": {"file": EXPECTED["xapk"]["base_file"]}, "splits": splits}}


def test_checker_accepts_a_scan_of_the_xapk_and_binds_the_container() -> None:
    findings_doc, manifest = _scan()
    manifest["input"] = _xapk_input(EXPECTED["xapk"]["sha256"])
    assert _check(findings_doc, manifest) == ([], [])
    manifest["input"]["xapk"]["splits"][0]["signed_by_base_certificate"] = False
    assert _check(findings_doc, manifest)[0] == ["xapk: split 'config.fr' is not signed with the base certificate"]
    manifest["input"] = _xapk_input("0" * 64)
    with pytest.raises(checker.Refused, match="not of the expected .xapk"):
        _check(findings_doc, manifest)


def test_checker_refuses_another_apk(tmp_path: Path) -> None:
    other = tmp_path / "other.apk"
    other.write_bytes(b"not the fixture")
    with pytest.raises(checker.Refused, match="does not match the expectations"):
        _check(*_scan(), apk=other)


def _write_output(output_dir: Path, findings_doc: dict[str, Any], manifest: dict[str, Any]) -> None:
    # Like the CLI: the three outputs first, then run_manifest.json with each file's name and digest.
    files = {"findings": ("findings.json", json.dumps(findings_doc)), "report": ("report.md", "# Report\n"),
             "apk_overview": ("apk-overview.md", "# APK Technical Overview\n")}
    manifest["artifacts"] = {}
    for key, (name, content) in files.items():
        (output_dir / name).write_text(content, encoding="utf-8")
        manifest["artifacts"][key] = {"name": name, "digest": checker.sha256_file(output_dir / name)}
    (output_dir / "run_manifest.json").write_text(json.dumps(manifest), encoding="utf-8")


def test_checker_exit_codes(tmp_path: Path) -> None:
    findings_doc, manifest = _scan()

    def run() -> int:
        _write_output(tmp_path, findings_doc, manifest)
        return checker.main(["--expected", str(EXPECTED_PATH), "--output-dir", str(tmp_path)])

    assert run() == 0
    findings_doc["findings"].pop(0)
    assert run() == 1
    manifest["strict_tools"] = False
    assert run() == 2
    assert checker.main(["--expected", str(EXPECTED_PATH), "--output-dir", str(tmp_path / "missing")]) == 2


def test_checker_refuses_files_that_run_manifest_did_not_record(tmp_path: Path) -> None:
    findings_doc, manifest = _scan()
    _write_output(tmp_path, findings_doc, manifest)
    # A findings.json from another run, or edited after the scan.
    (tmp_path / "findings.json").write_text(json.dumps(findings_doc, indent=2), encoding="utf-8")
    with pytest.raises(checker.Refused, match="findings.json does not match the digest"):
        checker.check_artifact_digests(json.loads((tmp_path / "run_manifest.json").read_text()), tmp_path)
    assert checker.main(["--expected", str(EXPECTED_PATH), "--output-dir", str(tmp_path)]) == 2


# Live scan: needs aapt or aapt2, apksigner and the locked jadx; skipped otherwise (CI Tests has none of them).


def _resolve(env_name: str, names: list[str]) -> str | None:
    # Same lookup order as the pipeline: the configured path or command first, then PATH.
    configured = os.getenv(env_name)
    if configured:
        if Path(configured).exists():
            return configured
        found = shutil.which(configured)
        if found:
            return found
    for name in names:
        found = shutil.which(name)
        if found:
            return found
    return None


@pytest.fixture(scope="module")
def scan_tools() -> dict[str, str]:
    tools = {
        "AAPT_BIN": _resolve("AAPT_BIN", ["aapt"]) or _resolve("AAPT2_BIN", ["aapt2"]),
        "APKSIGNER_BIN": _resolve("APKSIGNER_BIN", ["apksigner"]),
        "JADX_BIN": _resolve("JADX_BIN", ["jadx"]),
    }
    missing = sorted(name for name, value in tools.items() if value is None)
    if missing:
        pytest.skip(f"live scan needs {', '.join(missing)} (set them or put the tools on PATH)")
    lock = json.loads((REPO_ROOT / "tools" / "toolchain.lock.json").read_text(encoding="utf-8"))
    version = subprocess.run([tools["JADX_BIN"], "--version"], capture_output=True, text=True, check=False).stdout.strip()
    if not re.match(lock["tools"]["jadx"]["version_regex"], version):
        pytest.skip(f"live scan needs the locked jadx version, found {version!r}")
    return {name: str(value) for name, value in tools.items()}


def _comparable(payload: Any, determinism) -> str:
    # A scan's workspace sits under the temp directory, which is not always /tmp.
    text = json.dumps(determinism._canonicalize_payload(payload), sort_keys=True)
    return re.sub(re.escape(tempfile.gettempdir()) + r"/maestroid-[^/\s\"]+", "<workspace>", text)


def test_live_scan_matches_expectations_and_replays(scan_tools: dict[str, str], tmp_path: Path) -> None:
    apk_copy = tmp_path / "input" / APK_PATH.name
    apk_copy.parent.mkdir()
    shutil.copyfile(APK_PATH, apk_copy)
    env = {key: value for key, value in os.environ.items() if key not in {"AAPT2_BIN", "APKANALYZER_BIN"}}
    env.update(scan_tools, PYTHONPATH=str(REPO_ROOT / "src"), MAESTROID_STRICT_TOOLS="1")

    outputs = []
    for name in ("run1", "run2"):
        output_dir = tmp_path / name
        completed = subprocess.run(
            [sys.executable, "-m", "maestroid.cli", str(apk_copy), "--strict-tools", "--enable-dataflow",
             "--output-dir", str(output_dir)],
            cwd=REPO_ROOT, env=env, capture_output=True, text=True, check=False,
        )
        assert completed.returncode == 0, f"STDOUT:\n{completed.stdout}\nSTDERR:\n{completed.stderr}"
        outputs.append(output_dir)
    assert sorted(path.name for path in apk_copy.parent.iterdir()) == [APK_PATH.name]

    manifests = [json.loads((output / "run_manifest.json").read_text(encoding="utf-8")) for output in outputs]
    assert manifests[0]["exploitability_policy"]["path"].startswith(str(REPO_ROOT)), "scan ran another checkout's code"

    check = subprocess.run(
        [sys.executable, str(REPO_ROOT / "scripts" / "check_expected_findings.py"), "--output-dir", str(outputs[0]),
         "--apk", str(apk_copy)],
        capture_output=True, text=True, check=False,
    )
    assert check.returncode == 0, check.stdout

    # jadx's error count varies between runs on kotlin-stdlib (6 or 7 with the same failed nodes); everything else
    # in the canonical outputs must replay. report.md and apk-overview.md carry jadx's line count and are not compared.
    determinism = _load_module("determinism_rules", REPO_ROOT / "tests" / "test_determinism.py")
    for manifest in manifests:
        manifest["tooling"]["skill_payloads"]["decompile-analysis"]["jadx"].pop("errors_count")
    findings = [json.loads((output / "findings.json").read_text(encoding="utf-8")) for output in outputs]
    assert _comparable(findings[0], determinism) == _comparable(findings[1], determinism)
    assert _comparable(manifests[0], determinism) == _comparable(manifests[1], determinism)
