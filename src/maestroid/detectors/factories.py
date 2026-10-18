from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any, cast

from maestroid.detectors.base import DetectorFamily
from maestroid.detectors.manifest import ManifestRule, RulePackManifestDetector, parse_exposure_policy
from maestroid.detectors.patterns.android_api import AndroidApiPatternDetector
from maestroid.detectors.patterns import CodePatternRule, RulePackCodeDetector
from maestroid.detectors.registry import DetectorRegistry
from maestroid.detectors.secrets import SecretRule, SecretsRegexDetector


def load_static_rule_family_matrix(matrix_path: Path | None = None) -> dict[str, Any]:
    resolved_path = matrix_path or (_repo_root() / "rules" / "static-rule-families-v1.json")
    matrix = json.loads(resolved_path.read_text(encoding="utf-8"))
    families = matrix.get("families", [])
    if not isinstance(families, list):
        raise ValueError("Static rule family matrix must include a list key 'families'")
    return matrix


def build_static_rule_family_index(matrix_path: Path | None = None) -> dict[str, Any]:
    matrix = load_static_rule_family_matrix(matrix_path)
    family_by_id: dict[str, dict[str, Any]] = {}
    rule_to_family: dict[str, str] = {}

    for raw_family in matrix.get("families", []):
        if not isinstance(raw_family, dict):
            continue
        family_id = raw_family.get("family_id")
        if not isinstance(family_id, str) or not family_id.strip():
            continue
        family_by_id[family_id] = raw_family
        for rule_id in raw_family.get("implemented_rule_ids", []):
            if isinstance(rule_id, str) and rule_id.strip():
                rule_to_family[rule_id] = family_id

    return {
        "matrix": matrix,
        "family_by_id": family_by_id,
        "rule_to_family": rule_to_family,
    }


def load_rule_pack(pack_path: Path | None = None) -> dict[str, Any]:
    if pack_path is None:
        generated_pack = generate_rule_pack_from_families()
        return _compile_rule_pack(generated_pack, _repo_root() / "rules" / "rule-pack-v1.json")
    resolved_path = pack_path
    pack = json.loads(resolved_path.read_text(encoding="utf-8"))
    return _compile_rule_pack(pack, resolved_path)


def load_rule_family_packs(family_ids: tuple[str, ...], family_dir: Path | None = None) -> dict[str, Any]:
    resolved_dir = family_dir or (_repo_root() / "rules" / "families")
    family_index = build_static_rule_family_index()
    family_by_id = family_index["family_by_id"]
    compiled_rules: list[dict[str, Any]] = []
    rules_by_id: dict[str, dict[str, Any]] = {}
    selected_families: list[str] = []

    for family_id in family_ids:
        family_meta = family_by_id.get(family_id)
        if family_meta is None:
            raise ValueError(f"Unknown static rule family '{family_id}'")
        pack_path = resolved_dir / f"{family_id}-v1.json"
        if not pack_path.exists():
            raise ValueError(f"Missing family rule pack: {pack_path}")
        pack = _load_json(pack_path)
        compiled_pack = _compile_rule_pack(pack, pack_path)
        compiled_rules.extend(compiled_pack["compiled_rules"])
        rules_by_id.update(compiled_pack["rules_by_id"])
        selected_families.append(family_id)

    return {
        "pack_id": f"static-rule-families:{','.join(selected_families)}",
        "version": "1.0.0",
        "compiled_rules": compiled_rules,
        "rules_by_id": rules_by_id,
    }


def generate_rule_pack_from_families(
    matrix_path: Path | None = None,
    family_dir: Path | None = None,
) -> dict[str, Any]:
    matrix = load_static_rule_family_matrix(matrix_path)
    generated_meta = matrix.get("generated_rule_pack", {}) if isinstance(matrix, dict) else {}
    resolved_dir = family_dir or (_repo_root() / "rules" / "families")
    rules: list[dict[str, Any]] = []

    for raw_family in matrix.get("families", []):
        if not isinstance(raw_family, dict):
            continue
        family_id = raw_family.get("family_id")
        implemented = raw_family.get("implemented_rule_ids", [])
        if not isinstance(family_id, str) or not family_id:
            continue
        if not isinstance(implemented, list) or not implemented:
            continue

        pack_path = resolved_dir / f"{family_id}-v1.json"
        if not pack_path.exists():
            continue
        pack = _load_json(pack_path)
        pack_rules = pack.get("rules", []) if isinstance(pack, dict) else []
        rule_by_id = {
            rule["rule_id"]: rule
            for rule in pack_rules
            if isinstance(rule, dict) and isinstance(rule.get("rule_id"), str)
        }
        for rule_id in implemented:
            if not isinstance(rule_id, str):
                continue
            rule = rule_by_id.get(rule_id)
            if rule is not None:
                rules.append(rule)

    return {
        "pack_id": generated_meta.get("pack_id", "baseline-mobile-static-v1"),
        "version": generated_meta.get("version", matrix.get("version", "1.0.0")),
        "rules": rules,
    }


def build_rule_engine_registry(pack_path: Path | None = None) -> tuple[DetectorRegistry, dict[str, Any]]:
    loaded_pack = load_rule_pack(pack_path)
    return build_rule_engine_registry_from_pack(loaded_pack)


def build_rule_engine_registry_from_pack(loaded_pack: dict[str, Any]) -> tuple[DetectorRegistry, dict[str, Any]]:
    registry = DetectorRegistry()
    compiled_code_rules, android_api_rules = _split_code_rules(loaded_pack["compiled_rules"])
    code_rules = tuple(
        CodePatternRule(
            rule_id=rule["rule_id"],
            title=rule["title"],
            category=rule["category"],
            severity=rule["severity"],
            confidence=float(rule["confidence"]),
            pattern=cast(re.Pattern[str], rule["pattern"]),
            remediation=rule["remediation"],
            owasp=cast(dict[str, object], rule["owasp"]),
        )
        for rule in compiled_code_rules
    )
    rules_by_id = loaded_pack["rules_by_id"]
    if code_rules:
        registry.register(RulePackCodeDetector(code_rules))
    if android_api_rules:
        registry.register(AndroidApiPatternDetector.from_rule_pack_rules(tuple(android_api_rules)))
    registry.register(
        RulePackManifestDetector(
            _manifest_rule(rules_by_id.get("MST-NET-001")),
            _manifest_rule(rules_by_id.get("MST-EXPORT-001")),
        )
    )
    return registry, loaded_pack


def build_secrets_registry() -> DetectorRegistry:
    registry = DetectorRegistry()
    registry.register(
        SecretsRegexDetector(
            (
                SecretRule(
                    rule_id="MST-SECRET-001",
                    title="Potential hardcoded credential",
                    pattern=re.compile(r"(?i)(api[_-]?key|secret|token|password)\s*[:=]\s*['\"][^'\"]{8,}['\"]"),
                    severity="high",
                    confidence=0.82,
                    cwe=["CWE-798"],
                ),
                SecretRule(
                    rule_id="MST-SECRET-002",
                    title="Potential AWS access key",
                    pattern=re.compile(r"AKIA[0-9A-Z]{16}"),
                    severity="high",
                    confidence=0.95,
                    cwe=["CWE-798"],
                ),
                SecretRule(
                    rule_id="MST-SECRET-003",
                    title="Potential private key material",
                    pattern=re.compile(r"-----BEGIN (RSA|EC|DSA|OPENSSH) PRIVATE KEY-----"),
                    severity="critical",
                    confidence=0.98,
                    cwe=["CWE-321"],
                ),
            )
        )
    )
    return registry


def build_registry_for_family(family: DetectorFamily) -> tuple[DetectorRegistry, dict[str, Any]]:
    if family in {DetectorFamily.PATTERNS, DetectorFamily.MANIFEST}:
        return build_rule_engine_registry()
    if family == DetectorFamily.SECRETS:
        return build_secrets_registry(), {}
    if family == DetectorFamily.API_MISUSE:
        raise ValueError(
            "Detector family 'api_misuse' is experimental and not part of the shipped pipeline; "
            "shipped WebView/API misuse rule authority remains in the canonical rule-pack patterns path"
        )
    raise ValueError(f"No default registry builder for detector family '{family.value}'")


def _manifest_rule(rule: dict[str, Any] | None) -> ManifestRule | None:
    if rule is None:
        return None
    exposure_classes, confidence_factors = parse_exposure_policy(rule["rule_id"], rule.get("exposure_policy"))
    return ManifestRule(
        rule_id=rule["rule_id"],
        title=rule["title"],
        category=rule["category"],
        severity=rule["severity"],
        confidence=float(rule["confidence"]),
        remediation=rule["remediation"],
        owasp=cast(dict[str, object], rule["owasp"]),
        exposure_classes=exposure_classes,
        confidence_factors=confidence_factors,
    )


def _split_code_rules(compiled_rules: list[dict[str, Any]]) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    api_rule_ids = set(AndroidApiPatternDetector.supported_rule_ids())
    generic_code_rules: list[dict[str, Any]] = []
    android_api_rules: list[dict[str, Any]] = []

    for rule in compiled_rules:
        if rule.get("scope") != "code":
            continue
        if rule.get("rule_id") in api_rule_ids:
            android_api_rules.append(rule)
            continue
        generic_code_rules.append(rule)

    return generic_code_rules, android_api_rules


def _repo_root() -> Path:
    return Path(__file__).resolve().parents[3]


def _load_json(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


def _compile_rule_pack(pack: dict[str, Any], path: Path) -> dict[str, Any]:
    raw_rules = pack.get("rules", []) if isinstance(pack, dict) else []
    compiled_rules = []
    rules_by_id = {}

    for raw_rule in raw_rules:
        rule = dict(raw_rule)
        scope = rule.get("scope", "code")
        if scope == "code":
            flags = 0
            for flag_name in rule.get("flags", []):
                if flag_name == "IGNORECASE":
                    flags |= re.IGNORECASE
            rule["pattern"] = re.compile(rule["pattern"], flags)
        compiled_rules.append(rule)
        rules_by_id[rule["rule_id"]] = rule

    return {
        "pack_id": pack.get("pack_id") or pack.get("family_id") or path.stem,
        "version": pack.get("version", "unknown"),
        "compiled_rules": compiled_rules,
        "rules_by_id": rules_by_id,
    }