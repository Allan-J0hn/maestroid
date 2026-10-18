from __future__ import annotations

import re

from maestroid.analysis.bundle import AnalysisBundle
from maestroid.detectors.base import DetectorFamily, DetectorMeta
from maestroid.detectors.contracts import ApiMisuseMatch
from maestroid.detectors.evidence import make_confidence_basis, make_evidence_ref, make_location


class AndroidApiPatternDetector:
    DEFAULT_RULES: tuple[dict[str, object], ...] = (
        {
            "rule_id": "MST-WEBVIEW-001",
            "title": "WebView JavaScript explicitly enabled",
            "summary": "WebView JavaScript execution is enabled and should be reviewed for origin trust and bridge exposure.",
            "category": "webview",
            "severity": "medium",
            "confidence": 0.85,
            "pattern": re.compile(r"setJavaScriptEnabled\s*\(\s*true\s*\)"),
            "api_symbol": "WebSettings.setJavaScriptEnabled",
            "misuse_kind": "webview_javascript_enabled",
            "remediation": "Disable JavaScript unless strictly required and constrain content sources.",
            "owasp": {
                "masvs": ["MASVS-PLATFORM"],
                "maswe": ["MASWE-0030"],
                "mobile_top10": ["M1"],
                "cwe": ["CWE-79"],
            },
            "owasp_masvs": ["MASVS-PLATFORM"],
            "owasp_maswe": ["MASWE-0030"],
        },
        {
            "rule_id": "MST-WEBVIEW-002",
            "title": "JavaScript bridge added to WebView",
            "summary": "A JavaScript bridge is exposed to WebView content and requires strong origin constraints.",
            "category": "webview",
            "severity": "high",
            "confidence": 0.9,
            "pattern": re.compile(r"addJavascriptInterface\s*\("),
            "api_symbol": "WebView.addJavascriptInterface",
            "misuse_kind": "javascript_bridge_exposed",
            "remediation": "Avoid exposing Java interfaces to untrusted WebView content.",
            "owasp": {
                "masvs": ["MASVS-PLATFORM"],
                "maswe": ["MASWE-0031"],
                "mobile_top10": ["M1"],
                "cwe": ["CWE-749"],
            },
            "owasp_masvs": ["MASVS-PLATFORM"],
            "owasp_maswe": ["MASWE-0031"],
        },
    )

    def __init__(
        self,
        *,
        rules: tuple[dict[str, object], ...] | None = None,
        detector_id: str = "patterns.android_api",
        family: DetectorFamily = DetectorFamily.API_MISUSE,
        description: str | None = None,
        enabled_by_default: bool = False,
    ) -> None:
        self.rules = rules or self.DEFAULT_RULES
        self.meta = DetectorMeta(
            detector_id=detector_id,
            family=family,
            version="0.1.0",
            description=description
            or (
                "Experimental API misuse detector over the shared code index. "
                "Shipped WebView rule authority remains in the canonical rule-pack path."
            ),
            enabled_by_default=enabled_by_default,
        )

    @classmethod
    def supported_rule_ids(cls) -> tuple[str, ...]:
        return tuple(str(rule["rule_id"]) for rule in cls.DEFAULT_RULES)

    @classmethod
    def from_rule_pack_rules(cls, rules: tuple[dict[str, object], ...]) -> "AndroidApiPatternDetector":
        default_rules_by_id = {
            str(rule["rule_id"]): dict(rule)
            for rule in cls.DEFAULT_RULES
        }
        shipped_rules: list[dict[str, object]] = []
        for raw_rule in rules:
            rule_id = raw_rule.get("rule_id")
            if not isinstance(rule_id, str):
                continue
            default_rule = default_rules_by_id.get(rule_id)
            if default_rule is None:
                continue
            shipped_rule = dict(default_rule)
            shipped_rule.update(
                {
                    "title": raw_rule["title"],
                    "category": raw_rule["category"],
                    "severity": raw_rule["severity"],
                    "confidence": float(raw_rule["confidence"]),
                    "remediation": raw_rule["remediation"],
                    "owasp": dict(raw_rule["owasp"]),
                }
            )
            shipped_rules.append(shipped_rule)
        if not shipped_rules:
            raise ValueError("No shipped Android API rules were supplied to the Android-aware detector")
        return cls(
            rules=tuple(shipped_rules),
            detector_id="patterns.android_api_rule_pack",
            family=DetectorFamily.PATTERNS,
            description="Rule-pack-backed Android-aware detector for shipped WebView rules.",
            enabled_by_default=True,
        )

    def run(self, bundle: AnalysisBundle) -> tuple[ApiMisuseMatch, ...]:
        matches: list[ApiMisuseMatch] = []

        for code_file in bundle.code_index.files:
            source_text = bundle.code_index.read_text(code_file)
            for line_number, line in enumerate(source_text.splitlines(), start=1):
                for rule in self.rules:
                    pattern = rule["pattern"]
                    if not isinstance(pattern, re.Pattern):
                        continue
                    if not pattern.search(line):
                        continue
                    ownership = bundle.ownership_index.for_class_name(code_file.class_name)
                    base_confidence = float(rule.get("confidence", 0.9))
                    confidence = base_confidence if ownership.kind == "first_party" else max(base_confidence - 0.2, 0.5)
                    matches.append(
                        {
                            "detector_id": self.meta.detector_id,
                            "detector_family": self.meta.family.value,
                            "rule_id": str(rule["rule_id"]),
                            "title": str(rule["title"]),
                            "summary": str(rule["summary"]),
                            "category": str(rule["category"]),
                            "severity": str(rule["severity"]),
                            "confidence": confidence,
                            "remediation": str(rule["remediation"]),
                            "owasp": dict(rule["owasp"]),
                            "engine_version": "0.2.0",
                            "api_symbol": str(rule["api_symbol"]),
                            "misuse_kind": str(rule["misuse_kind"]),
                            "owasp_masvs": list(rule["owasp_masvs"]),
                            "owasp_maswe": list(rule["owasp_maswe"]),
                            "evidence_refs": [
                                make_evidence_ref(
                                    artifact_id="artifact:decompile-analysis:source-index",
                                    kind="snippet",
                                    key=f"{code_file.file_path}:{line_number}",
                                )
                            ],
                            "primary_location": make_location(
                                file_path=code_file.file_path,
                                class_name=code_file.class_name,
                                method_name=code_file.method_name_for_line(line_number),
                                line_start=line_number,
                                line_end=line_number,
                            ),
                            "confidence_basis": make_confidence_basis(
                                ownership=ownership.kind,
                                signals=["exact_api_pattern", f"ownership:{ownership.reason}"],
                            ),
                        }
                    )

        return tuple(matches)