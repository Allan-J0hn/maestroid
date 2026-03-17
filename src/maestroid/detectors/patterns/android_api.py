from __future__ import annotations

import re

from maestroid.analysis.bundle import AnalysisBundle
from maestroid.detectors.base import DetectorFamily, DetectorMeta
from maestroid.detectors.contracts import ApiMisuseMatch
from maestroid.detectors.evidence import make_confidence_basis, make_evidence_ref, make_location


class AndroidApiPatternDetector:
    meta = DetectorMeta(
        detector_id="patterns.android_api",
        family=DetectorFamily.API_MISUSE,
        version="0.1.0",
        description="Skeleton API misuse detector family over the shared code index.",
    )

    RULES: tuple[dict[str, object], ...] = (
        {
            "title": "WebView JavaScript explicitly enabled",
            "summary": "WebView JavaScript execution is enabled and should be reviewed for origin trust and bridge exposure.",
            "severity": "high",
            "pattern": re.compile(r"setJavaScriptEnabled\s*\(\s*true\s*\)"),
            "api_symbol": "WebSettings.setJavaScriptEnabled",
            "misuse_kind": "webview_javascript_enabled",
            "owasp_masvs": ["MASVS-PLATFORM"],
            "owasp_maswe": ["MASWE-0068"],
        },
        {
            "title": "JavaScript bridge added to WebView",
            "summary": "A JavaScript bridge is exposed to WebView content and requires strong origin constraints.",
            "severity": "high",
            "pattern": re.compile(r"addJavascriptInterface\s*\("),
            "api_symbol": "WebView.addJavascriptInterface",
            "misuse_kind": "javascript_bridge_exposed",
            "owasp_masvs": ["MASVS-PLATFORM"],
            "owasp_maswe": ["MASWE-0068"],
        },
    )

    def run(self, bundle: AnalysisBundle) -> tuple[ApiMisuseMatch, ...]:
        matches: list[ApiMisuseMatch] = []

        for code_file in bundle.code_index.files:
            source_text = bundle.code_index.read_text(code_file)
            for line_number, line in enumerate(source_text.splitlines(), start=1):
                for rule in self.RULES:
                    pattern = rule["pattern"]
                    if not isinstance(pattern, re.Pattern):
                        continue
                    if not pattern.search(line):
                        continue
                    ownership = bundle.ownership_index.for_class_name(code_file.class_name)
                    confidence = 0.9 if ownership.kind == "first_party" else 0.7
                    matches.append(
                        {
                            "detector_id": self.meta.detector_id,
                            "detector_family": self.meta.family.value,
                            "title": str(rule["title"]),
                            "summary": str(rule["summary"]),
                            "severity": str(rule["severity"]),
                            "confidence": confidence,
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
                                method_name="unknown",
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