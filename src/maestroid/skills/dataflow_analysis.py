from __future__ import annotations

import re
from pathlib import Path

from maestroid.models import SkillResult
from maestroid.skills.base import Skill, SkillMeta


class DataflowAnalysisSkill(Skill):
    meta = SkillMeta(name="dataflow-analysis")

    SOURCE_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
        ("user_input", re.compile(r"\b(getText\(|Editable|TextWatcher|InputMethodManager)")),
        ("intent", re.compile(r"\b(getIntent\(|getStringExtra\(|getExtras\(|Intent\.)")),
        ("external_storage", re.compile(r"\b(Environment\.getExternalStorage|MODE_WORLD_|/sdcard/)")),
        ("ipc", re.compile(r"\b(ContentResolver\.|ContentProviderClient|Binder\b|AIDL|Messenger\b)")),
        ("network_response", re.compile(r"\b(response\.body\(|onResponse\(|Retrofit|OkHttpClient)")),
    )

    SINK_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
        ("network", re.compile(r"\b(HttpURLConnection|OkHttpClient|Retrofit|Socket\b|URLConnection)")),
        ("logs", re.compile(r"\bLog\.(d|i|w|e|v|wtf)\(|System\.out\.print")),
        ("files", re.compile(r"\b(openFileOutput\(|FileOutputStream\(|Files\.write\(|writeText\()")),
        ("third_party_sdk", re.compile(r"\b(Firebase|Crashlytics|Mixpanel|Amplitude|Branch\.)")),
    )

    THIRD_PARTY_PREFIXES: tuple[str, ...] = (
        "android.",
        "androidx.",
        "kotlin.",
        "kotlinx.",
        "com.google.",
        "com.facebook.",
        "com.squareup.",
        "okhttp3.",
        "retrofit2.",
        "org.apache.",
    )

    METHOD_PATTERN = re.compile(
        r"\b(?:public|private|protected|internal)?\s*(?:static\s+)?(?:final\s+)?"
        r"[\w<>,\[\]\.?]+\s+([A-Za-z_][A-Za-z0-9_]*)\s*\([^;{}]*\)\s*\{"
    )
    ASSIGNMENT_PATTERN = re.compile(r"\b([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.+?);\s*$")
    IDENTIFIER_PATTERN = re.compile(r"\b[A-Za-z_][A-Za-z0-9_]*\b")

    def run(self, context) -> SkillResult:
        raw_source_root = str(context.payloads.get("decompile-analysis", {}).get("source_root", "")).strip()
        if not raw_source_root:
            payload = {
                "flows": [],
                "sources": [item[0] for item in self.SOURCE_PATTERNS],
                "sinks": [item[0] for item in self.SINK_PATTERNS],
                "coverage": {
                    "scanned_files": 0,
                    "scanned_lines": 0,
                    "methods_with_sources": 0,
                    "methods_with_sinks": 0,
                    "candidate_flows": 0,
                },
                "notes": "No decompiled source files available for dataflow analysis.",
            }
            return SkillResult(
                status="partial",
                structured_payload=payload,
                meta=self._meta("dataflow-static-v1-empty"),
            )

        source_root = Path(raw_source_root)
        app_package = str(context.payloads.get("apk-unpack", {}).get("package_name", "")).strip()
        source_files = self._collect_source_files(source_root)

        if not source_files:
            payload = {
                "flows": [],
                "sources": [item[0] for item in self.SOURCE_PATTERNS],
                "sinks": [item[0] for item in self.SINK_PATTERNS],
                "coverage": {
                    "scanned_files": 0,
                    "scanned_lines": 0,
                    "methods_with_sources": 0,
                    "methods_with_sinks": 0,
                    "candidate_flows": 0,
                },
                "notes": "No decompiled source files available for dataflow analysis.",
            }
            return SkillResult(
                status="partial",
                structured_payload=payload,
                meta=self._meta("dataflow-static-v1-empty"),
            )

        analysis = self._analyze_files(source_files, source_root, app_package)
        payload = {
            "flows": analysis["flows"],
            "sources": [item[0] for item in self.SOURCE_PATTERNS],
            "sinks": [item[0] for item in self.SINK_PATTERNS],
            "coverage": analysis["coverage"],
            "notes": (
                "Deterministic method-scoped dataflow adapter executed over decompiled source. "
                "First-party package flows are prioritized when package metadata is available."
            ),
        }
        return SkillResult(
            status="success",
            structured_payload=payload,
            meta=self._meta("dataflow-static-v2"),
        )

    def _collect_source_files(self, source_root: Path) -> list[Path]:
        if not source_root.exists():
            return []
        return sorted(
            [
                file_path
                for file_path in source_root.rglob("*")
                if file_path.is_file() and file_path.suffix in {".java", ".kt"}
            ]
        )

    def _analyze_files(self, source_files: list[Path], source_root: Path, app_package: str) -> dict:
        flows: list[dict] = []
        scanned_lines = 0
        methods_with_sources = 0
        methods_with_sinks = 0

        for file_path in source_files:
            relative_path = str(file_path.relative_to(source_root))
            class_name = ".".join(file_path.relative_to(source_root).with_suffix("").parts)
            lines = file_path.read_text(encoding="utf-8", errors="ignore").splitlines()
            scanned_lines += len(lines)

            methods = self._extract_method_blocks(lines)
            for method in methods:
                method_result = self._analyze_method(method, class_name, relative_path)
                if method_result["has_sources"]:
                    methods_with_sources += 1
                if method_result["has_sinks"]:
                    methods_with_sinks += 1
                flows.extend(method_result["flows"])

        deduped = self._dedupe_and_sort(flows)
        selected_flows = self._prioritize_flows(deduped, app_package)
        coverage = {
            "scanned_files": len(source_files),
            "scanned_lines": scanned_lines,
            "methods_with_sources": methods_with_sources,
            "methods_with_sinks": methods_with_sinks,
            "candidate_flows": len(selected_flows),
            "raw_candidate_flows": len(deduped),
            "first_party_candidate_flows": self._count_first_party_flows(deduped, app_package),
        }
        return {"flows": selected_flows, "coverage": coverage}

    def _match_patterns(self, line: str, patterns: tuple[tuple[str, re.Pattern[str]], ...]) -> list[str]:
        matched = []
        for name, pattern in patterns:
            if pattern.search(line):
                matched.append(name)
        return matched

    def _extract_method_blocks(self, lines: list[str]) -> list[dict]:
        methods: list[dict] = []
        current_method: dict | None = None
        brace_depth = 0

        for index, line in enumerate(lines, start=1):
            if current_method is None:
                method_match = self.METHOD_PATTERN.search(line)
                if method_match:
                    current_method = {
                        "name": method_match.group(1),
                        "start": index,
                        "lines": [(index, line)],
                    }
                    brace_depth = line.count("{") - line.count("}")
                    if brace_depth <= 0:
                        current_method["end"] = index
                        methods.append(current_method)
                        current_method = None
                        brace_depth = 0
                continue

            current_method["lines"].append((index, line))
            brace_depth += line.count("{") - line.count("}")
            if brace_depth <= 0:
                current_method["end"] = index
                methods.append(current_method)
                current_method = None
                brace_depth = 0

        return methods

    def _analyze_method(self, method: dict, class_name: str, relative_path: str) -> dict:
        method_name = method["name"]
        method_lines: list[tuple[int, str]] = method["lines"]

        tainted_vars: dict[str, dict[str, object]] = {}
        flows: list[dict] = []
        has_sources = False
        has_sinks = False

        for line_number, line in method_lines:
            source_matches = self._match_patterns(line, self.SOURCE_PATTERNS)
            sink_matches = self._match_patterns(line, self.SINK_PATTERNS)
            has_sources = has_sources or bool(source_matches)
            has_sinks = has_sinks or bool(sink_matches)

            identifiers = self._extract_identifiers(line)
            tainted_sources_in_line = self._resolve_tainted_sources(identifiers, tainted_vars)

            assigned_var, assigned_expression = self._extract_assignment(line)

            if source_matches and assigned_var:
                ordered_sources = sorted(source_matches)
                source_name = ordered_sources[0]
                tainted_vars[assigned_var] = {
                    "source": source_name,
                    "line": line_number,
                    "chain": [f"source:{source_name}@{line_number}", f"assign:{assigned_var}@{line_number}"],
                }

            if assigned_var and assigned_expression:
                expr_identifiers = self._extract_identifiers(assigned_expression)
                expr_tainted_sources = self._resolve_tainted_sources(expr_identifiers, tainted_vars)
                if expr_tainted_sources:
                    first_source_key = sorted(
                        expr_tainted_sources.keys(),
                        key=lambda source_name: int(expr_tainted_sources[source_name]["line"]),
                    )[0]
                    first_source = expr_tainted_sources[first_source_key]
                    chain = list(first_source["chain"])
                    chain.append(f"assign:{assigned_var}@{line_number}")
                    tainted_vars[assigned_var] = {
                        "source": first_source["source"],
                        "line": first_source["line"],
                        "chain": chain,
                    }

            if not sink_matches:
                continue

            linked_sources: dict[str, int] = {}
            for source_name in source_matches:
                linked_sources[source_name] = line_number
            linked_sources.update({name: int(value["line"]) for name, value in tainted_sources_in_line.items()})

            if not linked_sources:
                continue

            for sink_name in sink_matches:
                for source_name, source_line in sorted(linked_sources.items(), key=lambda item: (item[0], item[1])):
                    taint_chain = [f"source:{source_name}@{source_line}"]
                    tainted_entry = tainted_sources_in_line.get(source_name)
                    if tainted_entry is not None:
                        taint_chain = list(tainted_entry["chain"])
                    taint_chain.append(f"sink:{sink_name}@{line_number}")

                    distance = abs(line_number - source_line)
                    confidence = self._compute_confidence(distance)
                    flows.append(
                        {
                            "source": source_name,
                            "sink": sink_name,
                            "path_summary": (
                                f"{class_name}.{method_name} "
                                f"[{relative_path}:{source_line} -> {relative_path}:{line_number}]"
                            ),
                            "confidence": confidence,
                            "taint_chain": taint_chain,
                        }
                    )

        return {
            "has_sources": has_sources,
            "has_sinks": has_sinks,
            "flows": flows,
        }

    def _extract_assignment(self, line: str) -> tuple[str | None, str | None]:
        match = self.ASSIGNMENT_PATTERN.search(line.strip())
        if not match:
            return None, None
        return match.group(1), match.group(2)

    def _extract_identifiers(self, text: str) -> set[str]:
        return set(self.IDENTIFIER_PATTERN.findall(text))

    def _resolve_tainted_sources(self, identifiers: set[str], tainted_vars: dict[str, dict[str, object]]) -> dict[str, dict[str, object]]:
        linked: dict[str, dict[str, object]] = {}
        for identifier in identifiers:
            source_info = tainted_vars.get(identifier)
            if source_info is None:
                continue
            source_name = str(source_info["source"])
            source_line = int(source_info["line"])
            previous = linked.get(source_name)
            if previous is None or source_line < int(previous["line"]):
                linked[source_name] = source_info
        return linked

    def _compute_confidence(self, line_distance: int) -> float:
        if line_distance <= 2:
            return 0.9
        if line_distance <= 8:
            return 0.8
        if line_distance <= 20:
            return 0.7
        return 0.6

    def _dedupe_and_sort(self, flows: list[dict]) -> list[dict]:
        deduped: dict[tuple[str, str, str], dict] = {}
        for flow in flows:
            key = (flow["source"], flow["sink"], flow["path_summary"])
            existing = deduped.get(key)
            if existing is None or flow["confidence"] > existing["confidence"]:
                deduped[key] = flow

        ordered = sorted(
            deduped.values(),
            key=lambda item: (item["source"], item["sink"], item["path_summary"]),
        )
        return ordered

    def _prioritize_flows(self, flows: list[dict], app_package: str) -> list[dict]:
        if not app_package:
            return flows

        first_party_flows = [flow for flow in flows if self._is_first_party_path(flow.get("path_summary", ""), app_package)]
        if first_party_flows:
            return first_party_flows

        non_framework = [
            flow
            for flow in flows
            if not self._is_third_party_path(flow.get("path_summary", ""))
        ]
        return non_framework if non_framework else flows

    def _count_first_party_flows(self, flows: list[dict], app_package: str) -> int:
        if not app_package:
            return 0
        return sum(1 for flow in flows if self._is_first_party_path(flow.get("path_summary", ""), app_package))

    def _is_first_party_path(self, path_summary: str, app_package: str) -> bool:
        class_name = self._extract_class_name(path_summary)
        if class_name.startswith("sources."):
            class_name = class_name[len("sources."):]
        prefix = f"{app_package}."
        return class_name.startswith(prefix) or class_name == app_package

    def _is_third_party_path(self, path_summary: str) -> bool:
        class_name = self._extract_class_name(path_summary)
        if class_name.startswith("sources."):
            class_name = class_name[len("sources."):]
        for prefix in self.THIRD_PARTY_PREFIXES:
            if class_name.startswith(prefix):
                return True
        return False

    def _extract_class_name(self, path_summary: str) -> str:
        head = path_summary.split(" [", 1)[0].strip()
        if "." in head:
            return head.rsplit(".", 1)[0]
        return head
