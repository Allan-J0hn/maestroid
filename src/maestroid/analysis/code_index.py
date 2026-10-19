from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from maestroid.analysis.java_source import extract_methods
from maestroid.analysis.source_layout import display_name_for_path
from maestroid.models import DecompileAnalysisPayload


@dataclass(frozen=True)
class MethodBlock:
    name: str
    start_line: int
    end_line: int


@dataclass(frozen=True)
class CodeFile:
    file_path: str
    class_name: str
    language: str
    line_count: int = 0
    method_blocks: tuple[MethodBlock, ...] = field(default_factory=tuple)

    def method_name_for_line(self, line_number: int) -> str:
        for method in self.method_blocks:
            if method.start_line <= line_number <= method.end_line:
                return method.name
        return "unknown"


@dataclass(frozen=True)
class CodeIndex:
    source_root: str
    files: tuple[CodeFile, ...]

    def iter_files(self) -> tuple[CodeFile, ...]:
        return self.files

    def resolve_path(self, code_file: CodeFile) -> Path:
        return Path(self.source_root) / code_file.file_path

    def read_text(self, code_file: CodeFile) -> str:
        return self.resolve_path(code_file).read_text(encoding="utf-8", errors="ignore")


def build_code_index(payload: DecompileAnalysisPayload) -> CodeIndex:
    source_root = payload["source_root"]
    files: list[CodeFile] = []

    for entry in _source_entries(payload):
        file_path = entry["file_path"]
        full_path = Path(source_root) / file_path
        line_count = 0
        method_blocks: tuple[MethodBlock, ...] = tuple()
        if full_path.exists():
            source_text = full_path.read_text(encoding="utf-8", errors="ignore")
            lines = source_text.splitlines()
            line_count = len(lines)
            method_blocks = _extract_method_blocks(lines)
        files.append(
            CodeFile(
                file_path=file_path,
                class_name=entry["class_name"],
                language=_language_for_path(file_path),
                line_count=line_count,
                method_blocks=method_blocks,
            )
        )

    return CodeIndex(source_root=source_root, files=tuple(files))


def _language_for_path(file_path: str) -> str:
    suffix = Path(file_path).suffix.lower()
    if suffix == ".kt":
        return "kotlin"
    if suffix == ".java":
        return "java"
    return "unknown"


def _source_entries(payload: DecompileAnalysisPayload) -> list[dict[str, Any]]:
    raw_entries = payload.get("source_index")
    if isinstance(raw_entries, list) and raw_entries:
        return [entry for entry in raw_entries if isinstance(entry, dict)]

    source_root = Path(payload["source_root"])
    if not source_root.exists():
        return []

    fallback_entries: list[dict[str, Any]] = []
    for file_path in sorted(source_root.rglob("*")):
        if not file_path.is_file() or file_path.suffix not in {".java", ".kt"}:
            continue
        relative = file_path.relative_to(source_root)
        fallback_entries.append(
            {
                "class_name": display_name_for_path(relative),
                "file_path": str(relative),
            }
        )
    return fallback_entries


def _extract_method_blocks(lines: list[str]) -> tuple[MethodBlock, ...]:
    return tuple(
        MethodBlock(name=method.name, start_line=method.start_line, end_line=method.end_line)
        for method in extract_methods(lines)
    )
