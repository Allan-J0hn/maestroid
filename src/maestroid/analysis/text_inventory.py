from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from maestroid.analysis.source_layout import display_name_for_path
from maestroid.models import DecompileAnalysisPayload


TEXT_FILE_SUFFIXES: tuple[str, ...] = (".java", ".kt", ".xml", ".txt", ".properties")


@dataclass(frozen=True)
class TextFile:
    file_path: str
    class_name: str
    line_count: int


@dataclass(frozen=True)
class TextInventory:
    source_root: str
    files: tuple[TextFile, ...]

    def resolve_path(self, text_file: TextFile) -> Path:
        return Path(self.source_root) / text_file.file_path

    def read_lines(self, text_file: TextFile) -> list[str]:
        return self.resolve_path(text_file).read_text(encoding="utf-8", errors="ignore").splitlines()


def build_text_inventory(payload: DecompileAnalysisPayload) -> TextInventory:
    source_root = Path(payload["source_root"])
    if not source_root.exists():
        return TextInventory(source_root=str(source_root), files=())

    files: list[TextFile] = []
    for file_path in sorted(source_root.rglob("*")):
        if not file_path.is_file() or file_path.suffix not in TEXT_FILE_SUFFIXES:
            continue
        relative = file_path.relative_to(source_root)
        lines = file_path.read_text(encoding="utf-8", errors="ignore").splitlines()
        files.append(
            TextFile(
                file_path=str(relative),
                class_name=display_name_for_path(relative),
                line_count=len(lines),
            )
        )

    return TextInventory(source_root=str(source_root), files=tuple(files))