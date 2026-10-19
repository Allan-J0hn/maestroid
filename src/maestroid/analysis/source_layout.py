from __future__ import annotations

from pathlib import PurePath


# decompile-analysis runs `jadx -d <source_root>`, which writes classes under sources/ and
# everything else (res/, META-INF/, assets) under resources/.
SOURCES_DIR = "sources"
JAVA_SOURCE_SUFFIXES: tuple[str, ...] = (".java", ".kt")


def class_name_for_path(relative_path: str | PurePath) -> str | None:
    """Java class name for a decompiled source file, or None for any other file.

    `relative_path` is relative to the jadx output root, e.g. sources/com/example/Foo.java.
    """
    path = PurePath(relative_path)
    parts = path.parts
    if len(parts) < 2 or parts[0] != SOURCES_DIR or path.suffix not in JAVA_SOURCE_SUFFIXES:
        return None
    return ".".join((*parts[1:-1], path.stem))


def display_name_for_path(relative_path: str | PurePath) -> str:
    """class_name value for a file: its Java class name, else its POSIX path (resources are not classes).

    Paths keep their suffix; in jadx output every non-class file sits under resources/, so its
    name contains "/" and cannot be mistaken for a Java name.
    """
    class_name = class_name_for_path(relative_path)
    if class_name:
        return class_name
    posix_path = PurePath(relative_path).as_posix()
    return posix_path if posix_path not in {"", "."} else "unknown"
