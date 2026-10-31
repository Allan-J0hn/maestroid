"""Keep the decompiled tree a run analyzed in its output directory (`--keep-sources`).

The tree is jadx's output from the run's temporary workspace: `sources/` and `resources/`, plus jadx's rename map
as `jadx.jobf`. It lands in `<output-dir>/decompiled/`, so `<output-dir>/decompiled/<location.file_path>` opens the
file a finding cites. The tree comes from an untrusted APK: only regular files and directories are copied, symlinks
and other entries are skipped and counted, and every file is created exclusively, so nothing is followed, recreated
or overwritten. The copy goes to `decompiled.incomplete-<run_id>/` and is renamed to `decompiled/` once complete.
"""

from __future__ import annotations

import os
import shutil
import stat
import subprocess
from pathlib import Path

KEPT_DIR_NAME = "decompiled"
KEPT_MAP_NAME = "jadx.jobf"
_GIT_TIMEOUT_SECONDS = 15


class KeepSourcesFailed(Exception):
    """The copy did not complete; `incomplete_path` is the partial copy left in place (relative to the output dir)."""

    def __init__(self, message: str, incomplete_path: str) -> None:
        super().__init__(message)
        self.incomplete_path = incomplete_path


def kept_dir(output_dir: Path) -> Path:
    return output_dir / KEPT_DIR_NAME


def kept_dir_exists(output_dir: Path) -> bool:
    # lexists: a symlink named decompiled, dangling or not, is in the way too.
    return os.path.lexists(kept_dir(output_dir))


def git_ignore_warning(output_dir: Path, git: str | None) -> str | None:
    """Warning to print when the kept tree could end up committed, or None when it is git-ignored or not in a repo."""
    target = Path(os.path.abspath(kept_dir(output_dir)))
    if not any(os.path.lexists(parent / ".git") for parent in target.parents):
        return None
    unknown = (
        f"Warning: {target} is under a git repository and its ignore status is unknown ({{reason}}); "
        "it will hold decompiled third-party code, never commit it."
    )
    if git is None:
        return unknown.format(reason="git not found")
    # git -C needs a directory that exists; the output directory usually doesn't yet.
    ancestor = next(parent for parent in target.parents if parent.is_dir())
    try:
        inside = subprocess.run(
            [git, "-C", str(ancestor), "rev-parse", "--is-inside-work-tree"],
            capture_output=True, text=True, timeout=_GIT_TIMEOUT_SECONDS, check=False,
        )
        if inside.returncode != 0 or inside.stdout.strip() != "true":
            return unknown.format(reason=f"git rev-parse exited {inside.returncode}")
        # Checked for decompiled/ rather than the output directory: a pattern such as out/ matches a directory only
        # once it exists, while out/decompiled matches before.
        ignored = subprocess.run(
            [git, "-C", str(ancestor), "check-ignore", "-q", str(target)],
            capture_output=True, text=True, timeout=_GIT_TIMEOUT_SECONDS, check=False,
        )
    except (OSError, subprocess.SubprocessError) as error:
        return unknown.format(reason=str(error))
    if ignored.returncode == 0:
        return None
    if ignored.returncode == 1:
        return (
            f"Warning: {target} is in a git working tree and not git-ignored; "
            "it will hold decompiled third-party code, never commit it."
        )
    return unknown.format(reason=f"git check-ignore exited {ignored.returncode}")


def keep_decompiled_sources(workspace: Path, output_dir: Path, run_id: str) -> dict:
    """Copy the workspace's decompiled tree and map to `<output_dir>/decompiled/`; the manifest's record of it."""
    source_root = workspace / KEPT_DIR_NAME
    map_path = workspace / KEPT_MAP_NAME
    incomplete_name = f"{KEPT_DIR_NAME}.incomplete-{run_id}"
    staging = output_dir / incomplete_name
    try:
        output_dir.mkdir(parents=True, exist_ok=True)
        staging.mkdir()
        counts = {"files": 0, "bytes": 0, "skipped_non_regular": 0}
        if _is_regular_dir(source_root):
            _copy_tree(source_root, staging, counts)
        deobf_map = None
        if _is_regular_file(map_path):
            _copy_file(map_path, staging / KEPT_MAP_NAME)
            deobf_map = f"{KEPT_DIR_NAME}/{KEPT_MAP_NAME}"
        if kept_dir_exists(output_dir):
            raise FileExistsError(f"{kept_dir(output_dir)} appeared during the run")
        # Same directory, so same filesystem: one rename. os.rename would replace an empty directory created between
        # the check above and here; nothing else writes decompiled/, so that race is accepted.
        os.rename(staging, kept_dir(output_dir))
    except OSError as error:
        raise KeepSourcesFailed(str(error), incomplete_name) from error
    return {
        "path": KEPT_DIR_NAME,
        "complete": True,
        **counts,
        "deobf_map": deobf_map,
    }


def _copy_tree(source_root: Path, destination: Path, counts: dict) -> None:
    for root, dirnames, filenames in os.walk(source_root, followlinks=False):
        relative = Path(root).relative_to(source_root)
        directories = []
        for name in sorted(dirnames):
            # os.walk lists symlinks to directories in dirnames; they are skipped, not followed.
            if _is_regular_dir(Path(root) / name):
                (destination / relative / name).mkdir()
                directories.append(name)
            else:
                counts["skipped_non_regular"] += 1
        dirnames[:] = directories
        for name in sorted(filenames):
            source = Path(root) / name
            if _is_regular_file(source):
                counts["bytes"] += _copy_file(source, destination / relative / name)
                counts["files"] += 1
            else:
                counts["skipped_non_regular"] += 1


def _copy_file(source: Path, destination: Path) -> int:
    # O_NOFOLLOW: a file swapped for a symlink after the check is refused, not followed. "xb" refuses an existing
    # destination, so names that collide on a case-insensitive volume fail the copy instead of overwriting.
    descriptor = os.open(source, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    with os.fdopen(descriptor, "rb") as reader, destination.open("xb") as writer:
        shutil.copyfileobj(reader, writer)
        return writer.tell()


def _is_regular_dir(path: Path) -> bool:
    try:
        return stat.S_ISDIR(os.lstat(path).st_mode)
    except FileNotFoundError:
        return False


def _is_regular_file(path: Path) -> bool:
    try:
        return stat.S_ISREG(os.lstat(path).st_mode)
    except FileNotFoundError:
        return False
