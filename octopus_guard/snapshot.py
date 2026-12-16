"""Declarative snapshot creation, deduplication, rotation, and atomic restore."""

from __future__ import annotations

import errno
import hashlib
import json
import os
import secrets
import shutil
import stat
import time
from pathlib import Path, PurePosixPath
from typing import Any

from .config import (
    DECLARATIVE_DIRS,
    DEFAULT_MAX_SNAPSHOTS,
    atomic_write_json,
    ensure_secure_dir,
    iso_utc,
    read_json,
)

EXCLUDED_STATE_ENTRIES: tuple[str, ...] = (
    "state/runtime-instance",
    "state/runtime-instance.lock",
)
TRANSIENT_SUFFIXES: tuple[str, ...] = (".lock", ".sock", ".tmp", ".part", ".swp")
RESTORE_TMP_PREFIX = ".octopus-guard-restore."
DEDUP_MIN_BYTES = 1
COPY_CHUNK_BYTES = 1024 * 1024  # 1 MiB


class SnapshotError(RuntimeError):
    """Raised when a snapshot or restore operation cannot safely proceed."""


def is_environment_json(rel: str) -> bool:
    parts = PurePosixPath(rel).parts
    return len(parts) == 3 and parts[0] == "interfaces" and parts[2] == "environment.json"


def is_allowed_declarative_rel(rel: str) -> bool:
    """Strictly validate that a relative path stays inside allowed declarative scopes."""
    if not rel or rel.startswith("/") or "\\" in rel:
        return False
    parts = PurePosixPath(rel).parts
    if not parts or any(p == ".." for p in parts):
        return False
    if parts[0] == "ledger":
        return False
    if rel == "host.json":
        return True
    if is_environment_json(rel):
        return True
    for root in DECLARATIVE_DIRS:
        root_parts = PurePosixPath(root).parts
        if len(parts) >= len(root_parts) and parts[: len(root_parts)] == root_parts:
            return True
    return False


def is_excluded_rel(rel: str, st_mode: int | None = None) -> bool:
    """Return True if a path is transient/runtime-only and must not be snapshotted or pruned."""
    parts = PurePosixPath(rel).parts
    if not parts or parts[0] == "ledger":
        return True
    for prefix in EXCLUDED_STATE_ENTRIES:
        if rel == prefix or rel.startswith(prefix + "/"):
            return True
    name = parts[-1]
    if name.endswith(".token"):
        return True
    if name.startswith(RESTORE_TMP_PREFIX):
        return True
    if any(name.endswith(sfx) for sfx in TRANSIENT_SUFFIXES):
        return True
    if st_mode is not None:
        if not (stat.S_ISREG(st_mode) or stat.S_ISDIR(st_mode) or stat.S_ISLNK(st_mode)):
            return True
    return False


def normalize_scopes(scopes: tuple[str, ...] | list[str]) -> tuple[str, ...]:
    normalized = []
    for raw in scopes:
        rel = PurePosixPath(raw).as_posix()
        if ("\x00" in raw or not is_allowed_declarative_rel(rel)
                or any(is_excluded_rel(parent.as_posix())
                       for parent in (PurePosixPath(rel), *PurePosixPath(rel).parents)
                       if parent.parts)):
            raise SnapshotError(f"Invalid declarative scope: {raw!r}")
        if rel not in normalized:
            normalized.append(rel)
    return tuple(normalized)


def _assert_no_symlink_parents(root: Path, rel: str) -> None:
    parent = root
    for part in PurePosixPath(rel).parts[:-1]:
        parent = parent / part
        if parent.is_symlink():
            raise SnapshotError(f"Refusing to traverse symlink parent: {parent}")


def _live_run(rel: str) -> bool:
    parts = PurePosixPath(rel).parts
    return (len(parts) == 3 and parts[:2] == ("state", "runs")
            and parts[-1].endswith(".json"))


def _file_sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        while True:
            chunk = f.read(COPY_CHUNK_BYTES)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def _copy_file_with_sha256(src: Path, dst: Path, mode: int) -> tuple[str, int]:
    """Copy a file to dst (creating with restrictive mode first) and return (sha256, bytes)."""
    dst.parent.mkdir(parents=True, exist_ok=True)
    h = hashlib.sha256()
    total = 0
    fd = os.open(dst, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        with src.open("rb") as r_handle, os.fdopen(fd, "wb") as w_handle:
            while True:
                chunk = r_handle.read(COPY_CHUNK_BYTES)
                if not chunk:
                    break
                h.update(chunk)
                w_handle.write(chunk)
                total += len(chunk)
        os.chmod(dst, mode)
    except Exception:
        try:
            dst.unlink(missing_ok=True)
        except OSError:
            pass
        raise
    return h.hexdigest(), total


def _stat_signature(st: os.stat_result) -> dict[str, int]:
    return {
        "dev": st.st_dev,
        "ino": st.st_ino,
        "size": st.st_size,
        "mtime_ns": st.st_mtime_ns,
        "ctime_ns": st.st_ctime_ns,
        "mode": stat.S_IMODE(st.st_mode),
    }


def _load_prev_manifest(prev_snapshot_dir: Path | None) -> tuple[dict[str, Any] | None, Path | None]:
    if prev_snapshot_dir is None:
        return None, None
    manifest_path = prev_snapshot_dir / "manifest.json"
    data_dir = prev_snapshot_dir / "data"
    if not manifest_path.is_file() or not data_dir.is_dir():
        return None, None
    try:
        return read_json(manifest_path), data_dir
    except Exception:
        return None, None


def create_snapshot(
    home: Path,
    snapshot_dir: Path,
    prev_snapshot_dir: Path | None = None,
    tx_id: str = "",
    reason: str = "",
    kind: str = "snapshot",
    scopes: tuple[str, ...] = (),
    paired_owner: str | None = None,
) -> dict[str, Any]:
    """Capture a declarative snapshot of `home` into `snapshot_dir`.

    Never snapshots `ledger/`, live sockets, lock/tmp files, or `state/runtime-instance/`.
    Preserves `0600` on `interfaces/*/environment.json`.
    Deduplicates unchanged files across snapshots via hardlinks to `prev_snapshot_dir`
    (never hardlinking directly to live files in `home`).
    """
    t0 = time.monotonic()
    home = home.resolve()
    if not home.is_dir():
        raise SnapshotError(f"Octopus home directory does not exist: {home}")

    ensure_secure_dir(snapshot_dir, 0o700)
    data_root = ensure_secure_dir(snapshot_dir / "data", 0o700)

    prev_manifest, prev_data_root = _load_prev_manifest(prev_snapshot_dir)
    prev_entries: dict[str, Any] = prev_manifest.get("entries", {}) if prev_manifest else {}
    dst_dev = os.stat(data_root).st_dev
    prev_same_dev = (
        prev_data_root is not None
        and prev_data_root.exists()
        and os.stat(prev_data_root).st_dev == dst_dev
    )

    scopes = normalize_scopes(scopes)

    def selected(rel):
        return not scopes or any(rel == scope or rel.startswith(scope + "/") for scope in scopes)

    def intersects(rel):
        return selected(rel) or any(scope.startswith(rel + "/") for scope in scopes)

    entries: dict[str, dict[str, Any]] = {}
    dirs: dict[str, int] = {}
    present_roots: list[str] = []
    skipped_transient: list[str] = []

    copied_count = 0
    hardlinked_count = 0
    symlink_count = 0
    total_bytes = 0

    def snapshot_one_file(src: Path, rel: str, force_mode: int | None = None) -> None:
        nonlocal copied_count, hardlinked_count, symlink_count, total_bytes
        if not selected(rel) or not is_allowed_declarative_rel(rel):
            return
        try:
            st = os.lstat(src)
        except FileNotFoundError:
            skipped_transient.append(rel)
            return

        if is_excluded_rel(rel, st.st_mode):
            skipped_transient.append(rel)
            return

        dst = data_root / rel
        dst.parent.mkdir(parents=True, exist_ok=True)

        if stat.S_ISLNK(st.st_mode):
            try:
                target = os.readlink(src)
            except FileNotFoundError:
                skipped_transient.append(rel)
                return
            if dst.exists() or dst.is_symlink():
                dst.unlink()
            os.symlink(target, dst)
            entries[rel] = {
                "type": "symlink",
                "target": target,
            }
            symlink_count += 1
            return

        if not stat.S_ISREG(st.st_mode):
            skipped_transient.append(rel)
            return

        orig_mode = force_mode if force_mode is not None else stat.S_IMODE(st.st_mode)
        snap_mode = 0o600 if is_environment_json(rel) else (orig_mode | 0o400)
        sig = _stat_signature(st)

        # Cross-snapshot hardlink deduplication for unchanged non-secret files.
        can_dedup = (
            prev_same_dev
            and not is_environment_json(rel)
            and st.st_size >= DEDUP_MIN_BYTES
            and rel in prev_entries
        )
        if can_dedup:
            prev_entry = prev_entries[rel]
            prev_file = prev_data_root / rel  # type: ignore[operator]
            if (
                prev_entry.get("type") == "file"
                and prev_entry.get("src_stat") == sig
                and prev_entry.get("sha256")
                and prev_file.is_file()
                and not prev_file.is_symlink()
            ):
                try:
                    prev_st = os.lstat(prev_file)
                    if prev_st.st_size == st.st_size:
                        if dst.exists() or dst.is_symlink():
                            dst.unlink()
                        os.link(prev_file, dst)
                        entries[rel] = {
                            "type": "file",
                            "size": st.st_size,
                            "mode": orig_mode,
                            "sha256": prev_entry["sha256"],
                            "src_stat": sig,
                        }
                        hardlinked_count += 1
                        total_bytes += st.st_size
                        return
                except OSError:
                    # Fall back to normal copy if hardlink fails (e.g., EMLINK).
                    pass

        try:
            sha256, nbytes = _copy_file_with_sha256(src, dst, mode=snap_mode)
        except FileNotFoundError:
            skipped_transient.append(rel)
            return

        # Re-stat after copy to detect concurrent mutation; if mutated, record post-copy size
        # without trusting src_stat for future dedup.
        try:
            st_after = os.lstat(src)
            stable_sig = sig if _stat_signature(st_after) == sig else None
        except FileNotFoundError:
            stable_sig = None

        entry: dict[str, Any] = {
            "type": "file",
            "size": nbytes,
            "mode": orig_mode,
            "sha256": sha256,
        }
        if stable_sig is not None:
            entry["src_stat"] = stable_sig
        entries[rel] = entry
        copied_count += 1
        total_bytes += nbytes

    # 1. Declarative directory trees: registry/, state/, client/package-state/
    for root_rel in DECLARATIVE_DIRS:
        if not intersects(root_rel):
            continue
        _assert_no_symlink_parents(home, root_rel)
        root_src = home / root_rel
        if root_src.is_symlink():
            raise SnapshotError(f"Declarative root is a symlink: {root_rel}")
        if not root_src.exists():
            continue
        present_roots.append(root_rel)
        try:
            root_st = os.lstat(root_src)
            dirs[root_rel] = stat.S_IMODE(root_st.st_mode)
        except FileNotFoundError:
            continue
        (data_root / root_rel).mkdir(parents=True, exist_ok=True)

        for dirpath, dirnames, filenames in os.walk(root_src, topdown=True, followlinks=False):
            dp = Path(dirpath)
            rel_dir = dp.relative_to(home).as_posix()

            # Prune excluded subdirectories in-place so we don't descend into runtime-instance/ etc.
            kept_dirnames: list[str] = []
            for dname in sorted(dirnames):
                child_rel = f"{rel_dir}/{dname}"
                if not intersects(child_rel):
                    continue
                child_path = dp / dname
                try:
                    cst = os.lstat(child_path)
                except FileNotFoundError:
                    skipped_transient.append(child_rel)
                    continue
                if is_excluded_rel(child_rel, cst.st_mode):
                    skipped_transient.append(child_rel)
                    continue
                if stat.S_ISLNK(cst.st_mode):
                    # Treat symlinked dir as symlink entry, don't walk into it.
                    snapshot_one_file(child_path, child_rel)
                    continue
                dirs[child_rel] = stat.S_IMODE(cst.st_mode)
                (data_root / child_rel).mkdir(parents=True, exist_ok=True)
                kept_dirnames.append(dname)
            dirnames[:] = kept_dirnames

            for fname in sorted(filenames):
                file_rel = f"{rel_dir}/{fname}"
                snapshot_one_file(dp / fname, file_rel)

    # 2. interfaces/*/environment.json (strict 0600 preservation)
    interfaces_dir = home / "interfaces"
    if intersects("interfaces") and interfaces_dir.is_dir() and not interfaces_dir.is_symlink():
        present_roots.append("interfaces/*/environment.json")
        for iface_entry in sorted(interfaces_dir.iterdir()):
            if not iface_entry.is_dir() or iface_entry.is_symlink():
                continue
            env_file = iface_entry / "environment.json"
            if env_file.exists() or env_file.is_symlink():
                rel = f"interfaces/{iface_entry.name}/environment.json"
                snapshot_one_file(env_file, rel, force_mode=0o600)

    # 3. host.json
    host_json = home / "host.json"
    if host_json.exists() or host_json.is_symlink():
        present_roots.append("host.json")
        snapshot_one_file(host_json, "host.json")

    duration_ms = int((time.monotonic() - t0) * 1000)
    manifest: dict[str, Any] = {
        "schema_version": 1,
        "kind": kind,
        "tx_id": tx_id,
        "reason": reason,
        "created_at": iso_utc(),
        "home": str(home),
        "present_roots": present_roots,
        "scopes": list(scopes),
        "stats": {
            "files": copied_count + hardlinked_count,
            "copied": copied_count,
            "hardlinked": hardlinked_count,
            "symlinks": symlink_count,
            "dirs": len(dirs),
            "total_bytes": total_bytes,
            "skipped_transient": len(skipped_transient),
            "duration_ms": duration_ms,
        },
        "dirs": dirs,
        "entries": entries,
    }
    if paired_owner is not None:
        manifest["paired_owner"] = paired_owner
    atomic_write_json(snapshot_dir / "manifest.json", manifest, mode=0o600)
    return manifest


def _atomic_stage_restore_file(src: Path, dst: Path, mode: int) -> None:
    """Copy `src` into a sibling temp file with safe permissions and atomically `os.replace` onto `dst`."""
    dst.parent.mkdir(parents=True, exist_ok=True)
    tmp_name = f"{RESTORE_TMP_PREFIX}{os.getpid()}.{secrets.token_hex(4)}.tmp"
    tmp_path = dst.parent / tmp_name
    # Always create temp file 0600 first so secrets are never briefly world-readable.
    fd = os.open(tmp_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with src.open("rb") as r_handle, os.fdopen(fd, "wb") as w_handle:
            while True:
                chunk = r_handle.read(COPY_CHUNK_BYTES)
                if not chunk:
                    break
                w_handle.write(chunk)
            w_handle.flush()
            os.fsync(w_handle.fileno())
        os.chmod(tmp_path, mode)
        os.replace(tmp_path, dst)
    except Exception:
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def _atomic_replace_symlink(target: str, dst: Path) -> None:
    dst.parent.mkdir(parents=True, exist_ok=True)
    tmp_name = f"{RESTORE_TMP_PREFIX}{os.getpid()}.{secrets.token_hex(4)}.lnk"
    tmp_path = dst.parent / tmp_name
    try:
        os.symlink(target, tmp_path)
        os.replace(tmp_path, dst)
    except Exception:
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def is_publication_path(rel: str) -> bool:
    return ".octopus-publication" in PurePosixPath(rel).parts


def restore_snapshot(
    home: Path, snapshot_dir: Path, *,
    scopes: tuple[str, ...] = (), include_live_runs: bool = False,
) -> dict[str, Any]:
    """Atomically sync declarative state in `home` back to `snapshot_dir`.

    - Never touches `ledger/`, `app-server-control/`, `client/logs/`, `state/runtime-instance/`,
      or publication bookkeeping in existing directories.
    - Preserves transient files in existing directories, but removes the entire
      subtree of a new in-scope directory unless it contains protected live runs.
    - Removes extraneous files/directories added inside declarative roots after snapshot time.
    - Restores `interfaces/*/environment.json` with strict `0600` permissions.
    """
    scopes = normalize_scopes(scopes)

    def selected(rel: str) -> bool:
        # Publication bookkeeping in a pre-existing tree is not configuration.
        return (not is_publication_path(rel)
                and (not scopes or any(rel == scope or rel.startswith(scope + "/") for scope in scopes)))

    def protected(rel: str) -> bool:
        return _live_run(rel) and not include_live_runs and rel not in scopes

    skipped_live_runs: set[str] = set()
    t0 = time.monotonic()
    home = home.resolve()
    manifest_path = snapshot_dir / "manifest.json"
    data_root = snapshot_dir / "data"
    if not manifest_path.is_file() or not data_root.is_dir():
        raise SnapshotError(f"Invalid snapshot directory: {snapshot_dir}")

    manifest = read_json(manifest_path)
    captured = normalize_scopes(manifest.get("scopes", []))
    if captured:
        scopes = scopes or captured
        if not all(any(rel == limit or rel.startswith(limit + "/") for limit in captured) for rel in scopes):
            raise SnapshotError("Restore scope exceeds the captured snapshot scope")

    entries: dict[str, dict[str, Any]] = manifest.get("entries", {})
    dirs: dict[str, int] = manifest.get("dirs", {})

    # Validate all manifest paths upfront before mutating anything.
    for rel in list(dirs.keys()) + list(entries.keys()):
        if (not is_allowed_declarative_rel(rel) or is_excluded_rel(rel)
                or PurePosixPath(rel).as_posix() != rel):
            raise SnapshotError(f"Refusing to restore disallowed path from manifest: {rel}")

    for rel in [*scopes, *DECLARATIVE_DIRS, *dirs, *entries]:
        if selected(rel):
            _assert_no_symlink_parents(home, rel)
    for rel in entries:
        if selected(rel):
            _assert_no_symlink_parents(data_root, rel)

    restored_files = 0
    unchanged_files = 0
    chmod_only_files = 0
    restored_symlinks = 0
    removed_files = 0
    removed_dirs = 0
    env_files_verified = 0

    # 1. Ensure all snapshot directories exist (shallowest first).
    for rel_dir in sorted(dirs.keys(), key=lambda p: (p.count("/"), p)):
        if not selected(rel_dir):
            continue
        dst_dir = home / rel_dir
        if dst_dir.is_symlink() or (dst_dir.exists() and not dst_dir.is_dir()):
            raise SnapshotError(f"Restore directory has conflicting type: {rel_dir}")
        if not protected(rel_dir):
            dst_dir.mkdir(parents=True, exist_ok=True)

    # 2. Restore files and symlinks atomically.
    for rel in sorted(entries.keys()):
        if not selected(rel):
            continue
        meta = entries[rel]
        dst = home / rel
        etype = meta.get("type")
        if etype == "symlink":
            target = meta["target"]
            if dst.is_symlink() and os.readlink(dst) == target:
                unchanged_files += 1
            elif protected(rel):
                skipped_live_runs.add(rel)
            else:
                if dst.is_dir() and not dst.is_symlink():
                    dst.rmdir()  # Never erase descendants of a conflicting directory.
                _atomic_replace_symlink(target, dst)
                restored_symlinks += 1
            continue

        if etype != "file":
            raise SnapshotError(f"Invalid snapshot entry type: {rel}")

        target_mode = 0o600 if is_environment_json(rel) else int(meta.get("mode", 0o600))
        try:
            current = dst.lstat()
            same_content = (stat.S_ISREG(current.st_mode)
                            and current.st_size == meta["size"]
                            and _file_sha256(dst) == meta["sha256"])
        except FileNotFoundError:
            current, same_content = None, False
        if same_content and stat.S_IMODE(current.st_mode) == target_mode:
            unchanged_files += 1
        elif protected(rel):
            skipped_live_runs.add(rel)
        elif same_content:
            os.chmod(dst, target_mode)
            chmod_only_files += 1
        else:
            src = data_root / rel
            if src.is_symlink() or not src.is_file() or _file_sha256(src) != meta["sha256"]:
                raise SnapshotError(f"Snapshot data missing or corrupt: {rel}")
            if dst.is_dir() and not dst.is_symlink():
                dst.rmdir()
            _atomic_stage_restore_file(src, dst, mode=target_mode)
            restored_files += 1
        if is_environment_json(rel):
            env_files_verified += 1

    # 3. Remove extraneous files and directories inside declarative trees.
    for root_rel in DECLARATIVE_DIRS:
        root_dst = home / root_rel
        if not root_dst.is_dir() or root_dst.is_symlink():
            continue
        if not selected(root_rel) and not any(scope.startswith(root_rel + "/") for scope in scopes):
            continue

        # Walk top-down to avoid descending into excluded runtime subtrees.
        walked = []
        for dirpath, dirnames, filenames in os.walk(root_dst, followlinks=False):
            dp = Path(dirpath)
            rel_dir = dp.relative_to(home).as_posix()
            candidates = [
                name for name in dirnames if not is_excluded_rel(f"{rel_dir}/{name}")
                and name != ".octopus-publication"
                and (selected(f"{rel_dir}/{name}")
                     or any(scope.startswith(f"{rel_dir}/{name}/") for scope in scopes))
            ]
            # Even a malformed run path that is now a directory must stay
            # untouched when protected by the live-run default.
            dirnames[:] = [name for name in candidates if not protected(f"{rel_dir}/{name}")]
            walked.append((dp, rel_dir, candidates, filenames))

        for dp, rel_dir, dirnames, filenames in reversed(walked):
            for fname in filenames:
                file_rel = f"{rel_dir}/{fname}"
                fpath = dp / fname
                try:
                    fst = os.lstat(fpath)
                except FileNotFoundError:
                    continue
                if is_excluded_rel(file_rel, fst.st_mode):
                    continue
                if file_rel in entries or not selected(file_rel):
                    continue
                if protected(file_rel):
                    skipped_live_runs.add(file_rel)
                else:
                    try:
                        fpath.unlink()
                        removed_files += 1
                    except FileNotFoundError:
                        pass

            for dname in dirnames:
                child_rel = f"{rel_dir}/{dname}"
                cpath = dp / dname
                try:
                    cst = os.lstat(cpath)
                except FileNotFoundError:
                    continue
                if is_excluded_rel(child_rel, cst.st_mode):
                    continue
                if not selected(child_rel):
                    continue
                if protected(child_rel) and child_rel not in dirs and child_rel not in entries:
                    skipped_live_runs.add(child_rel)
                    continue
                if stat.S_ISLNK(cst.st_mode):
                    if child_rel not in entries:
                        cpath.unlink()
                        removed_files += 1
                elif child_rel not in dirs:
                    try:
                        cpath.rmdir()
                        removed_dirs += 1
                    except OSError as exc:
                        if exc.errno == errno.ENOENT:
                            continue
                        if exc.errno not in (errno.ENOTEMPTY, errno.EEXIST):
                            raise
                        if any(path.startswith(child_rel + "/") for path in skipped_live_runs):
                            continue
                        # This entire subtree is new and in scope. Its remaining
                        # transient files must not keep a descriptor-less registry
                        # entry alive. rmtree does not follow descendant symlinks.
                        extra_dirs = 1
                        extra_files = 0
                        for directory, names, files in os.walk(cpath, followlinks=False):
                            extra_dirs += sum(not (Path(directory) / name).is_symlink() for name in names)
                            extra_files += len(files) + sum((Path(directory) / name).is_symlink() for name in names)
                        shutil.rmtree(cpath)
                        removed_dirs += extra_dirs
                        removed_files += extra_files

    # 4. Prune extraneous interfaces/*/environment.json (only environment.json, never interface data).
    interfaces_dir = home / "interfaces"
    if interfaces_dir.is_dir() and not interfaces_dir.is_symlink():
        for iface_entry in sorted(interfaces_dir.iterdir()):
            if not iface_entry.is_dir() or iface_entry.is_symlink():
                continue
            env_file = iface_entry / "environment.json"
            if env_file.exists() or env_file.is_symlink():
                rel = f"interfaces/{iface_entry.name}/environment.json"
                if selected(rel) and rel not in entries:
                    env_file.unlink()
                    removed_files += 1

    # 5. Prune extraneous host.json if it did not exist at snapshot time.
    if selected("host.json") and "host.json" not in entries:
        host_json = home / "host.json"
        if host_json.exists() or host_json.is_symlink():
            host_json.unlink()
            removed_files += 1

    duration_ms = int((time.monotonic() - t0) * 1000)
    return {
        "restored_files": restored_files,
        "unchanged_files": unchanged_files,
        "chmod_only_files": chmod_only_files,
        "restored_symlinks": restored_symlinks,
        "removed_files": removed_files,
        "removed_dirs": removed_dirs,
        "env_files_chmod_0600": env_files_verified,
        "duration_ms": duration_ms,
        "scopes": list(scopes),
        "include_live_runs": include_live_runs,
        "skipped_live_runs": sorted(skipped_live_runs),
        "warnings": (["Changed live run records were preserved; see skipped_live_runs."]
                     if skipped_live_runs else []),
    }


def list_snapshots(snapshots_dir: Path) -> list[dict[str, Any]]:
    """Return snapshots sorted newest-first."""
    if not snapshots_dir.is_dir():
        return []
    found: list[tuple[str, str, dict[str, Any]]] = []
    for child in snapshots_dir.iterdir():
        if not child.is_dir() or child.is_symlink():
            continue
        manifest_path = child / "manifest.json"
        created_at = ""
        manifest: dict[str, Any] = {}
        if manifest_path.is_file():
            try:
                manifest = read_json(manifest_path)
                created_at = str(manifest.get("created_at", ""))
            except Exception:
                manifest = {}
        found.append(
            (
                created_at,
                child.name,
                {
                    "tx_id": manifest.get("tx_id") or child.name,
                    "dir": str(child),
                    "created_at": created_at,
                    "reason": manifest.get("reason", ""),
                    "home": manifest.get("home", ""),
                    "stats": manifest.get("stats", {}),
                },
            )
        )
    found.sort(key=lambda item: (item[0], item[1]), reverse=True)
    return [item[2] for item in found]


def rotate_snapshots(
    snapshots_dir: Path,
    max_keep: int = DEFAULT_MAX_SNAPSHOTS,
    protected_tx_ids: set[str] | None = None,
) -> list[str]:
    """Keep at most `max_keep` snapshots (newest first), while always preserving protected tx_ids."""
    protected = set(protected_tx_ids or ())
    snaps = list_snapshots(snapshots_dir)
    present_protected = {s["tx_id"] for s in snaps if s["tx_id"] in protected}
    unprotected_budget = max(0, max_keep - len(present_protected))
    removed: list[str] = []
    kept_unprotected = 0
    for snap in snaps:
        tx_id = snap["tx_id"]
        if tx_id in present_protected:
            continue
        if kept_unprotected < unprotected_budget:
            kept_unprotected += 1
            continue
        snap_path = Path(snap["dir"])
        if snap_path.is_dir():
            shutil.rmtree(snap_path)
            removed.append(tx_id)
    return removed
