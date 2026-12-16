"""Verified, immutable-by-convention binary bundles; never install into live paths."""
from __future__ import annotations

import hashlib
import os
import re
import shutil
import stat
import tempfile
from pathlib import Path, PurePosixPath

from .config import atomic_write_json, iso_utc, read_json


def _tag(directory, tag):
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,79}", tag):
        raise ValueError("invalid bundle tag")
    return directory / tag


def _rel(name):
    p = PurePosixPath(name)
    if (not p.parts or p.is_absolute() or ".." in p.parts or str(p) != name
            or any(part in {".git", "environment.json", "ledger"} or part.endswith(".token")
                   for part in p.parts)):
        raise ValueError("unsafe or credential-bearing bundle path")
    return p


def _entry(root, name):
    path = root
    for part in _rel(name).parts:
        path = path / part
        if path.is_symlink():
            raise ValueError(f"symlink not supported in bundle: {name}")
    return path


def _file(root, name):
    path = _entry(root, name)
    if not path.is_file():
        raise ValueError(f"missing regular file: {name}")
    return path


def _identity(path):
    st = path.stat()
    return (st.st_dev, st.st_ino, st.st_mode, st.st_size, st.st_mtime_ns, st.st_ctime_ns)


def _sha(path):
    digest = hashlib.sha256()
    with path.open("rb") as f:
        for data in iter(lambda: f.read(1024 * 1024), b""):
            digest.update(data)
    return digest.hexdigest()


def verify_inventory(root, manifest):
    version = manifest.get("schema_version")
    files = manifest.get("files")
    dirs = manifest.get("dirs")
    if (type(version) is not int or version not in (1, 2) or not isinstance(files, dict)
            or (version == 1 and (not files or "dirs" in manifest))
            or (version == 2 and (not isinstance(dirs, dict) or not (files or dirs)))):
        raise ValueError("invalid bundle manifest")
    if root.is_symlink() or not root.is_dir():
        raise ValueError("bundle generation directory missing or symlink")

    actual_files, actual_dirs = set(), set()
    for item in root.rglob("*"):
        rel = item.relative_to(root).as_posix()
        (actual_dirs if not item.is_symlink() and item.is_dir() else actual_files).add(rel)
    if actual_files != files.keys():
        raise ValueError("bundle file inventory differs from manifest")
    if version == 2:
        if actual_dirs != dirs.keys():
            raise ValueError("bundle directory inventory differs from manifest")
        for name, mode in dirs.items():
            if type(mode) is not int or stat.S_IMODE(_entry(root, name).stat().st_mode) != mode:
                raise ValueError(f"bundle directory mode mismatch: {name}")
    # Legacy v1 is readable, but made no claim about directory inventory.
    for name, entry in files.items():
        src = _file(root, name)
        st = src.stat()
        if (st.st_size != entry["size"] or stat.S_IMODE(st.st_mode) != entry["mode"]
                or _sha(src) != entry["sha256"]):
            raise ValueError(f"bundle mismatch: {name}")


def _verify(path, tag):
    if path.is_symlink() or (path / "manifest.json").is_symlink():
        raise ValueError("symlink bundle")
    data = read_json(path / "manifest.json")
    if not isinstance(data, dict) or data.get("tag") != tag:
        raise ValueError("invalid bundle manifest")
    verify_inventory(path / "files", data)
    files = data["files"]
    return {"ok": True, "tag": tag, "files": len(files),
            "dirs": len(data["dirs"]) if data["schema_version"] == 2 else None,
            "bytes": sum(e["size"] for e in files.values())}


def verify_bundle(directory, tag):
    return _verify(_tag(directory, tag), tag)


def capture_bundle(directory, tag, root, includes):
    target = _tag(directory, tag)
    directory.mkdir(parents=True, exist_ok=True, mode=0o700)
    if target.exists() or target.is_symlink():
        raise ValueError("bundle tag already exists; use a new version tag")
    root = root.resolve()
    stage = Path(tempfile.mkdtemp(prefix=".snapshot-", dir=directory))
    try:
        includes = list(includes)
        sources, directories = {}, {}
        for name in includes:
            rel = _rel(name)
            base = _entry(root, name)
            for parent in reversed(rel.parents):
                if parent.parts:
                    directories[parent.as_posix()] = _entry(root, parent.as_posix())
            for item in [base, *base.rglob("*")] if base.is_dir() else [base]:
                key = item.relative_to(root).as_posix()
                source = _entry(root, key)
                if source.is_dir():
                    directories[key] = source
                else:
                    sources[key] = _file(root, key)
        before = {name: _identity(src) for name, src in {**sources, **directories}.items()}
        dest = stage / "files"
        dest.mkdir()
        for name in sorted(directories, key=lambda r: (r.count("/"), r)):
            (dest / name).mkdir()
        entries = {}
        for name, src in sorted(sources.items()):
            dst = dest / name
            shutil.copy2(src, dst)
            st = dst.stat()
            entries[name] = {"size": st.st_size, "mode": stat.S_IMODE(st.st_mode), "sha256": _sha(dst)}
        dirs = {name: stat.S_IMODE(before[name][2]) for name in directories}
        for name in sorted(dirs, key=lambda r: (r.count("/"), r), reverse=True):
            (dest / name).chmod(dirs[name])
        atomic_write_json(stage / "manifest.json", {
            "schema_version": 2, "tag": tag, "created_at": iso_utc(),
            "includes": includes, "files": entries, "dirs": dirs,
        }, mode=0o600)
        result = _verify(stage, tag)
        for name, src in sources.items():
            if _identity(src) != before[name] or _sha(src) != entries[name]["sha256"] or _identity(src) != before[name]:
                raise ValueError(f"source changed during capture: {name}")
        for name, src in directories.items():
            if _identity(src) != before[name]:
                raise ValueError(f"source directory changed during capture: {name}")
        stage.rename(target)
        return result
    finally:
        if stage.exists():
            shutil.rmtree(stage)


def stage_bundle(directory, tag, destination):
    """Materialize and verify a candidate generation in a new offline directory."""
    source = _tag(directory, tag)
    _verify(source, tag)
    if destination.exists() or destination.is_symlink():
        raise ValueError("staging destination already exists")
    stage = Path(tempfile.mkdtemp(prefix=".restore-", dir=destination.parent))
    try:
        shutil.copytree(source, stage, dirs_exist_ok=True, symlinks=True)
        result = _verify(stage, tag)
        stage.rename(destination)
        return {**result, "destination": str(destination)}
    finally:
        if stage.exists():
            shutil.rmtree(stage)
