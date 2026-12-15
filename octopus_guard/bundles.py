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


def _file(root, name):
    path = root
    for part in _rel(name).parts:
        path = path / part
        if path.is_symlink():
            raise ValueError(f"symlink not supported in bundle: {name}")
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


def _verify(path, tag):
    if path.is_symlink() or (path / "files").is_symlink() or (path / "manifest.json").is_symlink():
        raise ValueError("symlink bundle")
    data = read_json(path / "manifest.json")
    files = data["files"]
    if data["schema_version"] != 1 or data["tag"] != tag or not isinstance(files, dict) or not files:
        raise ValueError("invalid bundle manifest")
    root = path / "files"
    for name, entry in files.items():
        src = _file(root, name)
        st = src.stat()
        if (st.st_size != entry["size"] or stat.S_IMODE(st.st_mode) != entry["mode"]
                or _sha(src) != entry["sha256"]):
            raise ValueError(f"bundle mismatch: {name}")
    actual = {p.relative_to(root).as_posix() for p in root.rglob("*") if p.is_symlink() or not p.is_dir()}
    if actual != files.keys():
        raise ValueError("bundle inventory differs from manifest")
    return {"ok": True, "tag": tag, "files": len(files), "bytes": sum(e["size"] for e in files.values())}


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
        sources = {}
        for name in includes:
            rel = _rel(name)
            base = root / rel
            if base.resolve() != base or base.is_symlink():
                raise ValueError(f"symlink not supported: {name}")
            items = list(base.rglob("*")) if base.is_dir() else [base]
            if not items:
                raise ValueError(f"empty bundle input: {name}")
            for item in items:
                key = item.relative_to(root).as_posix()
                _rel(key)
                if item.is_dir() and not item.is_symlink():
                    continue
                sources[key] = _file(root, key)
        before = {name: _identity(src) for name, src in sources.items()}
        entries = {}
        for name, src in sorted(sources.items()):
            dst = stage / "files" / name
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(src, dst)
            st = dst.stat()
            entries[name] = {"size": st.st_size, "mode": stat.S_IMODE(st.st_mode), "sha256": _sha(dst)}
        atomic_write_json(stage / "manifest.json", {
            "schema_version": 1, "tag": tag, "created_at": iso_utc(),
            "includes": list(includes), "files": entries,
        }, mode=0o600)
        result = _verify(stage, tag)
        for name, src in sources.items():
            if _identity(src) != before[name] or _sha(src) != entries[name]["sha256"] or _identity(src) != before[name]:
                raise ValueError(f"source changed during capture: {name}")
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
