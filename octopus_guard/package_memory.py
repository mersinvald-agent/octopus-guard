"""Narrow read-only classification of runtime memory in a package check."""
from __future__ import annotations

import json
import os
import re
import stat
from contextlib import ExitStack
from datetime import date
from pathlib import Path

PACKAGE = "driver.system_room"
OWNER = "artifact-system-library"
TARGET = f"artifact/{OWNER}"
MEMORY_ID = r"memory-[0-9]{8}t[0-9]{6}z-[a-z0-9][a-z0-9-]{0,127}-[0-9a-f]{8}"
ENTRY = re.compile(rf"entries/({MEMORY_ID})\.json")
CORRECTION = re.compile(rf"corrections/({MEMORY_ID})/({MEMORY_ID})\.json")
USAGE = re.compile(rf"usage/({MEMORY_ID})/([0-9]{{4}}-[0-9]{{2}}-[0-9]{{2}})\.json")
SHA = re.compile(r"[0-9a-f]{64}")
LIMIT = 16 * 1024 * 1024


def _unique_object(pairs):
    value = dict(pairs)
    if len(value) != len(pairs):
        raise ValueError("duplicate JSON key")
    return value


def _invalid_constant(_):
    raise ValueError("invalid JSON constant")


def _read_json_at(home: Path, relative: str):
    # Walk by directory descriptor: reject symlinks at every step, including
    # intermediate directories, without a resolve/open race.
    parts = relative.split("/")
    if any(p in {"", ".", ".."} for p in parts):
        raise ValueError("noncanonical path")
    with ExitStack() as cleanup:
        flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_DIRECTORY

        def opened(path, flags, parent=None):
            fd = os.open(path, flags, dir_fd=parent)
            cleanup.callback(os.close, fd)
            return fd

        parent = opened(home, flags)
        for part in parts[:-1]:
            parent = opened(part, flags, parent)
        fd = opened(parts[-1], os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, parent)
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_size > LIMIT:
            raise ValueError("not a bounded regular file")
        with os.fdopen(fd, "rb", closefd=False) as stream:
            data = stream.read(LIMIT + 1)
        after = os.fstat(fd)
        if len(data) > LIMIT or (info.st_size, info.st_mtime_ns, info.st_ctime_ns) != (
            after.st_size, after.st_mtime_ns, after.st_ctime_ns,
        ):
            raise ValueError("file changed during inspection")
        return json.loads(data.decode("utf-8"), object_pairs_hook=_unique_object,
                          parse_constant=_invalid_constant), stat.S_IMODE(after.st_mode)


def _string(value):
    return isinstance(value, str) and bool(value.strip())


def _strings(value):
    return isinstance(value, list) and bool(value) and all(map(_string, value))


def _revision(value):
    return isinstance(value, str) and bool(SHA.fullmatch(value))


def _reference(value, expected, *, by=False):
    keys = {"id", "revision", "scope_ee_ids"} | ({"saved_at", "title"} if by else set())
    return (isinstance(value, dict) and value.keys() == keys
            and value["id"] == expected and _revision(value["revision"])
            and _strings(value["scope_ee_ids"])
            and (not by or (_string(value["saved_at"]) and _string(value["title"]))))


def _valid_memory(relative, value):
    if not isinstance(value, dict) or type(value.get("schema_version")) is not int or value["schema_version"] != 1:
        return False
    if match := ENTRY.fullmatch(relative):
        content, scope = value.get("content"), value.get("scope")
        return (value.keys() == {"schema_version", "id", "state", "selection", "content",
                                 "scope", "title", "description", "applicability"}
                and value["id"] == match[1] and value["state"] in ("active", "withdrawn")
                and value["selection"] == {}
                and all(_string(value[key]) for key in ("title", "description", "applicability"))
                and isinstance(scope, dict) and scope.keys() == {"ee_ids"} and _strings(scope["ee_ids"])
                and isinstance(content, dict) and {"text"} <= content.keys() <= {"text", "evidence"}
                and _string(content["text"]) and isinstance(content.get("evidence", []), list))
    if match := CORRECTION.fullmatch(relative):
        return (value.keys() == {"schema_version", "corrected", "by"} and match[1] != match[2]
                and _reference(value["corrected"], match[1]) and _reference(value["by"], match[2], by=True))
    if match := USAGE.fullmatch(relative):
        return (value.keys() == {"schema_version", "entry_id", "day", "revision", "run"}
                and value["entry_id"] == match[1] and value["day"] == date.fromisoformat(match[2]).isoformat()
                and _revision(value["revision"]) and _string(value["run"]))
    return False


def _receipt_paths(entries):
    if not isinstance(entries, list) or not entries:
        raise ValueError("missing file inventory")
    files = {}
    for file in entries:
        path = file.get("path") if isinstance(file, dict) else None
        if (not isinstance(path, str) or any(p in {"", ".", ".."} for p in path.split("/"))
                or path in files or not _revision(file.get("sha256"))
                or type(file.get("mode")) is not int or not 0 <= file["mode"] <= 0o7777):
            raise ValueError("invalid receipt file inventory")
        files[path] = file["mode"]
    return files


def ignored_runtime_memory(home: Path, report: dict) -> tuple[list[dict], str | None]:
    """Return classified rows only if *every* reported problem is runtime memory."""
    if (report.get("ok") is not False or type(report.get("schema_version")) is not int
            or report["schema_version"] != 1 or report.get("issues") != []
            or report.get("transfers") != [] or not isinstance(report.get("packages"), list)):
        return [], "not a drift-only v1 package report"

    rows = {}
    seen_ids = set()
    for package in report["packages"]:
        pkg_id = package.get("id") if isinstance(package, dict) else None
        if (not _string(pkg_id) or pkg_id in seen_ids or package.get("receipt_state") != "valid"
                or package.get("issues") != [] or not isinstance(package.get("files"), list)):
            return [], "invalid receipt state or package issues"
        seen_ids.add(pkg_id)
        for row in package["files"]:
            path = row.get("path") if isinstance(row, dict) else None
            if (pkg_id != PACKAGE or not isinstance(path, str) or path in rows
                    or row.get("registry_kind") != "artifact" or row.get("owner") != OWNER
                    or row.get("reason") != "modified"
                    or not any(pattern.fullmatch(path) for pattern in (ENTRY, CORRECTION, USAGE))):
                return [], "drift outside existing runtime memory JSON"
            rows[path] = row
    if not rows:
        return [], "no runtime memory drift rows"

    try:
        receipt, _ = _read_json_at(home, f"client/package-state/receipts/{PACKAGE}.json")
        if (not isinstance(receipt, dict) or receipt.get("schema") != "octopus.local_package_receipt"
                or type(receipt.get("schema_version")) is not int or receipt["schema_version"] != 2
                or receipt.get("package_id") != PACKAGE or not isinstance(receipt.get("members"), list)
                or not all(isinstance(member, dict) for member in receipt["members"])):
            raise ValueError("invalid receipt")
        members = [m for m in receipt["members"] if m.get("registry_kind") == "artifact" and m.get("owner") == OWNER]
        if len(members) != 1 or members[0].get("target") != TARGET:
            raise ValueError("ambiguous artifact receipt")
        shipped = _receipt_paths(members[0].get("source_files"))
        materialized = _receipt_paths(members[0].get("materialized_files"))
        if "artifact.json" not in shipped or not shipped.keys() <= materialized.keys():
            raise ValueError("incomplete shipped inventory")
    except (OSError, ValueError, RecursionError):
        return [], "runtime memory receipt unreadable or incomplete"

    for path in rows:
        if path in shipped or path not in materialized or materialized[path] & 0o7111:
            return [], "runtime memory path is shipped, unreceipted or executable"
        try:
            value, mode = _read_json_at(home, f"registry/{TARGET}/{path}")
            if mode != materialized[path] or not _valid_memory(path, value):
                return [], "runtime memory file mode or schema differs from contract"
        except (OSError, ValueError, RecursionError):
            return [], "runtime memory file missing, unreadable or invalid JSON"
    return [{"package_id": PACKAGE, **row} for row in rows.values()], None
