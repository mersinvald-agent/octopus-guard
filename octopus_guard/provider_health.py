"""Read-only provider crash-loop, cursor-lag, and poison-pill detection plus guarded quarantine."""

from __future__ import annotations

import json
import os
import re
import secrets
import sqlite3
import stat
import time
from pathlib import Path
from typing import Any, Callable, Sequence

from .config import (
    append_jsonl,
    default_state_dir,
    ensure_secure_dir,
    iso_utc,
    utc_now,
)
from .stalls import (
    DIGEST,
    PROVIDER,
    RUN,
    ledger,
    obj,
    payload,
    processes,
    read_object,
    read_optional,
)
from .telegram import redact_alert

DEFAULT_CRASH_WINDOW_SECONDS = 3600
DEFAULT_CRASH_PID_THRESHOLD = 3
DEFAULT_CRASH_FATAL_THRESHOLD = 2
DEFAULT_CURSOR_LAG_AGE_SECONDS = 900
DEFAULT_CURSOR_LAG_SEQ_THRESHOLD = 200
DEFAULT_DEFERRED_AGE_SECONDS = 300
DEFAULT_ACTIVE_TURN_GRACE_SECONDS = 1800

MOVEMENTS_TAIL_BYTES = 65536
STDERR_TAIL_BYTES = 16384
MAX_STDERR_LOGS_SCANNED = 512
MAX_DEFERRED_FILES_SCANNED = 4096
MAX_EMITTED_ERROR_FILES_SCANNED = 256
MAX_STDERR_TAIL_LINES = 15
MAX_STDERR_TAIL_CHARS = 1200

PROVIDER_IFACE_RE = re.compile(r"^world_provider_[A-Za-z0-9_-]{1,150}$")
STDERR_FILENAME_RE = re.compile(r"^interface-life\.stderr\.(\d+)\.(\d+)\.(\d+)\.log$")
DEFERRED_FILENAME_RE = re.compile(r"^([1-9][0-9]{0,18})\.json$")
EMITTED_ERROR_ARTIFACT_RE = re.compile(r"^turn_error-[a-f0-9]{64}\.artifact\.json$")

FATAL_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("provider_life_failed", re.compile(r"octopus-provider-[A-Za-z0-9_.-]+-life failed:")),
    ("resume_queued_movement", re.compile(r"provider could not resume queued movement", re.IGNORECASE)),
    ("exited_with", re.compile(r"\bexited with\b", re.IGNORECASE)),
    ("rust_panic", re.compile(r"(?:panicked at|\bpanic:|thread '[^']+' panicked)")),
    ("failed_closed", re.compile(r"\bFailedClosed\b")),
    ("fatal_error", re.compile(r"\bfatal error\b", re.IGNORECASE)),
    ("crash_signal", re.compile(r"\b(?:SIGSEGV|SIGABRT|SIGBUS)\b")),
)


def is_home_provider(interface_id: str) -> bool:
    return bool(PROVIDER_IFACE_RE.fullmatch(interface_id)) and "_home_" in interface_id


def _discover_provider_interfaces(
    home: Path,
    *,
    include_all_providers: bool = False,
    provider_interfaces: Sequence[str] | None = None,
) -> list[str]:
    interfaces_dir = home / "interfaces"
    if not interfaces_dir.is_dir():
        return []

    if provider_interfaces is not None:
        selected: list[str] = []
        for name in provider_interfaces:
            if not isinstance(name, str) or not PROVIDER_IFACE_RE.fullmatch(name):
                raise ValueError(f"invalid provider interface id: {name!r}")
            if (interfaces_dir / name).is_dir() and name not in selected:
                selected.append(name)
        return sorted(selected)

    found: list[str] = []
    try:
        entries = list(interfaces_dir.iterdir())
    except OSError:
        return []
    for entry in entries:
        name = entry.name
        if not PROVIDER_IFACE_RE.fullmatch(name):
            continue
        if not include_all_providers and not is_home_provider(name):
            continue
        try:
            if entry.is_dir() and not entry.is_symlink():
                found.append(name)
        except OSError:
            continue
    return sorted(found)


def _read_tail_bytes(path: Path, max_bytes: int) -> tuple[bytes, os.stat_result] | tuple[None, None]:
    try:
        if path.resolve() != path:
            return None, None
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError:
        return None, None
    try:
        with os.fdopen(fd, "rb") as stream:
            info = os.fstat(stream.fileno())
            if not stat.S_ISREG(info.st_mode):
                return None, None
            if info.st_size > max_bytes:
                stream.seek(info.st_size - max_bytes)
            return stream.read(max_bytes), info
    except OSError:
        return None, None


def _extract_tail_text(raw: bytes) -> str:
    text = raw.decode("utf-8", errors="replace").strip()
    if not text:
        return ""
    lines = text.splitlines()[-MAX_STDERR_TAIL_LINES:]
    joined = "\n".join(lines)
    if len(joined) > MAX_STDERR_TAIL_CHARS:
        joined = joined[-MAX_STDERR_TAIL_CHARS:]
    return redact_alert(joined)


def _scan_fatal_patterns(text: str) -> list[str]:
    matches: list[str] = []
    for label, pattern in FATAL_PATTERNS:
        if pattern.search(text):
            matches.append(label)
    return matches


def _read_movements_tail(
    home: Path,
    tail_bytes: int = MOVEMENTS_TAIL_BYTES,
) -> tuple[int | None, int | None, list[dict[str, Any]]]:
    """Read only the last ~64 KiB of ledger/movements.jsonl; never scan the full file."""
    path = home / "ledger" / "movements.jsonl"
    raw, info = _read_tail_bytes(path, tail_bytes)
    if raw is None or info is None:
        return None, None, []

    lines = raw.splitlines()
    # If we sought past byte 0, the first line fragment is likely truncated.
    if info.st_size > len(raw) and lines:
        lines = lines[1:]

    records: list[dict[str, Any]] = []
    tail_seq: int | None = None
    tail_recorded_ms: int | None = None
    for line in lines:
        line = line.strip()
        if not line:
            continue
        try:
            doc = json.loads(line)
        except (ValueError, UnicodeDecodeError):
            continue
        if not isinstance(doc, dict):
            continue
        seq = doc.get("seq")
        if type(seq) is not int or seq < 0:
            continue
        records.append(doc)
        if tail_seq is None or seq > tail_seq:
            tail_seq = seq
            rec_ms = doc.get("recorded_at_unix_ms")
            tail_recorded_ms = rec_ms if type(rec_ms) is int and rec_ms > 0 else None
    return tail_seq, tail_recorded_ms, records


def _extract_digest_hex(value: Any) -> str | None:
    if isinstance(value, str) and DIGEST.fullmatch(value):
        return value
    if isinstance(value, list) and len(value) == 32 and all(type(b) is int and 0 <= b <= 255 for b in value):
        return bytes(value).hex()
    return None


def _is_terminal_turn_error_payload(doc: dict[str, Any], source_seq: int) -> bool:
    if not isinstance(doc, dict):
        return False
    if doc.get("will_retry") is not False:
        return False
    details = obj(doc.get("additional_details"))
    recorded_seq = details.get("source_movement_seq")
    if type(recorded_seq) is int and recorded_seq == source_seq:
        return True
    top_seq = doc.get("source_movement_seq")
    return type(top_seq) is int and top_seq == source_seq


def _find_terminal_turn_error(
    home: Path,
    iface: str,
    seq: int,
    db: sqlite3.Connection | None,
    tail_records: list[dict[str, Any]],
) -> dict[str, Any] | None:
    # 1. Fast indexed read-only SQLite lookup (idx_mv_from).
    if db is not None:
        try:
            rows = db.execute(
                """SELECT seq, artifact_content FROM movements
                WHERE from_kind = 'interface' AND from_id = ? AND seq > ?
                  AND artifact_label = 'turn.error'
                ORDER BY seq DESC LIMIT 256""",
                (iface, seq),
            ).fetchall()
        except sqlite3.Error:
            rows = []
        for err_seq, content_digest in rows:
            doc = payload(home, content_digest, "turn.error")
            if _is_terminal_turn_error_payload(doc, seq):
                return {
                    "source": "ledger_index",
                    "error_seq": err_seq,
                    "message": redact_alert(str(doc.get("message", "")))[:300],
                }

    # 2. Bounded scan of interfaces/<iface>/emitted/turn_error-*.artifact.json.
    emitted_dir = home / "interfaces" / iface / "emitted"
    if emitted_dir.is_dir() and emitted_dir.resolve() == emitted_dir:
        artifacts: list[tuple[int, Path]] = []
        try:
            for entry in emitted_dir.iterdir():
                if not EMITTED_ERROR_ARTIFACT_RE.fullmatch(entry.name):
                    continue
                try:
                    st = entry.lstat()
                    if stat.S_ISREG(st.st_mode):
                        artifacts.append((st.st_mtime_ns, entry))
                except OSError:
                    continue
        except OSError:
            artifacts = []
        artifacts.sort(key=lambda item: item[0], reverse=True)
        for _, art_path in artifacts[:MAX_EMITTED_ERROR_FILES_SCANNED]:
            art_doc, _ = read_optional(art_path, limit=1024 * 1024)
            if not art_doc or art_doc.get("label") != "turn.error":
                continue
            payload_hash = art_doc.get("payload_content_hash")
            if not isinstance(payload_hash, str) or not DIGEST.fullmatch(payload_hash):
                continue
            payload_path = emitted_dir / f"turn_error-{payload_hash}.payload"
            payload_doc, _ = read_optional(payload_path, limit=2 * 1024 * 1024)
            if payload_doc and _is_terminal_turn_error_payload(payload_doc, seq):
                return {
                    "source": "emitted",
                    "artifact": art_path.name,
                    "message": redact_alert(str(payload_doc.get("message", "")))[:300],
                }

    # 3. Fallback: inspect movements.jsonl tail records (works without sqlite index).
    for rec in reversed(tail_records):
        rec_seq = rec.get("seq")
        if type(rec_seq) is not int or rec_seq <= seq:
            continue
        if obj(rec.get("from")).get("Interface") != iface:
            continue
        artifact = obj(rec.get("artifact"))
        label = artifact.get("label") or rec.get("artifact_label")
        if label != "turn.error":
            continue
        digest = _extract_digest_hex(artifact.get("content") or rec.get("artifact_content"))
        if digest:
            doc = payload(home, digest, "turn.error")
            if _is_terminal_turn_error_payload(doc, seq):
                return {
                    "source": "movements_tail",
                    "error_seq": rec_seq,
                    "message": redact_alert(str(doc.get("message", "")))[:300],
                }
    return None


def detect_provider_crash_loops(
    home: Path,
    *,
    now: float | None = None,
    window_seconds: int = DEFAULT_CRASH_WINDOW_SECONDS,
    pid_threshold: int = DEFAULT_CRASH_PID_THRESHOLD,
    fatal_threshold: int = DEFAULT_CRASH_FATAL_THRESHOLD,
    include_all_providers: bool = False,
    provider_interfaces: Sequence[str] | None = None,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Detect provider crash/coma cycles from interface-life.stderr.<unix_ns>.<pid>.<counter>.log."""
    now_ts = time.time() if now is None else float(now)
    cutoff = now_ts - max(1, int(window_seconds))
    ifaces = _discover_provider_interfaces(
        home,
        include_all_providers=include_all_providers,
        provider_interfaces=provider_interfaces,
    )

    incidents: list[dict[str, Any]] = []
    inspected: dict[str, Any] = {}

    for iface in ifaces:
        iface_dir = home / "interfaces" / iface
        if not iface_dir.is_dir() or iface_dir.resolve() != iface_dir:
            continue
        recent_logs: list[tuple[float, int, Path]] = []
        try:
            entries = list(iface_dir.iterdir())
        except OSError:
            continue
        for entry in entries:
            m = STDERR_FILENAME_RE.fullmatch(entry.name)
            if not m:
                continue
            try:
                st = entry.lstat()
                if not stat.S_ISREG(st.st_mode):
                    continue
            except OSError:
                continue
            try:
                file_ts_ns = int(m.group(1))
                pid = int(m.group(2))
            except ValueError:
                continue
            # Use max(filename timestamp, mtime) so actively written logs stay in window,
            # while honoring backdated mtime in deterministic tests if filename ts is older/newer.
            ts = st.st_mtime
            if file_ts_ns > 0:
                fname_ts = file_ts_ns / 1e9
                # Prefer mtime when filename timestamp is synthetic/far-skewed; otherwise max.
                if abs(fname_ts - st.st_mtime) <= window_seconds * 2:
                    ts = max(st.st_mtime, fname_ts)
            if ts >= cutoff:
                recent_logs.append((ts, pid, entry))

        recent_logs.sort(key=lambda item: (item[0], item[2].name), reverse=True)
        recent_logs = recent_logs[:MAX_STDERR_LOGS_SCANNED]
        distinct_pids = sorted({pid for _, pid, _ in recent_logs})
        fatal_logs = 0
        fatal_matches: list[str] = []
        latest_path: str | None = None
        latest_tail = ""
        latest_has_fatal = False

        for idx, (_, _, log_path) in enumerate(recent_logs):
            raw, _ = _read_tail_bytes(log_path, STDERR_TAIL_BYTES)
            if raw is None:
                continue
            tail_text = _extract_tail_text(raw)
            matched = _scan_fatal_patterns(tail_text)
            if idx == 0:
                latest_path = str(log_path)
                latest_tail = tail_text
                latest_has_fatal = bool(matched)
            if matched:
                fatal_logs += 1
                for label in matched:
                    if label not in fatal_matches:
                        fatal_matches.append(label)

        home_iface = is_home_provider(iface)
        inspected[iface] = {
            "is_home": home_iface,
            "recent_stderr_count": len(recent_logs),
            "distinct_pids": len(distinct_pids),
            "fatal_stderr_count": fatal_logs,
            "latest_has_fatal": latest_has_fatal,
        }

        triggered = False
        reasons: list[str] = []
        if home_iface:
            if len(distinct_pids) >= pid_threshold:
                triggered = True
                reasons.append(f"{len(distinct_pids)} distinct PIDs in {window_seconds}s (>= {pid_threshold})")
            if fatal_logs >= fatal_threshold:
                triggered = True
                reasons.append(f"{fatal_logs} fatal stderr logs ({','.join(fatal_matches)})")
            elif latest_has_fatal:
                triggered = True
                reasons.append(f"latest stderr log contains fatal error ({','.join(fatal_matches)})")
        else:
            # Non-Home worker providers legitimately recycle across idle turns without fatal lines.
            if fatal_logs >= fatal_threshold:
                triggered = True
                reasons.append(f"{fatal_logs} fatal stderr logs ({','.join(fatal_matches)})")
            elif len(distinct_pids) >= pid_threshold and fatal_logs >= 1:
                triggered = True
                reasons.append(
                    f"{len(distinct_pids)} distinct PIDs with {fatal_logs} fatal log(s) ({','.join(fatal_matches)})"
                )

        if triggered:
            incidents.append({
                "kind": "provider_crash_loop",
                "severity": "crit" if home_iface else "warn",
                "interface": iface,
                "is_home": home_iface,
                "window_seconds": int(window_seconds),
                "recent_stderr_count": len(recent_logs),
                "distinct_pids": len(distinct_pids),
                "pids": distinct_pids[:20],
                "fatal_stderr_count": fatal_logs,
                "fatal_matches": fatal_matches,
                "latest_stderr_path": latest_path,
                "latest_stderr_tail": latest_tail,
                "reason": "; ".join(reasons),
            })

    return incidents, {
        "checked_interfaces": len(ifaces),
        "window_seconds": int(window_seconds),
        "pid_threshold": int(pid_threshold),
        "fatal_threshold": int(fatal_threshold),
        "interfaces": inspected,
    }


def _pending_to_movements(
    iface: str,
    cursor_seq: int,
    db: sqlite3.Connection | None,
    tail_records: list[dict[str, Any]],
) -> tuple[int, int | None, int | None, str]:
    """Return (count, oldest_seq, oldest_recorded_at_unix_ms, source)."""
    if db is not None:
        try:
            row = db.execute(
                """SELECT COUNT(*), MIN(seq), MIN(recorded_at_unix_ms)
                FROM movements
                WHERE to_kind = 'interface' AND to_id = ? AND seq > ?""",
                (iface, cursor_seq),
            ).fetchone()
            if row is not None:
                count = int(row[0] or 0)
                oldest_seq = int(row[1]) if row[1] is not None else None
                oldest_ms = int(row[2]) if row[2] is not None else None
                return count, oldest_seq, oldest_ms, "ledger_index"
        except sqlite3.Error:
            pass

    count = 0
    oldest_seq: int | None = None
    oldest_ms: int | None = None
    for rec in tail_records:
        seq = rec.get("seq")
        if type(seq) is not int or seq <= cursor_seq:
            continue
        if obj(rec.get("to")).get("Interface") != iface:
            continue
        count += 1
        if oldest_seq is None or seq < oldest_seq:
            oldest_seq = seq
            rec_ms = rec.get("recorded_at_unix_ms")
            oldest_ms = rec_ms if type(rec_ms) is int and rec_ms > 0 else None
    return count, oldest_seq, oldest_ms, "movements_tail"


def detect_provider_cursor_lag(
    home: Path,
    *,
    now: float | None = None,
    lag_age_seconds: int = DEFAULT_CURSOR_LAG_AGE_SECONDS,
    lag_seq_threshold: int = DEFAULT_CURSOR_LAG_SEQ_THRESHOLD,
    include_all_providers: bool = False,
    provider_interfaces: Sequence[str] | None = None,
    db: sqlite3.Connection | None = None,
    tail_info: tuple[int | None, int | None, list[dict[str, Any]]] | None = None,
    crash_interfaces: set[str] | None = None,
    deferred_interfaces: set[str] | None = None,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Detect Home (or configured) provider ledger-cursor.json lag without idle false positives."""
    now_ts = time.time() if now is None else float(now)
    tail_seq, tail_recorded_ms, tail_records = (
        tail_info if tail_info is not None else _read_movements_tail(home)
    )
    ifaces = _discover_provider_interfaces(
        home,
        include_all_providers=include_all_providers,
        provider_interfaces=provider_interfaces,
    )

    incidents: list[dict[str, Any]] = []
    inspected: dict[str, Any] = {}
    crash_set = crash_interfaces or set()
    deferred_set = deferred_interfaces or set()

    for iface in ifaces:
        cursor_path = home / "interfaces" / iface / "ledger-cursor.json"
        doc, info = read_optional(cursor_path, limit=1024 * 1024)
        if not doc or info is None:
            continue
        raw_seq = doc.get("seq")
        if type(raw_seq) is not int or raw_seq < 0:
            raw_seq = doc.get("next_seq")
        if type(raw_seq) is not int or raw_seq < 0:
            continue

        cursor_seq = raw_seq
        cursor_age_seconds = max(0, int(now_ts - info.st_mtime))
        lag_seq = max(0, tail_seq - cursor_seq) if tail_seq is not None else 0

        pending_to_count = 0
        oldest_pending_seq: int | None = None
        oldest_pending_age_seconds: int | None = None
        pending_source = "none"

        if tail_seq is not None and lag_seq > 0:
            pending_to_count, oldest_pending_seq, oldest_ms, pending_source = _pending_to_movements(
                iface, cursor_seq, db, tail_records
            )
            if oldest_ms is not None and oldest_ms > 0:
                oldest_pending_age_seconds = max(0, int(now_ts - oldest_ms / 1000.0))

        inspected[iface] = {
            "is_home": is_home_provider(iface),
            "cursor_seq": cursor_seq,
            "tail_seq": tail_seq,
            "lag_seq": lag_seq,
            "cursor_age_seconds": cursor_age_seconds,
            "pending_to_count": pending_to_count,
            "oldest_pending_seq": oldest_pending_seq,
            "oldest_pending_age_seconds": oldest_pending_age_seconds,
            "pending_source": pending_source,
        }

        if tail_seq is None or lag_seq <= 0 or cursor_age_seconds < lag_age_seconds:
            continue

        corroborating: list[str] = []
        # Primary signal: unconsumed movements actually addressed to this provider have waited >= lag_age_seconds.
        if pending_to_count > 0 and (
            oldest_pending_age_seconds is None or oldest_pending_age_seconds >= lag_age_seconds
        ):
            corroborating.append("unconsumed_to_movements")

        # Secondary signal: large seq lag + stale cursor + explicit stuck-provider evidence.
        if lag_seq >= lag_seq_threshold:
            if iface in deferred_set:
                corroborating.append("deferred_provider_turn")
            if iface in crash_set:
                corroborating.append("provider_crash_loop")

        if corroborating:
            home_iface = is_home_provider(iface)
            reason = (
                f"cursor_seq={cursor_seq} lags tail_seq={tail_seq} by {lag_seq} "
                f"(cursor_age={cursor_age_seconds}s, pending_to={pending_to_count}, "
                f"evidence={','.join(corroborating)})"
            )
            incidents.append({
                "kind": "provider_cursor_lag",
                "severity": "crit" if home_iface else "warn",
                "interface": iface,
                "is_home": home_iface,
                "cursor_seq": cursor_seq,
                "tail_seq": tail_seq,
                "lag_seq": lag_seq,
                "cursor_age_seconds": cursor_age_seconds,
                "pending_to_count": pending_to_count,
                "oldest_pending_seq": oldest_pending_seq,
                "oldest_pending_age_seconds": oldest_pending_age_seconds,
                "corroborating": corroborating,
                "reason": reason,
            })

    return incidents, {
        "tail_seq": tail_seq,
        "tail_recorded_at_unix_ms": tail_recorded_ms,
        "lag_age_seconds": int(lag_age_seconds),
        "lag_seq_threshold": int(lag_seq_threshold),
        "checked_interfaces": len(inspected),
        "interfaces": inspected,
    }


def _is_active_turn_in_progress(
    home: Path,
    iface: str,
    run_id: str | None,
    procs_by_iface: dict[str, list[Any]],
) -> bool:
    owners = procs_by_iface.get(iface) or []
    if not any(getattr(p, "children", None) is True for p in owners):
        return False
    if run_id and RUN.fullmatch(run_id):
        run_doc, _ = read_optional(home / "state" / "runs" / f"{run_id}.json")
        if run_doc and run_doc.get("status") == "idle":
            return False
    return True


def detect_deferred_turn_poison_pills(
    home: Path,
    *,
    now: float | None = None,
    deferred_age_seconds: int = DEFAULT_DEFERRED_AGE_SECONDS,
    active_turn_grace_seconds: int = DEFAULT_ACTIVE_TURN_GRACE_SECONDS,
    provider_interfaces: Sequence[str] | None = None,
    db: sqlite3.Connection | None = None,
    tail_records: list[dict[str, Any]] | None = None,
    processes_fn: Callable[[Path], dict[int, Any]] = processes,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Detect poison-pill files in interfaces/world_provider_*/deferred-provider-turn/<seq>.json."""
    now_ts = time.time() if now is None else float(now)
    ifaces = _discover_provider_interfaces(
        home,
        include_all_providers=True,
        provider_interfaces=provider_interfaces,
    )
    records = tail_records if tail_records is not None else _read_movements_tail(home)[2]

    procs_by_iface: dict[str, list[Any]] | None = None
    incidents: list[dict[str, Any]] = []
    active_deferred: list[dict[str, Any]] = []
    interfaces_with_deferred: set[str] = set()
    scanned_files = 0

    for iface in ifaces:
        deferred_dir = home / "interfaces" / iface / "deferred-provider-turn"
        if not deferred_dir.is_dir() or deferred_dir.resolve() != deferred_dir:
            continue
        try:
            entries = sorted(deferred_dir.iterdir(), key=lambda p: p.name)[:MAX_DEFERRED_FILES_SCANNED]
        except OSError:
            continue

        for entry in entries:
            m = DEFERRED_FILENAME_RE.fullmatch(entry.name)
            if not m:
                continue
            try:
                st = entry.lstat()
                if not stat.S_ISREG(st.st_mode):
                    continue
            except OSError:
                continue

            scanned_files += 1
            interfaces_with_deferred.add(iface)
            file_seq = int(m.group(1))
            age_seconds = max(0, int(now_ts - st.st_mtime))

            doc, _ = read_optional(entry, limit=4 * 1024 * 1024)
            malformed = doc is None
            seq = file_seq
            run_id: str | None = None
            released = False
            if doc is not None:
                doc_seq = doc.get("source_movement_seq")
                if type(doc_seq) is int and doc_seq > 0:
                    seq = doc_seq
                raw_run = doc.get("run_id")
                if isinstance(raw_run, str) and RUN.fullmatch(raw_run):
                    run_id = raw_run
                released = doc.get("release") is not None

            terminal_error = _find_terminal_turn_error(home, iface, seq, db, records)
            terminal_error_found = terminal_error is not None

            # Confirmed terminal turn.error (will_retry=false) is immediately a critical poison pill.
            if terminal_error_found:
                incidents.append({
                    "kind": "deferred_turn_poison_pill",
                    "severity": "crit",
                    "interface": iface,
                    "seq": seq,
                    "run_id": run_id,
                    "path": str(entry),
                    "age_seconds": age_seconds,
                    "terminal_error_found": True,
                    "terminal_error": terminal_error,
                    "malformed": malformed,
                    "reason": (
                        f"deferred turn seq={seq} has terminal turn.error (will_retry=false) "
                        f"via {terminal_error['source']} (age={age_seconds}s)"
                    ),
                })
                continue

            if age_seconds <= deferred_age_seconds:
                continue

            # Avoid false positives on legitimately long-running turns with active child processes
            # (within active_turn_grace_seconds) when no terminal error exists.
            if not malformed and not released and age_seconds <= active_turn_grace_seconds:
                if procs_by_iface is None:
                    procs_by_iface = {}
                    try:
                        for proc in processes_fn(home).values():
                            if getattr(proc, "kind", None) in PROVIDER:
                                procs_by_iface.setdefault(proc.interface, []).append(proc)
                    except OSError:
                        procs_by_iface = {}
                if _is_active_turn_in_progress(home, iface, run_id, procs_by_iface):
                    active_deferred.append({
                        "interface": iface,
                        "seq": seq,
                        "run_id": run_id,
                        "path": str(entry),
                        "age_seconds": age_seconds,
                    })
                    continue

            incidents.append({
                "kind": "deferred_turn_poison_pill",
                "severity": "crit",
                "interface": iface,
                "seq": seq,
                "run_id": run_id,
                "path": str(entry),
                "age_seconds": age_seconds,
                "terminal_error_found": False,
                "terminal_error": None,
                "malformed": malformed,
                "reason": (
                    f"deferred turn seq={seq} stuck on disk for {age_seconds}s "
                    f"(> {deferred_age_seconds}s)"
                    + ("; malformed JSON" if malformed else "")
                ),
            })

    return incidents, {
        "checked_interfaces": len(ifaces),
        "scanned_files": scanned_files,
        "deferred_age_seconds": int(deferred_age_seconds),
        "active_turn_grace_seconds": int(active_turn_grace_seconds),
        "interfaces_with_deferred": sorted(interfaces_with_deferred),
        "active_deferred_turns": active_deferred,
    }


def check_provider_health(
    home: Path,
    *,
    now: float | None = None,
    crash_window_seconds: int = DEFAULT_CRASH_WINDOW_SECONDS,
    crash_pid_threshold: int = DEFAULT_CRASH_PID_THRESHOLD,
    crash_fatal_threshold: int = DEFAULT_CRASH_FATAL_THRESHOLD,
    cursor_lag_age_seconds: int = DEFAULT_CURSOR_LAG_AGE_SECONDS,
    cursor_lag_seq_threshold: int = DEFAULT_CURSOR_LAG_SEQ_THRESHOLD,
    deferred_age_seconds: int = DEFAULT_DEFERRED_AGE_SECONDS,
    active_turn_grace_seconds: int = DEFAULT_ACTIVE_TURN_GRACE_SECONDS,
    include_all_providers: bool = False,
    provider_interfaces: Sequence[str] | None = None,
    processes_fn: Callable[[Path], dict[int, Any]] = processes,
) -> dict[str, Any]:
    """Run all three read-only provider health detectors without mutating Octopus state."""
    t0 = time.monotonic()
    resolved_home = home.expanduser().resolve()
    now_ts = time.time() if now is None else float(now)

    tail_info = _read_movements_tail(resolved_home)
    db: sqlite3.Connection | None = None
    sqlite_available = False
    try:
        db = ledger(resolved_home)
        sqlite_available = True
    except (OSError, ValueError, sqlite3.Error):
        db = None

    try:
        crash_incidents, crash_meta = detect_provider_crash_loops(
            resolved_home,
            now=now_ts,
            window_seconds=crash_window_seconds,
            pid_threshold=crash_pid_threshold,
            fatal_threshold=crash_fatal_threshold,
            include_all_providers=include_all_providers,
            provider_interfaces=provider_interfaces,
        )
        poison_incidents, poison_meta = detect_deferred_turn_poison_pills(
            resolved_home,
            now=now_ts,
            deferred_age_seconds=deferred_age_seconds,
            active_turn_grace_seconds=active_turn_grace_seconds,
            provider_interfaces=provider_interfaces,
            db=db,
            tail_records=tail_info[2],
            processes_fn=processes_fn,
        )
        crash_ifaces = {inc["interface"] for inc in crash_incidents}
        deferred_ifaces = set(poison_meta.get("interfaces_with_deferred") or [])
        lag_incidents, lag_meta = detect_provider_cursor_lag(
            resolved_home,
            now=now_ts,
            lag_age_seconds=cursor_lag_age_seconds,
            lag_seq_threshold=cursor_lag_seq_threshold,
            include_all_providers=include_all_providers,
            provider_interfaces=provider_interfaces,
            db=db,
            tail_info=tail_info,
            crash_interfaces=crash_ifaces,
            deferred_interfaces=deferred_ifaces,
        )
    finally:
        if db is not None:
            db.close()

    incidents = crash_incidents + lag_incidents + poison_incidents
    incidents.sort(key=lambda inc: (inc["severity"] != "crit", inc["kind"], inc["interface"], inc.get("seq", 0)))
    critical = [inc for inc in incidents if inc["severity"] == "crit"]
    warnings = [inc for inc in incidents if inc["severity"] != "crit"]

    reason: str | None = None
    if critical:
        parts = [f"{inc['kind']}({inc['interface']}): {inc['reason']}" for inc in critical[:5]]
        if len(critical) > 5:
            parts.append(f"+{len(critical) - 5} more")
        reason = redact_alert("; ".join(parts))[:800]

    return {
        "name": "provider_health",
        "ok": len(critical) == 0,
        "read_only": True,
        "home": str(resolved_home),
        "sqlite_index_used": sqlite_available,
        "critical_count": len(critical),
        "warning_count": len(warnings),
        "reason": reason,
        "incidents": incidents,
        "checks": {
            "provider_crash_loop": crash_meta,
            "provider_cursor_lag": lag_meta,
            "deferred_turn_poison_pill": poison_meta,
        },
        "duration_ms": int((time.monotonic() - t0) * 1000),
    }


def _transaction_present(state_dir: Path) -> bool:
    if (state_dir / "active").is_dir() and any((state_dir / "active").glob("*.json")):
        return True
    paired_dir = state_dir / "paired"
    if paired_dir.is_dir():
        for journal in paired_dir.glob("pair-*/journal.json"):
            try:
                doc, _ = read_object(journal)
            except (OSError, ValueError):
                return True
            if doc.get("phase") not in {"committed", "rolled_back"}:
                return True
    return False


def quarantine_poison_pills(
    home: Path,
    state_dir: Path | None = None,
    *,
    apply: bool = False,
    interfaces: Sequence[str] | None = None,
    deferred_age_seconds: int = DEFAULT_DEFERRED_AGE_SECONDS,
    guard: Any | None = None,
    processes_fn: Callable[[Path], dict[int, Any]] = processes,
) -> dict[str, Any]:
    """Preview (default dry-run) or safely quarantine confirmed poison-pill deferred turns.

    Only files with a confirmed terminal turn.error (will_retry=false) are eligible for
    quarantine. Applying moves them atomically into
    <home>/tmp/quarantined-deferred-provider-turn/ and refuses while a target provider
    process is still running or a Guard/paired transaction is active.
    """
    resolved_home = home.expanduser().resolve()
    resolved_state = (state_dir or default_state_dir()).expanduser().resolve()
    quarantine_dir = resolved_home / "tmp" / "quarantined-deferred-provider-turn"

    if interfaces is not None:
        for name in interfaces:
            if not isinstance(name, str) or not PROVIDER_IFACE_RE.fullmatch(name):
                raise ValueError(f"invalid provider interface id: {name!r}")

    def _scan() -> tuple[list[dict[str, Any]], list[dict[str, Any]], list[str], str | None]:
        report = check_provider_health(
            resolved_home,
            deferred_age_seconds=deferred_age_seconds,
            provider_interfaces=interfaces,
            processes_fn=processes_fn,
        )
        pills = [
            inc for inc in report["incidents"]
            if inc["kind"] == "deferred_turn_poison_pill"
        ]
        eligible = [p for p in pills if p.get("terminal_error_found") is True]
        skipped = [p for p in pills if p.get("terminal_error_found") is not True]
        target_ifaces = {p["interface"] for p in eligible}
        running: list[str] = []
        proc_err: str | None = None
        if target_ifaces:
            try:
                live = processes_fn(resolved_home)
                running = sorted({
                    proc.interface for proc in live.values()
                    if getattr(proc, "kind", None) in PROVIDER and proc.interface in target_ifaces
                })
            except OSError as exc:
                proc_err = f"could not inspect live provider processes: {exc}"
        return eligible, skipped, running, proc_err

    if not apply:
        eligible, skipped, running, proc_err = _scan()
        reason = "no confirmed poison-pill files found"
        if eligible and running:
            reason = (
                f"{len(eligible)} confirmed poison-pill(s) found, but target provider(s) still running "
                f"({', '.join(running)}); stop octopus.service before --apply"
            )
        elif eligible and proc_err:
            reason = proc_err
        elif eligible:
            reason = f"would quarantine {len(eligible)} confirmed poison-pill file(s)"
        return {
            "schema_version": 1,
            "ok": True,
            "dry_run": True,
            "home": str(resolved_home),
            "quarantine_dir": str(quarantine_dir),
            "eligible": eligible,
            "skipped_unconfirmed": skipped,
            "running_provider_interfaces": running,
            "quarantined": [],
            "reason": reason,
        }

    # Acquire the same lock ordering as stall_recovery/paired-gc only for --apply.
    from .guard import OctopusGuard
    from .paired import Paired

    guard_engine = guard if guard is not None else OctopusGuard(state_dir=resolved_state)
    pair_lock = Paired(resolved_state).locked(nonblocking=True)

    with pair_lock, guard_engine._locked():
        if _transaction_present(resolved_state):
            return {
                "schema_version": 1,
                "ok": False,
                "dry_run": False,
                "home": str(resolved_home),
                "quarantine_dir": str(quarantine_dir),
                "eligible": [],
                "skipped_unconfirmed": [],
                "running_provider_interfaces": [],
                "quarantined": [],
                "reason": "active guard or paired transaction",
            }

        eligible, skipped, running, proc_err = _scan()
        if proc_err:
            return {
                "schema_version": 1,
                "ok": False,
                "dry_run": False,
                "home": str(resolved_home),
                "quarantine_dir": str(quarantine_dir),
                "eligible": eligible,
                "skipped_unconfirmed": skipped,
                "running_provider_interfaces": running,
                "quarantined": [],
                "reason": proc_err,
            }
        if running:
            return {
                "schema_version": 1,
                "ok": False,
                "dry_run": False,
                "home": str(resolved_home),
                "quarantine_dir": str(quarantine_dir),
                "eligible": eligible,
                "skipped_unconfirmed": skipped,
                "running_provider_interfaces": running,
                "quarantined": [],
                "reason": (
                    f"target provider process still running ({', '.join(running)}); "
                    "stop octopus.service before quarantining poison-pill files"
                ),
            }
        if not eligible:
            return {
                "schema_version": 1,
                "ok": True,
                "dry_run": False,
                "home": str(resolved_home),
                "quarantine_dir": str(quarantine_dir),
                "eligible": [],
                "skipped_unconfirmed": skipped,
                "running_provider_interfaces": [],
                "quarantined": [],
                "reason": "no confirmed poison-pill files to quarantine",
            }

        ensure_secure_dir(resolved_home / "tmp", 0o700)
        ensure_secure_dir(quarantine_dir, 0o700)
        stamp = utc_now().strftime("%Y%m%dT%H%M%SZ")
        moved: list[dict[str, Any]] = []
        errors: list[dict[str, Any]] = []

        for item in eligible:
            src = Path(item["path"])
            iface = item["interface"]
            seq = item["seq"]
            expected_parent = resolved_home / "interfaces" / iface / "deferred-provider-turn"
            try:
                if src.parent.resolve() != expected_parent.resolve():
                    raise ValueError("unexpected deferred-provider-turn parent path")
                st = src.lstat()
                if not stat.S_ISREG(st.st_mode):
                    raise ValueError("source is not a regular file")
                dst = quarantine_dir / f"{iface}-{seq}.json"
                if dst.exists():
                    dst = quarantine_dir / f"{iface}-{seq}-{stamp}.json"
                if dst.exists():
                    dst = quarantine_dir / f"{iface}-{seq}-{stamp}-{secrets.token_hex(3)}.json"
                os.replace(src, dst)
                moved.append({
                    "interface": iface,
                    "seq": seq,
                    "source": str(src),
                    "destination": str(dst),
                    "terminal_error": item.get("terminal_error"),
                })
            except (OSError, ValueError) as exc:
                errors.append({
                    "interface": iface,
                    "seq": seq,
                    "source": str(src),
                    "error": str(exc),
                })

        ok = len(errors) == 0
        append_jsonl(
            resolved_state / "history.jsonl",
            {
                "ts": iso_utc(),
                "event": "quarantine_poison_pills",
                "home": str(resolved_home),
                "ok": ok,
                "quarantined_count": len(moved),
                "error_count": len(errors),
                "quarantined": moved,
            },
            mode=0o600,
        )

        return {
            "schema_version": 1,
            "ok": ok,
            "dry_run": False,
            "home": str(resolved_home),
            "quarantine_dir": str(quarantine_dir),
            "eligible": eligible,
            "skipped_unconfirmed": skipped,
            "running_provider_interfaces": [],
            "quarantined": moved,
            "errors": errors,
            "reason": (
                f"quarantined {len(moved)} confirmed poison-pill file(s)"
                if ok
                else f"quarantined {len(moved)} file(s) with {len(errors)} error(s)"
            ),
        }
