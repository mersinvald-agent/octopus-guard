"""Bounded, read-only diagnostics of Octopus provider and intake stalls."""
from __future__ import annotations

import json
import os
import re
import sqlite3
import stat
import time
from dataclasses import dataclass
from itertools import islice
from pathlib import Path

RUN = re.compile(r"run_[A-Za-z0-9_-]{1,150}")
INTERFACE = re.compile(r"(?:world_provider_|system_service_input_)[A-Za-z0-9_-]{1,150}")
DIGEST = re.compile(r"[a-f0-9]{64}")
PROVIDER = {"octopus-provider-opencodex-life", "octopus-provider-codex-life"}
INTAKE = "octopus-input-intake-life"
RECOVERABLE = {"stalled_deferred_provider_turn", "orphaned_continuity_pending"}


def obj(value):
    return value if isinstance(value, dict) else {}


def read_object(path, limit=16 * 1024 * 1024):
    if path.resolve() != path:
        raise ValueError("noncanonical JSON path")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_size > limit:
            raise ValueError("unbounded or nonregular JSON")
        data = stream.read(limit + 1)
        if len(data) > limit:
            raise ValueError("unbounded JSON")
    parsed = json.loads(data)
    if not isinstance(parsed, dict):
        raise ValueError("expected JSON object")
    return parsed, info


def read_optional(path, limit=16 * 1024 * 1024):
    try:
        return read_object(path, limit)
    except (OSError, RuntimeError, ValueError):
        return None, None


def binding_without_results(run, provider):
    """Unknown bindings, inconsistent anchors and any result input block Stop."""
    state = obj(obj(run.get("interface_state")).get(provider))
    binding = obj(state.get("run_authoring_binding"))
    specs, active, checkpoints = binding.get("checkpoints"), run.get("active_checkpoints"), run.get("checkpoints")
    return (binding.get("run") == run.get("id") and binding.get("provider_interface") == provider
            and isinstance(specs, list) and bool(specs)
            and all(isinstance(c, dict) and isinstance(c.get("role"), str)
                    and c["role"] != "result_input" for c in specs)
            and isinstance(active, list) and all(isinstance(c, str) for c in active)
            and isinstance(checkpoints, list)
            and all(isinstance(c, dict) and isinstance(c.get("id"), str) for c in checkpoints)
            and set(active) <= {c["id"] for c in checkpoints}
            and all(c.get("role") != "result_input" for c in checkpoints if c["id"] in active))


@dataclass(frozen=True)
class Process:
    pid: int
    start: int
    ticks: int
    uptime: float
    kind: str
    interface: str
    children: bool | None

    @property
    def age(self):
        return self.uptime - self.start / os.sysconf("SC_CLK_TCK")


def processes(home, proc=Path("/proc")):
    """Only inspect environment keys for known executable names; never emit values."""
    uptime = float((proc / "uptime").read_text().split()[0])
    found = {}
    for p in proc.iterdir():
        if not p.name.isdigit():
            continue
        try:
            kind = Path(os.readlink(p / "exe")).name
            if kind not in PROVIDER | {INTAKE} or p.stat().st_uid != os.getuid():
                continue
            bind = {}
            with (p / "environ").open("rb") as source:
                for entry in source.read(1024 * 1024).split(b"\0"):
                    key, _, value = entry.partition(b"=")
                    if key in (b"OCTOPUS_INTERFACE_ID", b"OCTOPUS_VAR_DIR"):
                        bind[key] = os.fsdecode(value)
            interface = bind.get(b"OCTOPUS_INTERFACE_ID", "")
            if (not INTERFACE.fullmatch(interface)
                    or bind.get(b"OCTOPUS_VAR_DIR") != str(home / "interfaces" / interface)):
                continue
            fields = (p / "stat").read_text().rpartition(")")[2].split()
            if fields[0] == "Z":
                continue
            tasks = list((p / "task").iterdir())
            try:
                children = any((t / "children").read_text().strip() for t in tasks) if tasks else None
            except OSError:
                children = None
            pid = int(p.name)
            found[pid] = Process(pid, int(fields[19]), int(fields[11]) + int(fields[12]),
                                 uptime, kind, interface, children)
        except (OSError, ValueError, IndexError):
            continue
    return found


def queue(home, provider, run):
    """Return all validated rows for this run or None on ambiguous data."""
    directory = home / "interfaces" / provider / "deferred-provider-turn"
    if directory.resolve() != directory:
        return None
    try:
        paths = list(islice(directory.iterdir(), 4097))
    except FileNotFoundError:
        return {}
    except OSError:
        return None
    if len(paths) > 4096:
        return None
    found = {}
    for path in paths:
        if not re.fullmatch(r"[1-9][0-9]{0,18}\.json", path.name):
            continue
        doc, info = read_optional(path)
        seq = int(path.stem)
        if (not doc or doc.get("schema_version") != 3 or doc.get("source_movement_seq") != seq
                or not isinstance(doc.get("run_id"), str) or not RUN.fullmatch(doc["run_id"])
                or "release" not in doc):
            return None
        if doc["run_id"] == run and doc["release"] is None:
            found[seq] = info.st_mtime_ns
    return found


def intake_marker(home, interface):
    root = home / "interfaces" / interface
    state, info = read_optional(root / "input-state.json")
    cursor, ci = read_optional(root / "ledger-cursor.input.json")
    if not state or not cursor or not obj(state.get("pending")):
        return None
    seq, completed, offset = cursor.get("seq"), state.get("completed_through"), cursor.get("offset")
    if not all(type(n) is int and n >= 0 for n in (seq, completed, offset)):
        return None
    return (seq, completed, offset, max(info.st_mtime_ns, ci.st_mtime_ns))


def ledger(home):
    path = home / "ledger/ledger-index.sqlite"
    if path.resolve() != path or not path.is_file():
        raise ValueError("missing or unsafe ledger index")
    # A mode=ro connection may still create WAL sidecars if none exist.
    # Refuse that case; immutable=1 would skip uncheckpointed live evidence.
    with path.open("rb") as stream:
        header = stream.read(20)
    sidecars = [path.with_name(path.name + suffix) for suffix in ("-wal", "-shm")]
    wal = header[18:20] == b"\x02\x02" or sidecars[0].exists()
    if wal and any(p.resolve() != p or not p.is_file() for p in sidecars):
        raise ValueError("cannot open WAL ledger without both existing sidecars")
    db = sqlite3.connect(path.as_uri() + "?mode=ro", uri=True, timeout=2)
    db.execute("PRAGMA query_only=ON")
    return db


def payload(home, digest, label):
    if not isinstance(digest, str) or not DIGEST.fullmatch(digest):
        return {}
    manifest, _ = read_optional(home / "ledger/blobs" / digest, 1024 * 1024)
    if not manifest or manifest.get("label") != label:
        return {}
    content = manifest.get("payload_content_hash")
    if not isinstance(content, str) or not DIGEST.fullmatch(content):
        return {}
    return read_optional(home / "ledger/blobs" / content)[0] or {}


def context(home, run, provider, db):
    """Use exact current authored artifact, not arbitrary historical tool calls."""
    state = obj(obj(run.get("interface_state")).get(provider))
    if "codex_continuity" in state:
        return continuity(state.get("codex_continuity"), run["id"], provider)
    ref = state.get("last_authored_artifact")
    if not isinstance(ref, str):
        return None
    label, sep, digest = ref.partition(":")
    if not sep or not DIGEST.fullmatch(digest) or label not in {
        "interface.artifact.output", "interface.context.updated", "tool.call",
        "turn.error", "turn.control.acknowledged", "turn.token_usage", "turn.agent_message",
    }:
        return None
    if db is None:
        return None
    row = db.execute("""SELECT artifact_content FROM movements WHERE artifact_id=?
        AND from_id=? AND artifact_label=? AND runtime_run=? ORDER BY seq DESC LIMIT 1""",
        (ref, provider, label, run["id"])).fetchone()
    if row is None:
        return None
    return authored_continuity(payload(home, row[0], label), run["id"], provider)


def continuity(value, run, provider):
    if (not isinstance(value, dict) or value.get("schema_version") != 1
            or value.get("run") != run or value.get("provider_interface") != provider):
        return None
    pending = value.get("pending")
    return bool(pending) if pending is None or isinstance(pending, dict) else None


def authored_continuity(doc, run, provider):
    # Filled by the provider's authored context; never interpret user payloads.
    return continuity(doc.get("codex_continuity"), run, provider)


def static_telegram(home):
    faults, cores = [], set()
    for f in (home / "registry/interface").glob("world_provider_*/interface.json"):
        doc, _ = read_optional(f)
        if not doc:
            continue
        fields = obj(obj(doc.get("interface_driver_config")).get("private_config"))
        for label, spec in obj(fields.get("input_messages")).items():
            if not label.startswith("telegram.event"):
                continue
            cores.add(f.parent.name)
            req = obj(obj(spec).get("request_context_fields"))
            if "message" in req:
                faults.append({"kind": "invalid_telegram_context_field", "severity": "crit",
                               "interface": f.parent.name, "label": label,
                               "expected": {"chat": "object"}})
    return faults, cores


def compute_runs(home):
    for p in (home / "state/runs").glob("run_*.json"):
        if not RUN.fullmatch(p.stem):
            continue
        doc, _ = read_optional(p)
        if doc and doc.get("id") == p.stem:
            yield doc


def evidence(home, run, provider, procs, db, *, now, minimum_age):
    if run.get("status") != "idle" or not binding_without_results(run, provider):
        return []
    owners = [p for p in procs.values() if p.interface == provider and p.kind in PROVIDER]
    if len(owners) != 1 or owners[0].children is not False:
        return []
    queued = queue(home, provider, run["id"])
    if queued is None:
        return []
    pending = context(home, run, provider, db)
    data = {"run_id": run["id"], "interface": provider, "pid": owners[0].pid,
            "process_start_ticks": owners[0].start}
    signals = []
    if pending is True:
        signals.append({**data, "kind": "orphaned_continuity_pending", "severity": "crit"})
    stale = [seq for seq, recorded in queued.items() if now - recorded / 1e9 >= minimum_age]
    if stale:
        signals.append({**data, "kind": "stalled_deferred_provider_turn", "severity": "warn",
                        "oldest_age_seconds": int(now - min(queued[s] for s in stale) / 1e9),
                        "deferred_sequences": sorted(stale), "queue_count": len(queued)})
    return signals


def cpu_spins(before, after, markers_before, markers_after, elapsed, now, *, percent, stall_age):
    result = []
    hz = os.sysconf("SC_CLK_TCK")
    if elapsed <= 0:
        return result
    for pid, p in after.items():
        earlier = before.get(pid)
        old = markers_before.get(p.interface)
        if (not earlier or earlier.start != p.start or earlier.interface != p.interface
                or earlier.kind != p.kind or not old or old != markers_after.get(p.interface)
                or p.age < stall_age or now - old[-1] / 1e9 < stall_age):
            continue
        window = p.uptime - earlier.uptime
        if window <= 0:
            continue
        sample = (p.ticks - earlier.ticks) / hz / window * 100
        lifetime = p.ticks / hz / p.age * 100
        if min(sample, lifetime) < percent:
            continue
        result.append({"kind": "provider_or_intake_cpu_spin",
                       "severity": "crit" if p.kind in PROVIDER and "_home_" in p.interface else "warn",
                       "pid": pid, "interface": p.interface, "process": p.kind,
                       "sample_cpu_pct": round(sample, 1), "lifetime_cpu_pct": round(lifetime, 1),
                       "stalled_seconds": int(now - old[-1] / 1e9),
                       "process_age_seconds": int(p.age), "sample_seconds": round(window, 2),
                       "cursor_seq": old[0] if p.kind == INTAKE else None,
                       "evidence": "same stalled marker in sample; high current and lifetime CPU"})
    return result


def markers(home, procs):
    found = {}
    for p in procs.values():
        if p.kind == INTAKE:
            marker = intake_marker(home, p.interface)
        else:
            cursor, ci = read_optional(home / "interfaces" / p.interface / "ledger-cursor.json")
            times = []
            directory = home / "interfaces" / p.interface / "deferred-provider-turn"
            if directory.resolve() == directory:
                for f in islice(directory.glob("*.json"), 4096):
                    doc, info = read_optional(f)
                    if doc and doc.get("schema_version") == 3 and doc.get("release", False) is None:
                        times.append((f.name, info.st_mtime_ns))
            # A very old queue item alone is not a stagnant cursor.
            marker = ((tuple(sorted(times)), cursor.get("seq"),
                       max(ci.st_mtime_ns, max(t for _, t in times))) if times and cursor and ci else None)
        if marker:
            found[p.interface] = marker
    return found


def diagnose(home, *, minimum_age=300, cpu_percent=50, cpu_age=600, sample=2):
    home = home.resolve()
    before = processes(home)
    prior = markers(home, before)
    start = time.monotonic()
    time.sleep(sample)
    after = processes(home)
    elapsed = time.monotonic() - start
    current = markers(home, after)
    now = time.time()
    incidents, cores = static_telegram(home)
    incidents += cpu_spins(before, after, prior, current, elapsed, now, percent=cpu_percent, stall_age=cpu_age)
    by_provider = {p.interface for p in after.values() if p.kind in PROVIDER and p.children is False}
    unavailable = []
    try:
        db = ledger(home)
    except (OSError, ValueError, sqlite3.Error):
        db = None
        unavailable.append("continuity_ledger_index")
    try:
        for run in compute_runs(home):
            if run.get("status") != "idle":
                continue
            for provider in by_provider.intersection(obj(run.get("interface_state"))):
                try:
                    signals = evidence(home, run, provider, after, db, now=now, minimum_age=minimum_age)
                except sqlite3.Error:
                    if "continuity_ledger_index" not in unavailable:
                        unavailable.append("continuity_ledger_index")
                    continue
                for signal in signals:
                    if provider in cores or run["id"].startswith("run_operator_chat_home_"):
                        signal["severity"] = "crit"
                    incidents.append(signal)
    finally:
        if db is not None:
            db.close()
    incidents.sort(key=lambda i: (i["severity"] != "crit", i["kind"], i["interface"], i.get("run_id", "")))
    return {"ok": not unavailable, "schema_version": 1, "incidents": incidents,
            "unavailable": unavailable, "life_processes": len(after),
            "read_only": True}
