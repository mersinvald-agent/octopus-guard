"""Guarded operator Stop for positively identified, idle provider stalls."""
from __future__ import annotations

import json
import math
import os
import re
import sqlite3
import subprocess
import time
from contextlib import closing, nullcontext

from .config import atomic_write_json, resolve_octopus_bin, systemd_env
from .gates import check_status
from .guard import GuardError
from .paired import Paired
from .stalls import (RUN, RECOVERABLE, context, diagnose, evidence, ledger, obj,
                     payload, processes, queue, read_object, read_optional)

COOLDOWN = 900
CONTROL = re.compile(r"control_[a-f0-9]{32}")


def transaction_present(state):
    if any((state / "active").glob("*.json")):
        return True
    return any((read_object(p)[0].get("phase") not in {"committed", "rolled_back"})
               for p in (state / "paired").glob("pair-*/journal.json"))


def history(path):
    try:
        doc, info = read_object(path)
    except FileNotFoundError:
        return []
    if (info.st_mode & 0o777 != 0o600 or info.st_uid != os.getuid()
            or doc.get("schema_version") != 1 or not isinstance(doc.get("attempts"), list)):
        raise GuardError("invalid stall recovery cooldown journal")
    for row in doc["attempts"]:
        ts = obj(row).get("started_at")
        run = obj(row).get("run_id")
        if (type(ts) not in (float, int) or not math.isfinite(ts) or ts <= 0
                or not isinstance(run, str) or not RUN.fullmatch(run)):
            raise GuardError("invalid stall recovery attempt")
    return doc["attempts"]


def healthy(home, binary):
    try:
        service = subprocess.run(["systemctl", "--user", "is-active", "--quiet", "octopus.service"],
                                 stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                 timeout=10, check=False, env=systemd_env())
    except (OSError, subprocess.TimeoutExpired):
        return False
    return service.returncode == 0 and check_status(home, octopus_bin=binary, timeout=35)["ok"]


def stop_native(home, binary, run, timeout):
    # --no-start prevents the operator CLI from bringing up a missing daemon.
    child = subprocess.run([binary, "stop", run, "--home", str(home), "--json", "--no-start"],
                           capture_output=True, text=True, timeout=timeout, check=False, env=systemd_env())
    if child.returncode:
        return {"accepted": False, "exit_code": child.returncode}
    result = obj(json.loads(child.stdout))
    control = result.get("control_id") or result.get("controlId")
    return {"accepted": True, "control_id": control if isinstance(control, str) and CONTROL.fullmatch(control) else None}


def current_evidence(home, target, minimum_age):
    run, _ = read_optional(home / "state/runs" / (target["run_id"] + ".json"))
    if not run or run.get("id") != target["run_id"]:
        return []
    with closing(ledger(home)) as db:
        rows = evidence(home, run, target["interface"], processes(home), db,
                        now=time.time(), minimum_age=minimum_age)
    return [row for row in rows if row["pid"] == target["pid"]
            and row["process_start_ticks"] == target["process_start_ticks"]]


def control_ack(home, db, run, provider, baseline, control):
    if not control:
        return None
    rows = db.execute("""SELECT seq, artifact_content FROM movements
        WHERE seq>? AND artifact_label='turn.control.acknowledged' AND runtime_run=?
        AND from_id=? ORDER BY seq LIMIT 512""", (baseline, run, provider))
    for seq, digest in rows:
        doc = payload(home, digest, "turn.control.acknowledged")
        if doc.get("action") == "stop" and doc.get("control_id") == control:
            return seq
    return None


def postcheck(home, target, rows, baseline, admission, deadline):
    run_id, provider = target["run_id"], target["interface"]
    pending = any(i["kind"] == "orphaned_continuity_pending" for i in rows)
    stale = {seq for i in rows for seq in i.get("deferred_sequences", [])}
    last = {}
    while time.monotonic() < deadline:
        run, _ = read_optional(home / "state/runs" / (run_id + ".json"))
        owned = run and run.get("id") == run_id and provider in obj(run.get("interface_state"))
        with closing(ledger(home)) as db:
            ack = control_ack(home, db, run_id, provider, baseline, admission.get("control_id"))
            observed = context(home, run, provider, db) if owned and pending else None
        queue_after = queue(home, provider, run_id) if owned and stale else None
        cleared = pending and observed is False
        advanced = queue_after is not None and bool(stale - queue_after.keys())
        last = {"acknowledged_seq": ack, "pending_cleared": cleared,
                "deferred_released": sorted(stale - queue_after.keys()) if queue_after is not None else []}
        if (cleared or advanced) and (not pending or cleared):
            return {"confirmed": True, **last}
        # An ack alone is evidence of delivery, not proof that a stall cleared.
        time.sleep(min(2, max(0, deadline - time.monotonic())))
    return {"confirmed": False, "reason": "no stall clearance before deadline", **last}


def recover(home, state, *, target=None, apply=False, minimum_age=300, timeout=145,
            binary=None, guard=None):
    home, state = home.resolve(), state.resolve()
    if target is not None and not RUN.fullmatch(target):
        raise GuardError("--run requires an exact run ID")
    if apply and (not target or guard is None):
        raise GuardError("--apply requires --run with an exact run ID and an initialized guard")
    journal = state / "stall-recovery.json"
    candidate_report = diagnose(home, minimum_age=minimum_age)
    candidates = {}
    for row in candidate_report["incidents"]:
        if row["kind"] in RECOVERABLE and (target is None or row["run_id"] == target):
            candidates[(row["run_id"], row["interface"])] = row
    result = {"schema_version": 1, "dry_run": not apply, "attempted": False, "ok": False,
              "candidates": sorted(candidates.values(), key=lambda row: (row["run_id"], row["interface"]))}
    # One lock order shared with paired-gc; dry-run creates no files or locks.
    pair_lock = Paired(state).locked(nonblocking=True) if apply else nullcontext()
    with pair_lock, (guard._locked() if apply else nullcontext()):
        if transaction_present(state):
            return {**result, "reason": "active guard or paired transaction"}
        if not candidate_report["ok"]:
            return {**result, "reason": "diagnostic sources unavailable"}
        attempts = history(journal)
        if len(candidates) != 1:
            return {**result, "ok": not apply and not candidates,
                    "reason": "no eligible target" if not candidates else "ambiguous target"}
        selected = next(iter(candidates.values()))
        now = time.time()
        last = max((row["started_at"] for row in attempts if row["run_id"] == selected["run_id"]), default=0)
        if now < last + COOLDOWN:
            return {**result, "reason": "cooldown", "retry_after_seconds": math.ceil(last + COOLDOWN - now)}
        executable = resolve_octopus_bin(binary)
        if not healthy(home, executable):
            return {**result, "reason": "octopus.service or runtime status is not healthy"}
        if not apply:
            return {**result, "ok": True, "reason": "would submit native stop", "target": selected["run_id"]}
        # Obtain the watermark and persist intent before submitting Stop.
        # Re-read exact current evidence after all slower health checks.
        with closing(ledger(home)) as db:
            baseline = db.execute("SELECT COALESCE(MAX(seq),0) FROM movements").fetchone()[0]
        rows = current_evidence(home, selected, minimum_age)
        if not rows or transaction_present(state):
            return {**result, "reason": "stall no longer confirmed or transaction active"}
        attempt = {"run_id": selected["run_id"], "interface": selected["interface"],
                   "started_at": time.time(), "outcome": "intent"}
        attempts.append(attempt)
        atomic_write_json(journal, {"schema_version": 1, "attempts": attempts}, mode=0o600)
        deadline = time.monotonic() + timeout
        summary = {**result, "attempted": True, "target": selected["run_id"]}
        try:
            admission = stop_native(home, executable, selected["run_id"], min(55, timeout))
            summary["admission"] = admission
            if admission["accepted"]:
                confirmed = postcheck(home, selected, rows, baseline, admission, deadline)
                summary.update(ok=confirmed["confirmed"], postcheck=confirmed)
            else:
                summary["reason"] = "native stop refused"
        except (OSError, subprocess.TimeoutExpired, ValueError, sqlite3.Error) as exc:
            summary["reason"] = "recovery evidence unavailable: " + type(exc).__name__
        attempt.update(outcome="confirmed" if summary["ok"] else "unconfirmed", result=summary)
        atomic_write_json(journal, {"schema_version": 1, "attempts": attempts}, mode=0o600)
        return summary
