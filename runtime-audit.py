#!/usr/bin/env python3
"""Bounded read-only six-hour Octopus audit; only the report directory is written."""
from __future__ import annotations

import argparse
from collections import Counter, defaultdict
from contextlib import closing
from datetime import datetime, timezone
import fcntl
import hashlib
import importlib.util
import json
import math
import os
from pathlib import Path
import shutil
import sys
import time

from octopus_guard.config import atomic_write_bytes, atomic_write_json, systemd_env
from octopus_guard.systemd import get_unit_status
from octopus_guard.stalls import diagnose
from octopus_guard.telegram import send_telegram_alert

GROUP = -1005752643077
TOPICS = (4, 26, 75)
WINDOW = 6 * 3600
RULES = {"lost_tool_result", "swallowed_telegram_message", "slow_peer_wake", "stalled_turn_or_tool",
         "policy_or_verifier_cluster"}
BASE = Path(__file__).resolve().parent


def object_or_empty(value):
    return value if isinstance(value, dict) else {}


def load_json(path, limit=2**20):
    with path.open("rb") as src:
        body = src.read(limit + 1)
    if len(body) > limit:
        raise ValueError("oversize source")
    return object_or_empty(json.loads(body))


def timestamp_ms(value):
    try:
        if isinstance(value, str):
            stamp = datetime.fromisoformat(value.replace("Z", "+00:00"))
            return int(stamp.timestamp() * 1000) if stamp.tzinfo else None
    except ValueError:
        pass
    return None


def latency(ledger, lo, hi, t0, t1):
    sql = """SELECT * FROM movements WHERE seq BETWEEN ? AND ? AND kind='InterfaceOutbound'
             AND ((from_id='world_telegram' AND
                   (artifact_label='telegram.event' OR artifact_label GLOB 'telegram.event.*'
                    OR artifact_label='telegram.operation.result'))
                   OR (to_id='world_telegram' AND artifact_label='telegram.operation.request'))
             ORDER BY seq"""
    received, requests, delivered = {}, {}, {}
    unreadable = 0
    for row in ledger.db.execute(sql, (lo, hi)):
        try:
            p = ledger.payload(row)
        except (ValueError, OSError, KeyError, TypeError):
            unreadable += 1
            continue
        label, ms = row["artifact_label"], row["recorded_at_unix_ms"]
        call = p.get("correlation_id")
        call = (row["runtime_run"], call) if isinstance(call, str) and call else None
        if label.startswith("telegram.event"):
            chat = object_or_empty(p.get("chat")).get("id")
            topic, mid, sent = p.get("topic_id"), p.get("message_id"), timestamp_ms(p.get("sent_at"))
            if (chat == GROUP and topic in TOPICS and type(mid) is int and p.get("event") == "message"
                    and sent is not None and t0 <= sent <= t1):
                received.setdefault((topic, mid), sent)
        elif label == "telegram.operation.request" and call:
            a = object_or_empty(p.get("arguments"))
            if a.get("chat_id") == GROUP and a.get("topic_id") in TOPICS and type(a.get("reply_to_message_id")) is int:
                requests[call] = (a["topic_id"], a["reply_to_message_id"])
        elif label == "telegram.operation.result" and call in requests and p.get("ok") is True:
            key = requests[call]
            if key in received and ms <= t1 and ms >= received[key]:
                delivered.setdefault(key, ms - received[key])
    values = defaultdict(list)
    for (topic, _), elapsed in delivered.items():
        values[topic].append(elapsed / 1000)
    result = {}
    for topic in TOPICS:
        series = sorted(values[topic])
        def percentile(p):
            return round(series[math.ceil(p * len(series)) - 1], 2) if series else None
        result[str(topic)] = {"inbound": sum(t == topic for t, _ in received), "matched": len(series),
                              "p50_s": percentile(.5), "p95_s": percentile(.95)}
    return result, unreadable


def tree_stat(root):
    bytes_, files, dirs = 0, 0, 0
    stack = [root]
    while stack:
        with os.scandir(stack.pop()) as items:
            for item in items:
                if item.is_dir(follow_symlinks=False):
                    dirs += 1
                    stack.append(item.path)
                else:
                    files += 1
                    bytes_ += item.stat(follow_symlinks=False).st_size
    return {"bytes": bytes_, "files": files, "dirs": dirs}


def collector_module(home):
    path = home / ".local/share/octopus-turn-error-watch/watch.py"
    name = "_installed_turn_error_watch"
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise RuntimeError("watcher module unavailable")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


def peer_metrics(state, start, now):
    """Count local-only observations across both bounded metric segments."""
    counts, seen, unreadable = Counter(), set(), 0
    for name in ("metrics.jsonl", "metrics.jsonl.1"):
        try:
            with (state / name).open("rb") as src:
                # A concurrent append may leave an incomplete final line; skip it.
                raw = src.read(10 * 2**20 + 1)
            if len(raw) > 10 * 2**20:
                unreadable += 1
                continue
        except FileNotFoundError:
            continue
        except OSError:
            unreadable += 1
            continue
        for row in raw.splitlines(keepends=True):
            if not row.endswith(b"\n"):
                continue
            try:
                item = object_or_empty(json.loads(row))
            except (ValueError, RecursionError):
                unreadable += 1
                continue
            when, seq = item.get("observed_at_unix_ms"), item.get("seq")
            severity, run, detail = item.get("severity"), item.get("run_id"), item.get("detail")
            if (item.get("rule") != "slow_peer_wake" or type(when) is not int
                    or not start <= when <= now or type(seq) is not int
                    or severity not in ("warn", "crit") or not isinstance(run, str)
                    or not isinstance(detail, str)):
                continue
            key = (run, seq, severity, detail)
            if key not in seen:
                seen.add(key)
                counts[("home_" if run.startswith("run_operator_chat_home_") else "non_home_")
                       + severity] += 1
    return {"counts": dict(counts), "unreadable": unreadable}


def collect(home, root, previous):
    now = int(time.time() * 1000)
    start = now - WINDOW * 1000
    report = {"period_start_ms": start, "period_end_ms": now, "anomalies": [], "critical": []}
    problems, critical = report["anomalies"], report["critical"]
    mod = collector_module(home)
    ledger_dir = root / "ledger"
    # Opening a WAL DB without the existing shm can create auxiliary files even in mode=ro.
    if (ledger_dir / "ledger-index.sqlite-wal").exists() and not (ledger_dir / "ledger-index.sqlite-shm").is_file():
        raise RuntimeError("Refusing read-only SQLite open without existing WAL shared memory")
    watch_state = home / ".local/state/octopus-turn-error-watch"
    ledger = mod.Ledger(root)  # opens a SQLite URI with mode=ro and query_only
    with closing(ledger.db) as db:
        # Retain one consistent read transaction.
        if db.execute("PRAGMA query_only").fetchone()[0] != 1:
            raise RuntimeError("ledger query_only is not enabled")
        db.execute("BEGIN")
        head = ledger.head()
        # Obtain the interval's precise row and byte bounds from the index, not by opening the journal for writes.
        lo, hi, count, data_bytes = db.execute("""
                SELECT min(seq),max(seq),count(*),coalesce(sum(end_offset-start_offset),0)
                FROM movements WHERE recorded_at_unix_ms BETWEEN ? AND ?""", (start, now)).fetchone()
        report["index_head"] = head
        report["growth"] = {"lines": count, "journal_bytes": data_bytes,
                            "lines_per_hour": round(count / 6, 1), "MiB_per_hour": round(data_bytes / 6 / 2**20, 2)}
        report["turn_errors"] = 0
        report["incident_counts"] = {}
        report["incident_sequences"] = {}
        report["latest_batch"] = {}
        findings = {}
        try:
            latest = load_json(watch_state / "latest.json")
            if latest.get("schema") != "octopus.turn_error_batch":
                raise ValueError("wrong batch schema")
            sequences = {i["seq"] for key in ("errors", "incidents") for i in latest.get(key, [])
                         if isinstance(i, dict) and type(i.get("seq")) is int}
            batch_seqs = set()
            for seq in sequences:
                row = db.execute("SELECT recorded_at_unix_ms FROM movements WHERE seq=?", (seq,)).fetchone()
                if row and start <= row[0] <= now:
                    batch_seqs.add(seq)
            report["latest_batch"] = {key: sorted(i["seq"] for i in latest.get(key, [])
                if isinstance(i, dict) and type(i.get("seq")) is int and i["seq"] in batch_seqs)
                for key in ("errors", "incidents")}
            for item in latest.get("incidents", []):
                if isinstance(item, dict) and type(item.get("seq")) is int and item["seq"] in batch_seqs:
                    rule = item.get("rule")
                    rule = rule if rule in RULES else "other_watcher_rule"
                    findings[rule, item["seq"]] = item.get("severity") == "crit" and not mod.metrics_only(item)
        except FileNotFoundError:
            report["latest_batch"] = {"status": "no batch published"}
        except (ValueError, OSError, TypeError):
            problems.append("watch_latest_unreadable")
        if lo is not None:
            report["turn_errors"] = db.execute("""SELECT count(DISTINCT coalesce(artifact_id,cast(seq as text)))
                FROM movements WHERE seq BETWEEN ? AND ? AND recorded_at_unix_ms BETWEEN ? AND ?
                AND artifact_label='turn.error' AND kind='InterfaceOutbound'""", (lo, hi, start, now)).fetchone()[0]
            # Read bounded historical evidence; surface any truncation, never call it clean.
            floor = max(lo - 1, hi - 100_000)
            if floor != lo - 1:
                problems.append("incident_replay_truncated")
            events = [e for e in ledger.events(floor, hi) if e.ms <= now]
            meta = mod.Metadata(root)
            for item in mod.detect(events, now, lo - 1, meta.phase, meta.tool_open).values():
                rule = item["rule"] if item["rule"] in RULES else "other_watcher_rule"
                key = (rule, item["seq"])
                findings[key] = findings.get(key, False) or (item["severity"] == "crit" and not mod.metrics_only(item))
        report["incident_counts"] = dict(Counter(rule for rule, _ in findings))
        for rule, seq in sorted(findings):
            ls = report["incident_sequences"].setdefault(rule, [])
            if len(ls) < 10:
                ls.append(seq)
        critical.extend(sorted({f"incident:{rule}" for (rule, _), flag in findings.items() if flag}))
        report["telegram_T0_to_T4"], unreadable = latency(ledger, lo or 0, hi or 0, start, now)
        report["unreadable_telegram_artifacts"] = unreadable
        if unreadable:
            problems.append("unreadable_telegram_artifacts")
    report["slow_peer_wake_local_metrics"] = peer_metrics(watch_state, start, now)
    if report["slow_peer_wake_local_metrics"]["unreadable"]:
        problems.append("peer_metrics_unreadable")
    for key in ("ledger", "interfaces"):
        report[key] = tree_stat(root / key)
        prev_size = object_or_empty(previous.get(key)).get("bytes")
        if type(prev_size) is int:
            report[key]["delta_bytes_since_last_sample"] = report[key]["bytes"] - prev_size
    disk = shutil.disk_usage(root)
    report["disk"] = {"free_GiB": round(disk.free / 2**30, 2), "free_percent": round(disk.free * 100 / disk.total, 2)}
    if disk.free < 10 * 2**30 or disk.free / disk.total < .05:
        critical.append("low_disk")
    old_rate = object_or_empty(previous.get("growth")).get("MiB_per_hour")
    rate = report["growth"]["MiB_per_hour"]
    if rate > 50 or (type(old_rate) in (int, float) and rate > max(2 * old_rate, old_rate + 10)):
        problems.append("journal_growth")
    for topic, data in report["telegram_T0_to_T4"].items():
        prior = object_or_empty(object_or_empty(previous.get("telegram_T0_to_T4")).get(topic))
        old_p95 = prior.get("p95_s")
        p95 = data["p95_s"]
        if data["matched"] >= 3 and p95 is not None and (
            p95 > (180 if topic == "4" else 60) or
            (prior.get("matched", 0) >= 3 and old_p95 is not None and p95 > max(old_p95 * 1.5, old_p95 + 15))
        ):
            problems.append("latency_p95_topic_" + topic)
    guard_state = home / ".local/state/octopus-guard"
    overdue = []
    for path in sorted((guard_state / "active").glob("*.json")):
        tx = load_json(path)
        deadline = timestamp_ms(tx.get("deadline_at") or tx.get("expires_at"))
        if deadline is None or deadline <= now:
            overdue.append(path.stem)
    hc = load_json(guard_state / "healthcheck-state.json")
    checked = timestamp_ms(hc.get("last_checked_at"))
    report["guard"] = {"overdue": overdue, "last_check_ms": checked,
                       "consecutive_failures": hc.get("consecutive_failures")}
    if overdue:
        critical.append("overdue_guard_transaction")
    if checked is None or checked < now - 600_000:
        critical.append("stale_healthcheck")
    if type(hc.get("consecutive_failures")) is int and hc["consecutive_failures"] >= 2:
        critical.append("watchdog_unhealthy")
    report["units"] = {}
    for name in ("octopus-healthcheck.timer", "octopus-turn-error-watch.service"):
        status = get_unit_status(name)
        report["units"][name] = status["active_state"] if "active_state" in status else "unknown"
        if not status.get("active"):
            critical.append("inactive:" + name)
    if report["turn_errors"]:
        problems.append("turn_error")
    problems.extend(sorted(report["incident_counts"]))
    include_stall_diagnostics(root, report)
    report["status"] = "critical" if critical else "anomaly" if problems else "normal"
    return report



def include_stall_diagnostics(root, report):
    problems, critical = report["anomalies"], report["critical"]
    try:
        report["stall_diagnostics"] = diagnose(root)
        if not report["stall_diagnostics"]["ok"]:
            problems.append("stall_diagnostics_unavailable")
        for incident in report["stall_diagnostics"]["incidents"]:
            category = incident["kind"] + ":" + incident["interface"]
            (critical if incident["severity"] == "crit" else problems).append(category)
    except (OSError, ValueError):
        report["stall_diagnostics"] = {"ok": False, "incidents": [], "unavailable": ["scan_failed"]}
        problems.append("stall_diagnostics_unavailable")

def publish(out, report):
    when = datetime.fromtimestamp(report["period_end_ms"] / 1000, timezone.utc).isoformat()
    markdown = (f"# Octopus six-hour read-only audit — {when}\n\n"
                    f"Status: **{report['status']}**\n\n"
                    "T0 → T4: Telegram sent_at to first successful, explicitly correlated reply. "
                    "Unmatched or insufficient samples are not zeros.\n\n"
                    "```json\n" + json.dumps(report, indent=2, sort_keys=True) + "\n```\n")
    atomic_write_bytes(out / "latest.md", markdown.encode("utf-8"), mode=0o600)
    atomic_write_json(out / "latest.json", report, mode=0o600)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    options = parser.add_mutually_exclusive_group()
    options.add_argument("--notify", action="store_true")
    options.add_argument("--dry-run", action="store_true")
    args = parser.parse_args()
    sys.dont_write_bytecode = True
    os.umask(0o077)
    os.environ.update(systemd_env())
    home = Path.home()
    out = BASE / "audit-reports"
    if not args.dry_run:
        out.mkdir(mode=0o700, exist_ok=True)
    # Lock writes/notifications without touching production state.
    lock_fd = None
    if not args.dry_run:
        lock_fd = os.open(out / ".lock", os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
        fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    try:
        try:
            previous = load_json(out / "latest.json")
        except (OSError, ValueError):
            previous = {}
        try:
            report = collect(home, home / ".octopus", previous)
        except Exception as exc:
            report = {"period_end_ms": int(time.time() * 1000), "status": "critical",
                      "critical": ["collector_failed:" + type(exc).__name__]}
        if not args.dry_run:
            publish(out, report)
        if args.notify and report["critical"]:
            stamp = time.time()
            classes = sorted(set(report["critical"]))
            key = hashlib.sha256(json.dumps(classes).encode()).hexdigest()
            try:
                sent = load_json(out / "last-alert.json")
            except (OSError, ValueError):
                sent = {}
            if key != sent.get("key") or stamp - sent.get("at", 0) >= 24 * 3600:
                message = "[Octopus 6h audit] Critical on devenv-personal\n" + "\n".join(classes[:12])
                if send_telegram_alert(home / ".octopus", message, chat_id=GROUP, thread_id=7,
                                       source="runtime_audit", alert_type="audit", severity="crit").get("sent"):
                    atomic_write_json(out / "last-alert.json", {"key": key, "at": stamp}, mode=0o600)
        print(json.dumps(report, sort_keys=True))
        return 1 if any(x.startswith("collector_failed:") for x in report["critical"]) else 0
    finally:
        if lock_fd is not None:
            os.close(lock_fd)


if __name__ == "__main__":
    raise SystemExit(main())
