"""Command-line interface for octopus-guard."""

from __future__ import annotations

import argparse
import json
import os
import sqlite3
import sys
from pathlib import Path
from typing import Any, Sequence

from . import __version__
from .config import (
    DEFAULT_ALERT_COOLDOWN_SECONDS,
    DEFAULT_HEALTHCHECK_FAIL_THRESHOLD,
    DEFAULT_TTL_SECONDS,
    default_octopus_home,
    default_state_dir,
)
from .guard import GuardError, OctopusGuard
from .provider_health import (
    DEFAULT_CRASH_PID_THRESHOLD,
    DEFAULT_CRASH_WINDOW_SECONDS,
    DEFAULT_CURSOR_LAG_AGE_SECONDS,
    DEFAULT_CURSOR_LAG_SEQ_THRESHOLD,
    DEFAULT_DEFERRED_AGE_SECONDS,
    quarantine_poison_pills,
)
from .snapshot import SnapshotError
from .telegram import telegram_self_test, send_telegram_alert
from .bundles import capture_bundle, verify_bundle, stage_bundle
from .paired import Paired, PairedGateError
from .stalls import diagnose
from .stall_recovery import recover


def _build_parser() -> argparse.ArgumentParser:
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument(
        "--state-dir",
        type=Path,
        default=None,
        help=f"Guard state directory (default: {default_state_dir()})",
    )
    common.add_argument(
        "--octopus-bin",
        default=None,
        help="Path to octopus binary (default: OCTOPUS_BIN / PATH / ~/.local/bin/octopus)",
    )
    common.add_argument(
        "--json",
        action="store_true",
        dest="as_json",
        help="Emit machine-readable JSON output",
    )

    parser = argparse.ArgumentParser(
        prog="octopus-guard",
        description="Transactional declarative snapshot, dead-man's switch rollback, and healthcheck for Octopus.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    # begin
    p_begin = sub.add_parser("begin", parents=[common], help="Snapshot declarative state and arm rollback timer")
    p_begin.add_argument("--scope", action="append", default=[], metavar="RELPATH",
                           help="Restrict rollback to a declarative file or subtree (repeatable)")
    p_begin.add_argument("--ttl", type=int, default=DEFAULT_TTL_SECONDS, help="Auto-rollback TTL in seconds (default: 120)")
    p_begin.add_argument("--reason", default="unspecified", help="Reason for the change")
    p_begin.add_argument("--home", type=Path, default=None, help=f"Octopus home directory (default: {default_octopus_home()})")
    p_begin.add_argument("--no-timer", action="store_true", help="Do not arm a systemd rollback timer (testing only)")
    p_begin.add_argument("--no-restart", action="store_true", help="Pass --no-restart to the armed rollback timer")
    p_begin.add_argument("--no-alert", action="store_true", help="Pass --no-alert to the armed rollback timer")

    # verify
    p_verify = sub.add_parser("verify", parents=[common], help="Run Octopus verification gates")
    p_verify.add_argument("--home", type=Path, default=None, help=f"Octopus home directory (default: {default_octopus_home()})")
    p_verify.add_argument("--allow-package-drift", action="store_true", help="Skip `octopus packages check` gate")
    p_verify.add_argument("--smoke-cmd", default=None, help="Optional shell smoke test command (must exit 0)")

    # commit
    p_commit = sub.add_parser("commit", parents=[common], help="Verify gates and commit an active transaction")
    p_commit.add_argument("tx_id", help="Transaction ID returned by `begin`")
    p_commit.add_argument("--allow-package-drift", action="store_true", help="Skip `octopus packages check` gate")
    p_commit.add_argument("--smoke-cmd", default=None, help="Optional shell smoke test command (must exit 0)")
    p_commit.add_argument(
        "--auto-rollback-on-fail",
        action="store_true",
        help="Immediately rollback if verification fails",
    )
    p_commit.add_argument("--no-restart", action="store_true", help="If auto-rollback triggers, do not restart octopus.service")
    p_commit.add_argument("--no-alert", action="store_true", help="If auto-rollback triggers, do not send Telegram alert")

    # rollback
    p_rb = sub.add_parser("rollback", parents=[common], help="Rollback declarative state to a snapshot")
    p_rb.add_argument("--scope", action="append", default=[], metavar="RELPATH",
                           help="Restrict rollback to a declarative file or subtree (repeatable)")
    p_rb.add_argument("target", help="Transaction ID or `latest`")
    p_rb.add_argument("--reason", default="manual", help="Reason for rollback")
    p_rb.add_argument("--no-restart", action="store_true", help="Do not restart octopus.service")
    p_rb.add_argument("--no-alert", action="store_true", help="Do not send Telegram alert")
    p_rb.add_argument("--include-live-runs", action="store_true",
                      help="Permit rollback of live run JSON within the selected scope")
    p_rb.add_argument("--force", action="store_true", help="Force rollback even for an already committed/rolled-back tx_id")

    # status
    sub.add_parser("status", parents=[common], help="Show active transactions, last known good snapshot, and healthcheck timer")

    reconcile = sub.add_parser("reconcile", parents=[common], help="Recover expired transactions and rearm missing timers")
    reconcile.add_argument("--no-alert", action="store_true", help="Suppress direct rollback notifications")
    reconcile.add_argument("--home", type=Path, default=None, help=f"Octopus home directory for read-only provider diagnostics (default: {default_octopus_home()})")
    sub.add_parser("alert-self-test", parents=[common], help="Check Telegram destination and credential metadata without sending")
    for command in ("binary-snapshot", "verify-bundle", "binary-stage"):
        p = sub.add_parser(command, parents=[common])
        p.add_argument("tag")
        p.add_argument("--bundles-dir", type=Path, default=Path(__file__).resolve().parents[1] / "binary-bundles")
        if command == "binary-snapshot":
            p.add_argument("--root", type=Path, default=Path.home())
            p.add_argument("--include", action="append", required=True)
        if command == "binary-stage":
            p.add_argument("--destination", type=Path, required=True)

    paired = sub.add_parser("paired-rollout", parents=[common], help="Execute a journaled binary + declarative user rollout")
    paired.add_argument("--plan", type=Path, required=True)
    paired.add_argument("--smoke-cmd", default=None, help="Override smoke command in the reviewed plan")
    paired_status = sub.add_parser("paired-status", parents=[common], help="Read a paired rollout journal")
    paired_status.add_argument("pair_id")
    paired_rollback = sub.add_parser("paired-rollback", parents=[common], help="Restore an uncommitted pair")
    paired_rollback.add_argument("pair_id")
    paired_rollback.add_argument("--watchdog", action="store_true", help=argparse.SUPPRESS)

    paired_gc = sub.add_parser("paired-gc", parents=[common], help="Preview or archive a completed pair's swap artifacts")
    paired_gc.add_argument("pair_id")
    paired_gc.add_argument("--apply", action="store_true")

    for name in ("diagnose-stalls", "recover-stalls"):
        stall = sub.add_parser(name, parents=[common], help="Inspect stalled provider/intake state"
                               if name == "diagnose-stalls" else "Preview or submit a guarded native Stop")
        stall.add_argument("--home", type=Path, default=None)
        stall.add_argument("--minimum-age", type=int, default=300)
        if name == "diagnose-stalls":
            stall.add_argument("--cpu-percent", type=int, default=50)
            stall.add_argument("--cpu-age", type=int, default=600)
            stall.add_argument("--sample-seconds", type=float, default=2)
        else:
            stall.add_argument("--run", help="Exact run ID; mandatory for --apply")
            stall.add_argument("--apply", action="store_true")
            stall.add_argument("--notify", action="store_true", help="Report attempted Stop to Ops topic 7")
            stall.add_argument("--timeout", type=int, default=145)

    p_qpp = sub.add_parser(
        "quarantine-poison-pills",
        parents=[common],
        help="Preview (dry-run) or move confirmed terminal-error deferred-provider-turn poison pills into quarantine",
    )
    p_qpp.add_argument("--home", type=Path, default=None, help=f"Octopus home directory (default: {default_octopus_home()})")
    p_qpp.add_argument(
        "--interface",
        action="append",
        default=[],
        metavar="IFACE",
        help="Restrict scan/quarantine to exact world_provider_* interface ID(s) (repeatable)",
    )
    p_qpp.add_argument(
        "--deferred-age",
        type=int,
        default=DEFAULT_DEFERRED_AGE_SECONDS,
        help=f"Age threshold in seconds for deferred-provider-turn reporting (default: {DEFAULT_DEFERRED_AGE_SECONDS})",
    )
    p_qpp.add_argument(
        "--apply",
        action="store_true",
        help="Actually move confirmed poison-pill files (requires stopped target provider and no active guard transaction)",
    )

    # healthcheck
    p_hc = sub.add_parser("healthcheck", parents=[common], help="Reconcile, then check daemon/PID, control readiness, and provider health")
    p_hc.add_argument("--home", type=Path, default=None, help=f"Octopus home directory (default: {default_octopus_home()})")
    p_hc.add_argument("--no-alert", action="store_true", help="Suppress Telegram alert delivery")
    p_hc.add_argument(
        "--fail-threshold",
        type=int,
        default=DEFAULT_HEALTHCHECK_FAIL_THRESHOLD,
        help=f"Consecutive failures before alerting (default: {DEFAULT_HEALTHCHECK_FAIL_THRESHOLD})",
    )
    p_hc.add_argument(
        "--alert-cooldown",
        type=int,
        default=int(os.environ.get("OCTOPUS_GUARD_ALERT_COOLDOWN_SEC", DEFAULT_ALERT_COOLDOWN_SECONDS)),
        help=f"Minimum seconds between repeated alerts (default: {DEFAULT_ALERT_COOLDOWN_SECONDS})",
    )
    p_hc.add_argument(
        "--crash-window",
        type=int,
        default=DEFAULT_CRASH_WINDOW_SECONDS,
        help=f"Sliding window in seconds for provider crash-loop detection (default: {DEFAULT_CRASH_WINDOW_SECONDS})",
    )
    p_hc.add_argument(
        "--crash-pid-threshold",
        type=int,
        default=DEFAULT_CRASH_PID_THRESHOLD,
        help=f"Distinct PID threshold for Home provider crash-loop detection (default: {DEFAULT_CRASH_PID_THRESHOLD})",
    )
    p_hc.add_argument(
        "--cursor-lag-age",
        type=int,
        default=DEFAULT_CURSOR_LAG_AGE_SECONDS,
        help=f"Minimum ledger-cursor.json staleness age in seconds before lagging alerts (default: {DEFAULT_CURSOR_LAG_AGE_SECONDS})",
    )
    p_hc.add_argument(
        "--cursor-lag-seq",
        type=int,
        default=DEFAULT_CURSOR_LAG_SEQ_THRESHOLD,
        help=f"Sequence lag threshold when corroborated by deferred turns or crash loops (default: {DEFAULT_CURSOR_LAG_SEQ_THRESHOLD})",
    )
    p_hc.add_argument(
        "--deferred-age",
        type=int,
        default=DEFAULT_DEFERRED_AGE_SECONDS,
        help=f"Age threshold in seconds for stuck deferred-provider-turn files (default: {DEFAULT_DEFERRED_AGE_SECONDS})",
    )
    p_hc.add_argument(
        "--all-providers",
        action="store_true",
        help="Also scan non-Home world_provider_* interfaces for crash loops and cursor lag",
    )

    return parser


def _print_json(data: Any) -> None:
    print(json.dumps(data, indent=2, sort_keys=True, ensure_ascii=False))


def _print_verify_human(report: dict[str, Any]) -> None:
    status_word = "PASS" if report.get("ok") else "FAIL"
    print(f"verify: {status_word} (home={report.get('home')})")
    for name, gate in report.get("gates", {}).items():
        if gate.get("skipped"):
            tag = "SKIP"
        elif gate.get("ok"):
            tag = "PASS"
        else:
            tag = "FAIL"
        detail = ""
        if not gate.get("ok"):
            reason = gate.get("reason")
            if not reason and gate.get("errors"):
                first = gate["errors"][0]
                reason = f"{first.get('path')}: {first.get('error')}"
            detail = f" - {reason}" if reason else ""
        print(f"  [{tag}] {name}{detail}")


def main(argv: Sequence[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)

    if args.command in {"diagnose-stalls", "recover-stalls"}:
        home = (args.home or default_octopus_home()).expanduser().resolve()
        state = (args.state_dir or default_state_dir()).expanduser().resolve()
        try:
            if args.minimum_age < 60:
                raise GuardError("--minimum-age must be at least 60 seconds")
            if args.command == "diagnose-stalls":
                if not (0 < args.cpu_percent <= 100 and args.cpu_age >= 60 and 0.5 <= args.sample_seconds <= 15):
                    raise GuardError("invalid CPU diagnostic thresholds")
                res = diagnose(home, minimum_age=args.minimum_age, cpu_percent=args.cpu_percent,
                               cpu_age=args.cpu_age, sample=args.sample_seconds)
            else:
                if not 10 <= args.timeout <= 150:
                    raise GuardError("--timeout must be 10..150 seconds")
                if args.notify and not args.apply:
                    raise GuardError("--notify requires --apply")
                if args.apply and (not args.run or home != (Path.home() / ".octopus").resolve()
                                   or state != (Path.home() / ".local/state/octopus-guard").resolve()):
                    raise GuardError("--apply requires the default Home, shared Guard state, and --run")
                engine = OctopusGuard(state_dir=state, octopus_bin=args.octopus_bin) if args.apply else None
                res = recover(home, state, target=args.run, apply=args.apply, minimum_age=args.minimum_age,
                              timeout=args.timeout, binary=args.octopus_bin, guard=engine)
                if args.notify and res.get("attempted"):
                    try:
                        alert = send_telegram_alert(
                            home, f"[octopus-guard stall recovery] {res['target']}: "
                            + ("clearance confirmed" if res["ok"] else "clearance not confirmed"),
                            thread_id=7, source="stall_recovery", alert_type="recovery" if res["ok"] else "incident",
                            severity="info" if res["ok"] else "crit", state_dir=state)
                        res["notification_sent"] = bool(alert.get("sent"))
                    except (OSError, ValueError):
                        res["notification_sent"] = False
            _print_json(res)
            return 0 if res["ok"] else 1
        except (GuardError, OSError, ValueError, RuntimeError, sqlite3.Error) as exc:
            _print_json({"ok": False, "error": str(exc)})
            return 1

    guard = OctopusGuard(
        state_dir=args.state_dir,
        octopus_bin=args.octopus_bin,
    )

    try:
        if args.command.startswith("paired-"):
            controller = Paired(guard.state_dir)
            if args.command == "paired-rollout":
                plan = json.loads(args.plan.read_text())
                if args.smoke_cmd is not None:
                    plan["smoke_cmd"] = args.smoke_cmd
                res = controller.rollout(plan)
                ok = res.get("phase") == "committed"
            elif args.command == "paired-status":
                res = controller.load(args.pair_id)
                ok = True
            elif args.command == "paired-gc":
                res = controller.gc(args.pair_id, apply=args.apply)
                ok = res["ok"]
            else:
                res = controller.rollback(args.pair_id, watchdog=args.watchdog)
                ok = res.get("watchdog_waiting") or res.get("phase") == "committed" or (
                    res.get("phase") == "rolled_back" and res.get("service_healthy") is not False)
            _print_json({**res, "ok": ok})
            return 0 if ok else 1

        if args.command in ("reconcile", "alert-self-test", "binary-snapshot", "verify-bundle", "binary-stage"):
            if args.command == "reconcile":
                res = guard.reconcile(
                    no_alert=args.no_alert,
                    home=(args.home or default_octopus_home()),
                )
            elif args.command == "alert-self-test":
                res = telegram_self_test(default_octopus_home())
            elif args.command == "binary-snapshot":
                res = capture_bundle(args.bundles_dir, args.tag, args.root, args.include)
            elif args.command == "binary-stage":
                res = stage_bundle(args.bundles_dir, args.tag, args.destination)
            else:
                res = verify_bundle(args.bundles_dir, args.tag)
            _print_json(res)
            return 0 if res["ok"] else 1

        if args.command == "begin":
            res = guard.begin(
                ttl=args.ttl,
                reason=args.reason,
                home=args.home,
                no_timer=args.no_timer,
                no_restart=args.no_restart,
                no_alert=args.no_alert,
                scopes=args.scope,
            )
            if args.as_json:
                _print_json(res)
            else:
                print(res["tx_id"])
            return 0

        if args.command == "verify":
            res = guard.verify(
                home=args.home,
                allow_package_drift=args.allow_package_drift,
                smoke_cmd=args.smoke_cmd,
            )
            if args.as_json:
                _print_json(res)
            else:
                _print_verify_human(res)
            return 0 if res.get("ok") else 1

        if args.command == "commit":
            res = guard.commit(
                tx_id=args.tx_id,
                allow_package_drift=args.allow_package_drift,
                smoke_cmd=args.smoke_cmd,
                auto_rollback_on_fail=args.auto_rollback_on_fail,
                no_restart=args.no_restart,
                no_alert=args.no_alert,
            )
            if args.as_json:
                _print_json(res)
            else:
                if res.get("ok"):
                    print(f"committed {res['tx_id']} (last_known_good)")
                else:
                    print(f"commit FAILED for {args.tx_id}: {res.get('error') or res.get('status')}", file=sys.stderr)
                    if isinstance(res.get("verify"), dict):
                        _print_verify_human(res["verify"])
            return 0 if res.get("ok") else 1

        if args.command == "rollback":
            res = guard.rollback(
                tx_id_or_latest=args.target,
                reason=args.reason,
                no_restart=args.no_restart,
                no_alert=args.no_alert,
                force=args.force,
                scopes=args.scope,
                include_live_runs=args.include_live_runs,
            )
            if args.as_json:
                _print_json(res)
            else:
                skipped = res.get("restore", {}).get("skipped_live_runs", [])
                if skipped:
                    print("WARNING: preserved changed live runs: " + ", ".join(skipped))
                if res.get("noop"):
                    print(f"rollback noop for {res.get('tx_id')}: {res.get('status')}")
                elif res.get("ok"):
                    rb = res.get("restore", {})
                    print(
                        f"rolled back {res.get('tx_id')} (reason={res.get('reason')}, "
                        f"restored={rb.get('restored_files', 0)}, removed={rb.get('removed_files', 0)})"
                    )
                else:
                    print(f"rollback FAILED: {res.get('error') or 'post-checks failed'}", file=sys.stderr)
            return 0 if res.get("ok") else 1

        if args.command == "status":
            res = guard.status()
            if args.as_json:
                _print_json(res)
            else:
                active = res["active_transactions"]
                lkg = res["last_known_good"]
                hc = res["healthcheck_timer"]
                print(f"state_dir: {res['state_dir']}")
                print(f"active_transactions: {len(active)}")
                for tx in active:
                    t_state = (tx.get("timer_status") or {}).get("active_state", "unknown")
                    print(f"  - {tx['tx_id']} (deadline={tx.get('deadline_at')}, timer={t_state}, reason={tx.get('reason')})")
                if lkg:
                    print(f"last_known_good: {lkg['tx_id']} (committed={lkg.get('committed_at')})")
                else:
                    print("last_known_good: none")
                print(f"snapshots: {res['snapshot_count']}")
                print(
                    f"healthcheck_timer: {hc.get('active_state', 'unknown')} "
                    f"(next={hc.get('next_elapse') or 'n/a'})"
                )
            return 0

        if args.command == "quarantine-poison-pills":
            if args.deferred_age < 1:
                raise GuardError("--deferred-age must be >= 1 second")
            target_home = (args.home or default_octopus_home()).expanduser().resolve()
            res = quarantine_poison_pills(
                home=target_home,
                state_dir=guard.state_dir,
                apply=args.apply,
                interfaces=args.interface or None,
                deferred_age_seconds=args.deferred_age,
                guard=guard if args.apply else None,
            )
            if args.as_json:
                _print_json(res)
            else:
                mode = "DRY-RUN" if res.get("dry_run") else "APPLY"
                print(f"quarantine-poison-pills [{mode}]: {res.get('reason')}")
                for item in res.get("quarantined", []):
                    print(f"  moved {item['source']} -> {item['destination']}")
                if res.get("dry_run"):
                    for item in res.get("eligible", []):
                        print(f"  eligible: {item['interface']} seq={item['seq']} ({item['path']})")
            return 0 if res.get("ok") else 1

        if args.command == "healthcheck":
            if any(
                v < 1
                for v in (
                    args.crash_window,
                    args.crash_pid_threshold,
                    args.cursor_lag_age,
                    args.cursor_lag_seq,
                    args.deferred_age,
                )
            ):
                raise GuardError("healthcheck provider thresholds must be >= 1")
            res = guard.healthcheck(
                home=args.home,
                no_alert=args.no_alert,
                fail_threshold=args.fail_threshold,
                alert_cooldown_sec=args.alert_cooldown,
                crash_window_seconds=args.crash_window,
                crash_pid_threshold=args.crash_pid_threshold,
                cursor_lag_age_seconds=args.cursor_lag_age,
                cursor_lag_seq_threshold=args.cursor_lag_seq,
                deferred_age_seconds=args.deferred_age,
                include_all_providers=args.all_providers,
            )
            if args.as_json:
                _print_json(res)
            else:
                tag = "HEALTHY" if res.get("ok") else "UNHEALTHY"
                cf = (res.get("state") or {}).get("consecutive_failures", 0)
                print(f"healthcheck: {tag} (consecutive_failures={cf})")
                if not res.get("ok"):
                    print(f"  failed_gates: {', '.join(res.get('failed_gates', []))}")
                ph = (res.get("gates") or {}).get("provider_health") or {}
                for inc in ph.get("incidents") or []:
                    print(f"  [{inc.get('severity', 'crit').upper()}] {inc.get('kind')} ({inc.get('interface')}): {inc.get('reason')}")
            return 0 if res.get("ok") else 1

        parser.error(f"unknown command: {args.command}")
        return 2
    except (GuardError, SnapshotError, OSError, ValueError) as exc:
        if getattr(args, "as_json", False):
            _print_json({"ok": False, "error": str(exc),
                         **(exc.details if isinstance(exc, PairedGateError) else {})})
        else:
            print(f"error: {exc}", file=sys.stderr)
        return 1
