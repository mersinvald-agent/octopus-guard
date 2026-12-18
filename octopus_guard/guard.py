"""Transactional guard engine: begin, verify, commit, rollback, status, and healthcheck."""

from __future__ import annotations

import contextlib
import fcntl
import math
import os
import socket
from datetime import timedelta
from pathlib import Path
from typing import Any, Callable, Iterator

from .config import (
    DEFAULT_ALERT_COOLDOWN_SECONDS,
    OCTOPUS_SERVICE_UNIT,
    DEFAULT_HEALTHCHECK_FAIL_THRESHOLD,
    DEFAULT_MAX_SNAPSHOTS,
    DEFAULT_RESTART_WAIT_SECONDS,
    DEFAULT_TTL_SECONDS,
    append_jsonl,
    atomic_write_json,
    default_guard_bin,
    default_octopus_home,
    default_state_dir,
    ensure_secure_dir,
    generate_tx_id,
    iso_utc,
    parse_iso_utc,
    read_json,
    resolve_octopus_bin,
    utc_now,
)
from .gates import check_declarative_json, check_doctor, check_status, run_verify
from .provider_health import (
    DEFAULT_CRASH_PID_THRESHOLD,
    DEFAULT_CRASH_WINDOW_SECONDS,
    DEFAULT_CURSOR_LAG_AGE_SECONDS,
    DEFAULT_CURSOR_LAG_SEQ_THRESHOLD,
    DEFAULT_DEFERRED_AGE_SECONDS,
    check_provider_health,
)
from .snapshot import (
    SnapshotError,
    create_snapshot,
    list_snapshots,
    normalize_scopes,
    restore_snapshot,
    rotate_snapshots,
)
from .systemd import (
    SystemdError,
    arm_rollback_timer,
    disarm_rollback_timer,
    get_healthcheck_timer_status,
    get_unit_status,
    restart_octopus_and_wait,
)
from .telegram import redact_alert, send_telegram_alert


DEFAULT_HEALTHCHECK_STATUS_TIMEOUT = 90

class GuardError(RuntimeError):
    """Raised on invalid transaction state or failed guard operation."""


class OctopusGuard:
    """Stateful transactional controller for safe Octopus declarative updates."""

    def __init__(
        self,
        state_dir: Path | None = None,
        octopus_bin: str | None = None,
        guard_bin: Path | str | None = None,
        max_snapshots: int = DEFAULT_MAX_SNAPSHOTS,
        arm_timer_fn: Callable[..., dict[str, Any]] = arm_rollback_timer,
        disarm_timer_fn: Callable[..., dict[str, Any]] = disarm_rollback_timer,
        restart_fn: Callable[..., dict[str, Any]] = restart_octopus_and_wait,
        alert_fn: Callable[..., dict[str, Any]] = send_telegram_alert,
        unit_status_fn: Callable[[str], dict[str, Any]] = get_unit_status,
        healthcheck_timer_status_fn: Callable[[], dict[str, Any]] = get_healthcheck_timer_status,
        verify_fn: Callable[..., dict[str, Any]] = run_verify,
        doctor_fn: Callable[..., dict[str, Any]] = check_doctor,
        status_fn: Callable[..., dict[str, Any]] = check_status,
        provider_health_fn: Callable[..., dict[str, Any]] = check_provider_health,
    ) -> None:
        self.state_dir = (state_dir or default_state_dir()).expanduser().resolve()
        self.octopus_bin = resolve_octopus_bin(octopus_bin)
        self.guard_bin = Path(guard_bin) if guard_bin else default_guard_bin()
        self.max_snapshots = max(1, int(max_snapshots))

        self._arm_timer = arm_timer_fn
        self._disarm_timer = disarm_timer_fn
        self._restart = restart_fn
        self._alert = alert_fn
        self._unit_status = unit_status_fn
        self._healthcheck_timer_status = healthcheck_timer_status_fn
        self._verify = verify_fn
        self._doctor = doctor_fn
        self._status = status_fn
        self._provider_health = provider_health_fn

        self.snapshots_dir = self.state_dir / "snapshots"
        self.active_dir = self.state_dir / "active"
        self.completed_dir = self.state_dir / "completed"
        self.failed_dir = self.state_dir / "failed"
        self.history_path = self.state_dir / "history.jsonl"
        self.lkg_path = self.state_dir / "last_known_good.json"
        self.healthcheck_state_path = self.state_dir / "healthcheck-state.json"
        self.lock_path = self.state_dir / "guard.lock"
        self.healthcheck_lock_path = self.state_dir / "healthcheck.lock"

    def ensure_layout(self) -> None:
        ensure_secure_dir(self.state_dir, 0o700)
        ensure_secure_dir(self.snapshots_dir, 0o700)
        ensure_secure_dir(self.active_dir, 0o700)
        ensure_secure_dir(self.completed_dir, 0o700)
        ensure_secure_dir(self.failed_dir, 0o700)

    @contextlib.contextmanager
    def _locked(self, lock_file: Path | None = None) -> Iterator[None]:
        self.ensure_layout()
        target = lock_file or self.lock_path
        fd = os.open(target, os.O_RDWR | os.O_CREAT, 0o600)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX)
            try:
                yield
            finally:
                fcntl.flock(fd, fcntl.LOCK_UN)
        finally:
            os.close(fd)

    def _log_history(self, event: str, payload: dict[str, Any]) -> None:
        record = {
            "ts": iso_utc(),
            "event": event,
            "host": socket.gethostname(),
            **payload,
        }
        append_jsonl(self.history_path, record, mode=0o600)

    def _active_tx_path(self, tx_id: str) -> Path:
        return self.active_dir / f"{tx_id}.json"

    def _completed_tx_path(self, tx_id: str) -> Path:
        return self.completed_dir / f"{tx_id}.json"

    def _load_active_txs(self) -> list[dict[str, Any]]:
        if not self.active_dir.is_dir():
            return []
        txs: list[dict[str, Any]] = []
        for f in sorted(self.active_dir.glob("*.json")):
            try:
                txs.append(read_json(f))
            except Exception:
                continue
        txs.sort(key=lambda item: (item.get("created_at", ""), item.get("tx_id", "")), reverse=True)
        return txs

    def _load_lkg(self) -> dict[str, Any] | None:
        if not self.lkg_path.is_file():
            return None
        try:
            data = read_json(self.lkg_path)
            return data if isinstance(data, dict) else None
        except Exception:
            return None

    def _latest_snapshot_dir(self, home: Path | None = None) -> Path | None:
        snaps = list_snapshots(self.snapshots_dir)
        home_str = str(home.resolve()) if home is not None else None
        for snap in snaps:
            if home_str is None or snap.get("home") == home_str:
                p = Path(snap["dir"])
                if (p / "manifest.json").is_file():
                    return p
        return None

    def _protected_tx_ids(self) -> set[str]:
        protected = {tx["tx_id"] for tx in self._load_active_txs() if tx.get("tx_id")}
        lkg = self._load_lkg()
        if lkg and lkg.get("tx_id"):
            protected.add(str(lkg["tx_id"]))
        return protected

    def _paired_mutation_fenced(self, owner: str | None = None) -> bool:
        # The paired journal remains authoritative after its declarative record
        # has been completed, until A has started and passed post-restore gates.
        for journal in (self.state_dir / "paired").glob("pair-*/journal.json"):
            data = read_json(journal)
            if (data.get("phase") not in {"prepared", "committed", "rolled_back"}
                    and (owner is None or data.get("pair_id") != owner)):
                return True
        return False

    # ------------------------------------------------------------------
    # begin
    # ------------------------------------------------------------------
    def begin(
        self,
        ttl: int = DEFAULT_TTL_SECONDS,
        reason: str = "unspecified",
        home: Path | None = None,
        no_timer: bool = False,
        no_restart: bool = False,
        no_alert: bool = False,
        scopes: tuple[str, ...] = (),
        paired_owner: str | None = None,
    ) -> dict[str, Any]:
        scopes = normalize_scopes(scopes)
        if paired_owner and (not no_timer or not no_restart or not scopes):
            raise GuardError("paired transactions require scopes and an exclusive external watchdog")
        if ttl < 1:
            raise GuardError(f"TTL must be >= 1 second, got {ttl}")
        target_home = (home or default_octopus_home()).expanduser().resolve()
        if not target_home.is_dir():
            raise GuardError(f"Octopus home directory not found: {target_home}")

        with self._locked():
            if self._paired_mutation_fenced(paired_owner):
                raise GuardError("a paired rollout/recovery owns declarative mutation")
            if any(self.active_dir.glob("*.json")):
                raise GuardError("Another transaction is active; run reconcile or finish it first")
            now = utc_now()
            tx_id = generate_tx_id(now)
            while (self.snapshots_dir / tx_id).exists() or self._active_tx_path(tx_id).exists():
                tx_id = generate_tx_id(utc_now())

            prev_snap = self._latest_snapshot_dir(home=target_home)
            snapshot_dir = self.snapshots_dir / tx_id
            manifest = create_snapshot(
                home=target_home,
                snapshot_dir=snapshot_dir,
                prev_snapshot_dir=prev_snap,
                tx_id=tx_id,
                reason=reason,
                kind="snapshot",
                scopes=scopes,
                paired_owner=paired_owner,
            )

            now = utc_now()
            created_at = iso_utc(now)
            deadline_at = iso_utc(now + timedelta(seconds=int(ttl)))
            timer_unit = f"octopus-guard-rollback-{tx_id}.timer"

            tx_record: dict[str, Any] = {
                "schema_version": 1,
                "tx_id": tx_id,
                "status": "active",
                "reason": reason,
                "ttl": int(ttl),
                "created_at": created_at,
                "deadline_at": deadline_at,
                "timer_unit": timer_unit,
                "timer_armed": False,
                "timer_disabled": bool(no_timer),
                "octopus_bin": self.octopus_bin,
                "home": str(target_home),
                "snapshot_dir": str(snapshot_dir),
                "no_restart": bool(no_restart),
                "no_alert": bool(no_alert),
                "scopes": list(scopes),
            }
            if paired_owner:
                tx_record["paired_owner"] = paired_owner
            active_path = self._active_tx_path(tx_id)
            atomic_write_json(active_path, tx_record, mode=0o600)

            if not no_timer:
                try:
                    self._ensure_timer(tx_record, int(ttl))
                    atomic_write_json(active_path, tx_record, mode=0o600)
                except Exception as exc:
                    active_path.unlink(missing_ok=True)
                    self._log_history(
                        "begin_failed",
                        {"tx_id": tx_id, "home": str(target_home), "reason": reason, "error": str(exc)},
                    )
                    raise GuardError(f"Failed to arm dead-man's switch timer: {exc}") from exc

            rotated = rotate_snapshots(
                self.snapshots_dir,
                max_keep=self.max_snapshots,
                protected_tx_ids=self._protected_tx_ids(),
            )

            self._log_history(
                "begin",
                {
                    "tx_id": tx_id,
                    "home": str(target_home),
                    "reason": reason,
                    "ttl": int(ttl),
                    "deadline_at": deadline_at,
                    "timer_unit": tx_record["timer_unit"],
                    "timer_armed": tx_record["timer_armed"],
                    "snapshot_stats": manifest.get("stats", {}),
                    "rotated_snapshots": rotated,
                },
            )

            return {
                "ok": True,
                "tx_id": tx_id,
                "home": str(target_home),
                "reason": reason,
                "ttl": int(ttl),
                "created_at": created_at,
                "deadline_at": deadline_at,
                "snapshot_dir": str(snapshot_dir),
                "timer_unit": tx_record["timer_unit"],
                "timer_armed": tx_record["timer_armed"],
                "snapshot_stats": manifest.get("stats", {}),
                "rotated_snapshots": rotated,
            }

    def _ensure_timer(self, tx: dict[str, Any], ttl: int) -> None:
        info = self._arm_timer(
            tx_id=tx["tx_id"], ttl=ttl, guard_bin=self.guard_bin,
            state_dir=self.state_dir, no_restart=bool(tx.get("no_restart")),
            no_alert=bool(tx.get("no_alert")),
            octopus_bin=tx.get("octopus_bin") or self.octopus_bin,
        )
        unit = info.get("timer_unit", tx["timer_unit"])
        if not self._timer_waiting(self._unit_status(unit)):
            raise GuardError(f"{unit} did not enter active/waiting state")
        tx.update(timer_armed=True, timer_unit=unit)

    @staticmethod
    def _timer_waiting(status: dict[str, Any]) -> bool:
        return bool(status.get("active")) and status.get("sub_state") == "waiting"

    @staticmethod
    def _deadline(tx: dict[str, Any]):
        return parse_iso_utc(tx.get("deadline_at") or tx.get("expires_at"))

    def reconcile(self, no_alert: bool = False, home: Path | None = None) -> dict[str, Any]:
        """Repair lost timers and recover expired transactions out of band."""
        with self._locked():
            results = []
            suppressible = []
            for path in sorted(self.active_dir.glob("*.json")):
                try:
                    tx = read_json(path)
                    tx_id = tx["tx_id"]
                    if path != self._active_tx_path(tx_id):
                        raise GuardError("transaction ID does not match active record")
                    if self._completed_tx_path(tx_id).is_file():
                        path.unlink()
                        result = {"ok": True, "action": "cleared_completed"}
                    else:
                        deadline = self._deadline(tx)
                        if deadline is None:
                            raise GuardError("invalid transaction deadline")
                        remaining = (deadline - utc_now()).total_seconds()
                        if tx.get("paired_owner"):
                            # Do not enter any declarative-only recovery path.
                            result = {"ok": True, "action": "paired_watchdog_owned"}
                        elif remaining <= 0:
                            rb = self._rollback_unlocked(tx_id, reason="reconcile_expired", no_alert=no_alert)
                            result = {
                                "ok": rb.get("rollback_applied", False) and rb.get("post_rollback_healthy", False),
                                "action": "rollback",
                                "rollback_applied": rb.get("rollback_applied", False),
                                "post_rollback_healthy": rb.get("post_rollback_healthy"),
                            }
                        elif tx.get("timer_disabled"):
                            result = {"ok": True, "action": "timer_disabled"}
                        else:
                            unit = tx["timer_unit"]
                            status = self._unit_status(unit)
                            if self._timer_waiting(status):
                                result = {"ok": True, "action": "timer_waiting"}
                            elif status.get("sub_state") == "running":
                                # Already dispatched. The service needs guard.lock to finish.
                                result = {"ok": True, "action": "timer_dispatched"}
                            else:
                                if status.get("load_state") == "loaded":
                                    self._disarm_timer(unit)
                                remaining = (deadline - utc_now()).total_seconds()
                                self._ensure_timer(tx, max(1, math.ceil(remaining)))
                                atomic_write_json(path, tx, mode=0o600)
                                result = {"ok": True, "action": "timer_rearmed", "severity": "warning"}
                        if result["ok"] and result["action"] != "rollback" and deadline > utc_now():
                            suppressible.append(tx_id)
                except Exception as exc:
                    result = {"ok": False, "action": "reconcile_failed", "error_type": type(exc).__name__}
                result["tx_id"] = path.stem
                results.append(result)
                if result["action"] not in ("timer_waiting", "timer_disabled", "timer_dispatched", "paired_watchdog_owned"):
                    self._log_history("reconcile", result)
            report: dict[str, Any] = {
                "ok": all(r["ok"] for r in results),
                "transactions": results,
                "suppressible": suppressible,
            }
            if home is not None:
                report["provider_health"] = self._provider_health(home.expanduser().resolve())
            return report

    # ------------------------------------------------------------------
    # verify
    # ------------------------------------------------------------------
    def verify(
        self,
        home: Path | None = None,
        allow_package_drift: bool = False,
        smoke_cmd: str | None = None,
    ) -> dict[str, Any]:
        target_home = (home or default_octopus_home()).expanduser().resolve()
        return self._verify(
            home=target_home,
            octopus_bin=self.octopus_bin,
            allow_package_drift=allow_package_drift,
            smoke_cmd=smoke_cmd,
            include_packages=True,
        )

    # ------------------------------------------------------------------
    # commit
    # ------------------------------------------------------------------
    def commit(
        self,
        tx_id: str,
        allow_package_drift: bool = False,
        smoke_cmd: str | None = None,
        auto_rollback_on_fail: bool = False,
        no_restart: bool = False,
        no_alert: bool = False,
        paired_owner: str | None = None,
        paired_deadline: float | None = None,
    ) -> dict[str, Any]:
        with self._locked():
            active_path = self._active_tx_path(tx_id)
            completed_path = self._completed_tx_path(tx_id)

            if not active_path.is_file():
                if completed_path.is_file():
                    comp = read_json(completed_path)
                    status = comp.get("status")
                    if status == "committed":
                        return {
                            "ok": True,
                            "tx_id": tx_id,
                            "status": "already_committed",
                            "committed_at": comp.get("committed_at"),
                        }
                    return {
                        "ok": False,
                        "tx_id": tx_id,
                        "status": status or "completed",
                        "error": f"transaction {tx_id} is already {status}",
                    }
                return {
                    "ok": False,
                    "tx_id": tx_id,
                    "error": f"transaction not found: {tx_id}",
                }

            tx = read_json(active_path)
            if tx.get("paired_owner") != paired_owner:
                return {"ok": False, "tx_id": tx_id, "error": "transaction owned by paired coordinator"}
            if paired_owner and (auto_rollback_on_fail or allow_package_drift or paired_deadline is None):
                raise GuardError("unsafe paired commit options")
            target_home = Path(tx["home"]).resolve()

            verify_report = self._verify(
                home=target_home,
                octopus_bin=self.octopus_bin,
                allow_package_drift=allow_package_drift,
                smoke_cmd=smoke_cmd,
                include_packages=True,
            )

            if not verify_report.get("ok"):
                self._log_history(
                    "commit_failed",
                    {
                        "tx_id": tx_id,
                        "home": str(target_home),
                        "failed_gates": verify_report.get("failed_gates", []),
                        "auto_rollback_on_fail": bool(auto_rollback_on_fail),
                    },
                )
                if auto_rollback_on_fail:
                    rb_report = self._rollback_unlocked(
                        tx_id_or_latest=tx_id,
                        reason="verify_failed",
                        no_restart=no_restart or bool(tx.get("no_restart")),
                        no_alert=no_alert or bool(tx.get("no_alert")),
                        force=False,
                    )
                    return {
                        "ok": False,
                        "tx_id": tx_id,
                        "status": "rolled_back",
                        "auto_rolled_back": True,
                        "verify": verify_report,
                        "rollback": rb_report,
                    }

                return {
                    "ok": False,
                    "tx_id": tx_id,
                    "status": "active",
                    "timer_still_armed": bool(tx.get("timer_armed")),
                    "timer_unit": tx.get("timer_unit"),
                    "verify": verify_report,
                }

            deadline = self._deadline(tx)
            if (deadline is None or deadline <= utc_now()
                    or (paired_deadline is not None and utc_now().timestamp() >= paired_deadline)):
                return {"ok": False, "tx_id": tx_id, "status": "expired", "error": "run reconcile"}
            # Gates are green! Transition state durably BEFORE disarming timer (under guard.lock).
            committed_at = iso_utc()
            completed_record = {
                **tx,
                "status": "committed",
                "committed_at": committed_at,
                "last_known_good": True,
                "verify_summary": {
                    "ok": True,
                    "failed_gates": [],
                },
            }
            atomic_write_json(completed_path, completed_record, mode=0o600)
            active_path.unlink(missing_ok=True)

            lkg_record = {
                "schema_version": 1,
                "tx_id": tx_id,
                "home": str(target_home),
                "snapshot_dir": tx["snapshot_dir"],
                "reason": tx.get("reason", ""),
                "scopes": tx.get("scopes", []),
                "created_at": tx.get("created_at"),
                "committed_at": committed_at,
            }
            if paired_owner:
                lkg_record["paired_owner"] = paired_owner
            atomic_write_json(self.lkg_path, lkg_record, mode=0o600)

            disarm_info: dict[str, Any] | None = None
            if tx.get("timer_armed") and tx.get("timer_unit"):
                disarm_info = self._disarm_timer(tx["timer_unit"])

            self._log_history(
                "commit",
                {
                    "tx_id": tx_id,
                    "home": str(target_home),
                    "committed_at": committed_at,
                    "timer_disarmed": disarm_info,
                },
            )

            return {
                "ok": True,
                "tx_id": tx_id,
                "status": "committed",
                "committed_at": committed_at,
                "home": str(target_home),
                "snapshot_dir": tx["snapshot_dir"],
                "last_known_good": True,
                "timer_disarmed": disarm_info,
                "verify": verify_report,
            }

    # ------------------------------------------------------------------
    # rollback
    # ------------------------------------------------------------------
    def rollback(
        self,
        tx_id_or_latest: str,
        reason: str = "manual",
        no_restart: bool = False,
        no_alert: bool = False,
        force: bool = False,
        scopes: tuple[str, ...] = (),
        include_live_runs: bool = False,
        paired_owner: str | None = None,
    ) -> dict[str, Any]:
        with self._locked():
            return self._rollback_unlocked(
                tx_id_or_latest=tx_id_or_latest,
                reason=reason,
                no_restart=no_restart,
                no_alert=no_alert,
                force=force,
                scopes=scopes,
                include_live_runs=include_live_runs,
                paired_owner=paired_owner,
            )

    def _resolve_rollback_target(
        self,
        tx_id_or_latest: str,
    ) -> tuple[str | None, dict[str, Any] | None, Path | None, bool, str | None]:
        """Return (tx_id, tx_meta, snapshot_dir, is_active, resolution_error)."""
        if tx_id_or_latest == "latest":
            active = self._load_active_txs()
            if active:
                tx = active[0]
                return tx["tx_id"], tx, Path(tx["snapshot_dir"]), True, None
            lkg = self._load_lkg()
            if lkg and lkg.get("tx_id") and Path(lkg["snapshot_dir"]).is_dir():
                return str(lkg["tx_id"]), lkg, Path(lkg["snapshot_dir"]), False, None
            snaps = list_snapshots(self.snapshots_dir)
            if snaps:
                snap = snaps[0]
                archived = read_json(Path(snap["dir"]) / "manifest.json")
                snap["paired_owner"] = archived.get("paired_owner")
                return snap["tx_id"], snap, Path(snap["dir"]), False, None
            return None, None, None, False, "no active transactions, last_known_good, or snapshots available"

        tx_id = tx_id_or_latest
        active_path = self._active_tx_path(tx_id)
        if active_path.is_file():
            tx = read_json(active_path)
            return tx_id, tx, Path(tx["snapshot_dir"]), True, None

        completed_path = self._completed_tx_path(tx_id)
        if completed_path.is_file():
            comp = read_json(completed_path)
            return tx_id, comp, Path(comp["snapshot_dir"]), False, None

        snap_dir = self.snapshots_dir / tx_id
        if (snap_dir / "manifest.json").is_file():
            manifest = read_json(snap_dir / "manifest.json")
            meta = {
                "tx_id": tx_id,
                "home": manifest.get("home", str(default_octopus_home())),
                "snapshot_dir": str(snap_dir),
                "status": "snapshot_only",
                "scopes": manifest.get("scopes", []),
                "paired_owner": manifest.get("paired_owner"),
            }
            return tx_id, meta, snap_dir, False, None

        return None, None, None, False, f"transaction or snapshot not found: {tx_id}"

    def _rollback_unlocked(
        self,
        tx_id_or_latest: str,
        reason: str = "manual",
        no_restart: bool = False,
        no_alert: bool = False,
        force: bool = False,
        scopes: tuple[str, ...] = (),
        include_live_runs: bool = False,
        paired_owner: str | None = None,
    ) -> dict[str, Any]:
        if self._paired_mutation_fenced(paired_owner):
            return {"ok": False, "error": "a paired rollout/recovery owns declarative mutation"}
        is_latest_request = tx_id_or_latest == "latest"
        tx_id, meta, snapshot_dir, is_active, err = self._resolve_rollback_target(tx_id_or_latest)
        if err or tx_id is None or meta is None or snapshot_dir is None:
            return {"ok": False, "error": err or "rollback target unavailable"}

        if (meta.get("paired_owner") != paired_owner or
                (not paired_owner and any(tx.get("paired_owner") for tx in self._load_active_txs()))):
            return {"ok": False, "error": "transaction owned by paired coordinator", "tx_id": tx_id}
        if paired_owner and (not is_active or not no_restart or scopes or include_live_runs or force):
            return {"ok": False, "error": "unsafe paired restore options", "tx_id": tx_id}

        if reason == "ttl_expired" and not is_active:
            return {"ok": True, "noop": True, "tx_id": tx_id,
                    "status": "already_committed" if meta.get("status") == "committed" else "not_active"}

        # Idempotent guard: if an explicit tx_id is already committed or rolled back,
        # exit 0 quietly (prevents timer vs commit race).
        status = meta.get("status")
        if not is_active and not is_latest_request and not force:
            if status == "committed":
                self._log_history(
                    "rollback_skipped",
                    {"tx_id": tx_id, "reason": reason, "status": "already_committed"},
                )
                return {
                    "ok": True,
                    "noop": True,
                    "tx_id": tx_id,
                    "status": "already_committed",
                    "reason": reason,
                }
            if status == "rolled_back":
                self._log_history(
                    "rollback_skipped",
                    {"tx_id": tx_id, "reason": reason, "status": "already_rolled_back"},
                )
                return {
                    "ok": True,
                    "noop": True,
                    "tx_id": tx_id,
                    "status": "already_rolled_back",
                    "reason": reason,
                }

        target_home = Path(meta.get("home") or str(default_octopus_home())).resolve()
        rollback_bin = meta.get("octopus_bin") or self.octopus_bin
        if not (snapshot_dir / "manifest.json").is_file():
            return {"ok": False, "tx_id": tx_id, "error": f"snapshot missing: {snapshot_dir}"}

        scopes = normalize_scopes(scopes or meta.get("scopes", ()))
        effective_no_restart = bool(no_restart) or (is_active and bool(meta.get("no_restart")))
        effective_no_alert = bool(no_alert) or (is_active and bool(meta.get("no_alert")))

        # 1. Disarm timer if active.
        disarm_info: dict[str, Any] | None = None
        if meta.get("timer_armed") and meta.get("timer_unit"):
            try:
                disarm_info = self._disarm_timer(meta["timer_unit"])
            except Exception as exc:
                disarm_info = {"disarmed": False, "error_type": type(exc).__name__}

        # 2. Capture broken declarative state for postmortem under failed/<tx_id>/.
        failed_backup_dir = self.failed_dir / tx_id
        if failed_backup_dir.exists():
            stamp = utc_now().strftime("%Y%m%dT%H%M%SZ")
            failed_backup_dir = self.failed_dir / f"{tx_id}-{stamp}"

        failed_capture_error: str | None = None
        failed_stats: dict[str, Any] | None = None
        try:
            failed_manifest = create_snapshot(
                home=target_home,
                snapshot_dir=failed_backup_dir,
                prev_snapshot_dir=snapshot_dir,
                tx_id=tx_id,
                reason=f"pre_rollback:{reason}",
                kind="failed_postmortem",
                scopes=scopes,
            )
            failed_stats = failed_manifest.get("stats")
        except Exception as exc:
            failed_capture_error = str(exc)

        # 3. Restore declarative files atomically from snapshot.
        try:
            restore_stats = restore_snapshot(
                home=target_home, snapshot_dir=snapshot_dir,
                scopes=scopes, include_live_runs=include_live_runs,
            )
        except Exception as exc:
            self._log_history(
                "rollback_failed",
                {"tx_id": tx_id, "home": str(target_home), "reason": reason, "error": str(exc)},
            )
            return {
                "ok": False,
                "tx_id": tx_id,
                "home": str(target_home),
                "reason": reason,
                "error": f"restore failed: {exc}",
                "failed_backup_dir": str(failed_backup_dir),
                "rollback_applied": False,
                "post_rollback_healthy": None,
            }

        def checked(fn, *args, **kwargs):
            try:
                return fn(*args, **kwargs)
            except Exception as exc:
                return {"ok": False, "error": type(exc).__name__}

        # 4. Restart octopus.service if needed and allowed.
        restart_info: dict[str, Any] = {"restarted": False, "skipped": None}
        is_default_home = target_home == default_octopus_home().resolve()
        if effective_no_restart:
            restart_info["skipped"] = "no_restart_flag"
        elif not is_default_home:
            restart_info["skipped"] = "non_default_home"
        else:
            pre_status = checked(self._status, target_home, octopus_bin=rollback_bin, timeout=15)
            mutated = any(
                restore_stats.get(k, 0) > 0
                for k in ("restored_files", "restored_symlinks", "removed_files", "removed_dirs")
            )
            if mutated or not pre_status.get("ok"):
                restart_info = checked(self._restart,
                    home=target_home,
                    octopus_bin=rollback_bin,
                    wait_timeout=DEFAULT_RESTART_WAIT_SECONDS,
                )
            else:
                restart_info["skipped"] = "already_ready_and_unchanged"

        # 5. Post-rollback checks: declarative JSON + doctor + status.
        post_json = checked(check_declarative_json, target_home)
        if paired_owner:
            post_doctor = post_status = {"skipped": "paired_coordinator_checks_after_start"}
            post_rollback_healthy = None
        else:
            post_doctor = checked(self._doctor, target_home, octopus_bin=rollback_bin, timeout=20)
            post_status = checked(self._status, target_home, octopus_bin=rollback_bin, timeout=15)
            post_rollback_healthy = all(g.get("ok") for g in (post_json, post_doctor, post_status))

        # 6. Update transaction state.
        rolled_back_at = iso_utc()
        if is_active:
            completed_record = {
                **meta,
                "status": "rolled_back",
                "rolled_back_at": rolled_back_at,
                "rollback_reason": reason,
                "rollback_applied": True,
                "post_rollback_healthy": post_rollback_healthy,
                "skipped_live_runs": restore_stats["skipped_live_runs"],
                "failed_backup_dir": str(failed_backup_dir),
            }
            atomic_write_json(self._completed_tx_path(tx_id), completed_record, mode=0o600)
            self._active_tx_path(tx_id).unlink(missing_ok=True)

        # 7. Zero-token Telegram alert.
        alert_info: dict[str, Any] = {"sent": False, "skipped": None}
        if effective_no_alert:
            alert_info["skipped"] = "no_alert_flag"
        else:
            host = socket.gethostname()
            doc_str = "PASS" if post_doctor.get("ok") else "FAIL"
            st_str = "READY" if post_status.get("ok") else "NOT_READY"
            msg = (
                f"[octopus-guard] ROLLBACK on {host}\n"
                f"tx: {tx_id}\n"
                f"reason: {reason}\n"
                f"restored_files: {restore_stats['restored_files']}, removed_files: {restore_stats['removed_files']}\n"
                f"restarted: {restart_info.get('restarted')}\n"
                f"post-doctor: {doc_str}\n"
                f"post-status: {st_str}\n"
                f"postmortem: {failed_backup_dir}"
            )
            alert_info = checked(self._alert, home=target_home, message=msg, source="rollback",
                                 alert_type="rollback", severity="warn" if post_rollback_healthy else "crit",
                                 state_dir=self.state_dir)

        # Determine overall ok:
        # - Declarative restore and JSON check must succeed.
        # - Doctor must pass.
        # - Status must pass unless --no-restart / non-default home (where no daemon runs).
        status_required = is_default_home and not effective_no_restart
        overall_ok = bool(post_json.get("ok")) if paired_owner else (
            bool(post_json.get("ok"))
            and bool(post_doctor.get("ok"))
            and (bool(post_status.get("ok")) if status_required else True)
            and (not restart_info.get("error"))
        )

        self._log_history(
            "rollback",
            {
                "tx_id": tx_id,
                "home": str(target_home),
                "reason": reason,
                "ok": overall_ok,
                "rolled_back_at": rolled_back_at,
                "failed_backup_dir": str(failed_backup_dir),
                "failed_capture_error": failed_capture_error,
                "restore_stats": restore_stats,
                "restarted": restart_info.get("restarted"),
                "rollback_applied": True,
                "post_rollback_healthy": post_rollback_healthy,
                "post_doctor_ok": post_doctor.get("ok"),
                "post_status_ok": post_status.get("ok"),
                "alert_sent": alert_info.get("sent"),
            },
        )

        return {
            "ok": overall_ok,
            "noop": False,
            "tx_id": tx_id,
            "status": "rolled_back",
            "rollback_applied": True,
            "post_rollback_healthy": post_rollback_healthy,
            "home": str(target_home),
            "reason": reason,
            "rolled_back_at": rolled_back_at,
            "snapshot_dir": str(snapshot_dir),
            "failed_backup_dir": str(failed_backup_dir),
            "failed_stats": failed_stats,
            "failed_capture_error": failed_capture_error,
            "timer_disarmed": disarm_info,
            "restore": restore_stats,
            "restart": restart_info,
            "post_checks": {
                "declarative_json": post_json,
                "doctor": post_doctor,
                "status": post_status,
            },
            "alert": alert_info,
        }

    # ------------------------------------------------------------------
    # status
    # ------------------------------------------------------------------
    def status(self) -> dict[str, Any]:
        self.ensure_layout()
        active_txs = self._load_active_txs()
        enriched_active: list[dict[str, Any]] = []
        for tx in active_txs:
            entry = dict(tx)
            if tx.get("timer_unit"):
                entry["timer_status"] = self._unit_status(tx["timer_unit"])
            enriched_active.append(entry)

        lkg = self._load_lkg()
        snaps = list_snapshots(self.snapshots_dir)
        hc_timer = self._healthcheck_timer_status()
        hc_state: dict[str, Any] | None = None
        if self.healthcheck_state_path.is_file():
            try:
                hc_state = read_json(self.healthcheck_state_path)
            except Exception:
                hc_state = None

        return {
            "ok": True,
            "state_dir": str(self.state_dir),
            "active_transactions": enriched_active,
            "last_known_good": lkg,
            "snapshot_count": len(snaps),
            "latest_snapshot": snaps[0] if snaps else None,
            "healthcheck_timer": hc_timer,
            "healthcheck_state": hc_state,
        }

    # ------------------------------------------------------------------
    # healthcheck
    # ------------------------------------------------------------------
    def healthcheck(
        self,
        home: Path | None = None,
        no_alert: bool = False,
        fail_threshold: int = DEFAULT_HEALTHCHECK_FAIL_THRESHOLD,
        alert_cooldown_sec: int = DEFAULT_ALERT_COOLDOWN_SECONDS,
        crash_window_seconds: int = DEFAULT_CRASH_WINDOW_SECONDS,
        crash_pid_threshold: int = DEFAULT_CRASH_PID_THRESHOLD,
        cursor_lag_age_seconds: int = DEFAULT_CURSOR_LAG_AGE_SECONDS,
        cursor_lag_seq_threshold: int = DEFAULT_CURSOR_LAG_SEQ_THRESHOLD,
        deferred_age_seconds: int = DEFAULT_DEFERRED_AGE_SECONDS,
        include_all_providers: bool = False,
    ) -> dict[str, Any]:
        target_home = (home or default_octopus_home()).expanduser().resolve()

        with self._locked(self.healthcheck_lock_path):
            prev_state: dict[str, Any] = {
                "consecutive_failures": 0,
                "incident_active": False,
                "last_checked_at": None,
                "last_ok_at": None,
                "last_failure_at": None,
                "last_failure_summary": None,
                "last_alert_at": None,
                "alert_count": 0,
            }
            if self.healthcheck_state_path.is_file():
                try:
                    loaded = read_json(self.healthcheck_state_path)
                    if isinstance(loaded, dict):
                        prev_state.update(loaded)
                except Exception:
                    pass

            reconcile = self.reconcile(no_alert=no_alert)
            now = utc_now()
            now_iso = iso_utc(now)
            status_gate = self._status(target_home, octopus_bin=self.octopus_bin,
                                       timeout=DEFAULT_HEALTHCHECK_STATUS_TIMEOUT)
            unit = self._unit_status(OCTOPUS_SERVICE_UNIT)
            pid_ok = bool(unit.get("active") and (unit.get("main_pid") or 0) > 0)
            provider_health_gate = self._provider_health(
                target_home,
                crash_window_seconds=crash_window_seconds,
                crash_pid_threshold=crash_pid_threshold,
                cursor_lag_age_seconds=cursor_lag_age_seconds,
                cursor_lag_seq_threshold=cursor_lag_seq_threshold,
                deferred_age_seconds=deferred_age_seconds,
                include_all_providers=include_all_providers,
            )

            gates = {
                "service": {"ok": pid_ok, "reason": None if pid_ok else "systemd service or MainPID not active"},
                "status": status_gate,
                "reconcile": reconcile,
                "provider_health": provider_health_gate,
            }
            failed_gates = [name for name, g in gates.items() if not g.get("ok")]
            healthy = not failed_gates
            active_tx_ids = reconcile["suppressible"]

            state = dict(prev_state)
            state["last_checked_at"] = now_iso
            alert_info: dict[str, Any] = {"sent": False, "type": None, "skipped": None}

            if healthy:
                was_incident = bool(prev_state.get("incident_active"))
                prev_failures = int(prev_state.get("consecutive_failures", 0))
                state["consecutive_failures"] = 0
                state["incident_active"] = False
                state["last_ok_at"] = now_iso
                state["last_failure_summary"] = None

                if was_incident:
                    if no_alert:
                        alert_info = {"sent": False, "type": "recovery", "skipped": "no_alert_flag"}
                    else:
                        host = socket.gethostname()
                        msg = (
                            f"[octopus-healthcheck] RECOVERED on {host}\n"
                            f"Octopus service & control status are healthy again "
                            f"(after {prev_failures} consecutive failure(s))."
                        )
                        res = self._alert(home=target_home, message=msg, source="healthcheck",
                                          alert_type="recovery", severity="info", state_dir=self.state_dir)
                        alert_info = {"type": "recovery", **res}
            else:
                failures = int(prev_state.get("consecutive_failures", 0)) + 1
                reasons = []
                for gname in failed_gates:
                    g = gates[gname]
                    if gname == "status":
                        detail = g.get("reason") or g.get("detail") or "not_ready"
                        reasons.append(f"status: {redact_alert(str(detail))[:500]}")
                    elif gname == "provider_health":
                        detail = g.get("reason") or "provider health incident"
                        reasons.append(f"provider_health: {redact_alert(str(detail))[:500]}")
                    else:
                        reasons.append(gname)
                summary = "; ".join(reasons)

                state["consecutive_failures"] = failures
                state["last_failure_at"] = now_iso
                state["last_failure_summary"] = summary

                if active_tx_ids and reconcile["ok"]:
                    alert_info = {
                        "sent": False,
                        "type": "incident",
                        "skipped": f"active_transaction:{','.join(active_tx_ids)}",
                    }
                elif failures < fail_threshold:
                    alert_info = {
                        "sent": False,
                        "type": "incident",
                        "skipped": f"below_threshold:{failures}/{fail_threshold}",
                    }
                else:
                    last_alert_dt = parse_iso_utc(prev_state.get("last_alert_at"))
                    in_cooldown = (
                        last_alert_dt is not None
                        and (now - last_alert_dt).total_seconds() < alert_cooldown_sec
                    )
                    if in_cooldown:
                        alert_info = {
                            "sent": False,
                            "type": "incident",
                            "skipped": "rate_limited",
                        }
                    elif no_alert:
                        state["incident_active"] = True
                        alert_info = {
                            "sent": False,
                            "type": "incident",
                            "skipped": "no_alert_flag",
                        }
                    else:
                        host = socket.gethostname()
                        msg = (
                            f"[octopus-healthcheck] ALERT on {host}\n"
                            f"consecutive_failures: {failures}\n"
                            f"failed_gates: {', '.join(failed_gates)}\n"
                            f"reason: {summary}\n"
                            f"inspect: octopus-guard status; journalctl --user -u octopus.service"
                        )
                        res = self._alert(home=target_home, message=msg, source="healthcheck",
                                          alert_type="incident", severity="crit", state_dir=self.state_dir)
                        alert_info = {"type": "incident", **res}
                        if res.get("sent"):
                            state["incident_active"] = True
                            state["last_alert_at"] = now_iso
                            state["alert_count"] = int(prev_state.get("alert_count", 0)) + 1

            atomic_write_json(self.healthcheck_state_path, state, mode=0o600)
            self._log_history(
                "healthcheck",
                {
                    "home": str(target_home),
                    "ok": healthy,
                    "failed_gates": failed_gates,
                    "provider_incidents": len(provider_health_gate.get("incidents") or []),
                    "consecutive_failures": state["consecutive_failures"],
                    "incident_active": state["incident_active"],
                    "active_txs": active_tx_ids,
                    "alert_type": alert_info.get("type"),
                    "alert_sent": alert_info.get("sent"),
                    "alert_skipped": alert_info.get("skipped"),
                },
            )

            return {
                "ok": healthy,
                "home": str(target_home),
                "failed_gates": failed_gates,
                "gates": gates,
                "active_transactions": active_tx_ids,
                "state": state,
                "alert": alert_info,
            }
