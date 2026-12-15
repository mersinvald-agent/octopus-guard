"""Systemd user-session helpers for transient rollback timers, service restarts, and healthcheck status."""

from __future__ import annotations

import subprocess
import time
from pathlib import Path
from typing import Any

from .config import (
    DEFAULT_RESTART_WAIT_SECONDS,
    HEALTHCHECK_TIMER_UNIT,
    OCTOPUS_SERVICE_UNIT,
    systemd_env,
)
from .gates import check_status


class SystemdError(RuntimeError):
    """Raised when a systemd user command fails."""


def normalize_timer_unit(unit: str) -> str:
    return unit if unit.endswith(".timer") else f"{unit}.timer"


def service_unit_for_timer(timer_unit: str) -> str:
    if timer_unit.endswith(".timer"):
        return timer_unit[:-6] + ".service"
    return f"{timer_unit}.service"


def arm_rollback_timer(
    tx_id: str,
    ttl: int,
    guard_bin: str | Path,
    state_dir: Path | None = None,
    no_restart: bool = False,
    no_alert: bool = False,
    octopus_bin: str | None = None,
) -> dict[str, Any]:
    """Arm an external transient systemd user timer to auto-rollback `tx_id` after `ttl` seconds."""
    unit_base = f"octopus-guard-rollback-{tx_id}"
    timer_unit = f"{unit_base}.timer"
    service_unit = f"{unit_base}.service"

    cmd: list[str] = [
        "systemd-run",
        "--user",
        f"--unit={unit_base}",
        f"--on-active={int(ttl)}s",
        "--timer-property=AccuracySec=1s",
        f"--description=Octopus Guard auto-rollback {tx_id}",
    ]
    if octopus_bin:
        cmd.append(f"--setenv=OCTOPUS_BIN={octopus_bin}")

    cmd.extend([str(guard_bin), "rollback", tx_id, "--reason", "ttl_expired"])
    if state_dir is not None:
        cmd.extend(["--state-dir", str(state_dir)])
    if no_restart:
        cmd.append("--no-restart")
    if no_alert:
        cmd.append("--no-alert")

    proc = subprocess.run(
        cmd,
        capture_output=True,
        text=True,
        timeout=30,
        env=systemd_env(),
        check=False,
    )
    if proc.returncode != 0:
        detail = proc.stderr.strip() or proc.stdout.strip() or f"exit_code={proc.returncode}"
        raise SystemdError(f"Failed to arm rollback timer {timer_unit}: {detail}")

    return {
        "unit_base": unit_base,
        "timer_unit": timer_unit,
        "service_unit": service_unit,
        "ttl": int(ttl),
        "stdout": proc.stdout.strip(),
        "stderr": proc.stderr.strip(),
    }


def disarm_rollback_timer(timer_unit: str) -> dict[str, Any]:
    """Stop and clean up a transient rollback timer unit if it is active/loaded."""
    t_unit = normalize_timer_unit(timer_unit)
    s_unit = service_unit_for_timer(t_unit)
    env = systemd_env()

    stop_proc = subprocess.run(
        ["systemctl", "--user", "stop", t_unit],
        capture_output=True,
        text=True,
        timeout=20,
        env=env,
        check=False,
    )
    # Reset failed state if any (best-effort, ignore errors).
    subprocess.run(
        ["systemctl", "--user", "reset-failed", t_unit, s_unit],
        capture_output=True,
        text=True,
        timeout=20,
        env=env,
        check=False,
    )

    stderr = stop_proc.stderr.strip()
    not_loaded = "not loaded" in stderr.lower() or "could not be found" in stderr.lower()
    ok = stop_proc.returncode == 0 or not_loaded
    return {
        "timer_unit": t_unit,
        "disarmed": ok,
        "was_loaded": not not_loaded,
        "returncode": stop_proc.returncode,
        "stderr": stderr,
    }


def get_unit_status(unit_name: str) -> dict[str, Any]:
    """Query systemd user unit properties safely."""
    env = systemd_env()
    props = [
        "LoadState",
        "ActiveState",
        "SubState",
        "NextElapseUSecRealtime",
        "LastTriggerUSec",
        "Result",
        "MainPID",
    ]
    try:
        proc = subprocess.run(
            ["systemctl", "--user", "show", unit_name, *(f"--property={p}" for p in props)],
            capture_output=True,
            text=True,
            timeout=15,
            env=env,
            check=False,
        )
    except Exception as exc:
        return {"unit": unit_name, "active": False, "error": str(exc)}

    parsed: dict[str, str] = {}
    for line in proc.stdout.splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            parsed[k.strip()] = v.strip()

    active_state = parsed.get("ActiveState", "unknown")
    return {
        "unit": unit_name,
        "active": proc.returncode == 0 and active_state == "active",
        "main_pid": int(parsed["MainPID"]) if parsed.get("MainPID", "").isdigit() else 0,
        "load_state": parsed.get("LoadState", "unknown"),
        "active_state": active_state,
        "sub_state": parsed.get("SubState", "unknown"),
        "next_elapse": parsed.get("NextElapseUSecRealtime") or None,
        "last_trigger": parsed.get("LastTriggerUSec") or None,
        "result": parsed.get("Result") or None,
    }


def get_healthcheck_timer_status() -> dict[str, Any]:
    return get_unit_status(HEALTHCHECK_TIMER_UNIT)


def restart_octopus_and_wait(
    home: Path,
    octopus_bin: str | None = None,
    wait_timeout: int = DEFAULT_RESTART_WAIT_SECONDS,
    service_unit: str = OCTOPUS_SERVICE_UNIT,
    poll_interval: float = 1.0,
) -> dict[str, Any]:
    """Restart `octopus.service` via systemd --user and poll `octopus status --json` until ready."""
    t0 = time.monotonic()
    env = systemd_env()
    proc = subprocess.run(
        ["systemctl", "--user", "restart", service_unit],
        capture_output=True,
        text=True,
        timeout=60,
        env=env,
        check=False,
    )
    if proc.returncode != 0:
        detail = proc.stderr.strip() or proc.stdout.strip() or f"exit_code={proc.returncode}"
        return {
            "restarted": False,
            "ready": False,
            "error": f"systemctl restart {service_unit} failed: {detail}",
            "elapsed_sec": round(time.monotonic() - t0, 2),
            "status": None,
        }

    deadline = time.monotonic() + max(1, wait_timeout)
    last_status: dict[str, Any] | None = None
    while True:
        last_status = check_status(home, octopus_bin=octopus_bin)
        if last_status.get("ok"):
            return {
                "restarted": True,
                "ready": True,
                "error": None,
                "elapsed_sec": round(time.monotonic() - t0, 2),
                "status": last_status,
            }
        if time.monotonic() >= deadline:
            return {
                "restarted": True,
                "ready": False,
                "error": f"timed out waiting for {service_unit} readiness after {wait_timeout}s",
                "elapsed_sec": round(time.monotonic() - t0, 2),
                "status": last_status,
            }
        time.sleep(poll_interval)
