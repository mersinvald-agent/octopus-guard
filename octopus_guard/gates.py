"""Verification gates: declarative JSON integrity, octopus doctor, status, packages check, and smoke cmd."""

from __future__ import annotations

import json
import os
import subprocess
import time
from pathlib import Path
from typing import Any

from .config import resolve_octopus_bin, systemd_env
from .package_memory import ignored_runtime_memory


def check_declarative_json(home: Path) -> dict[str, Any]:
    """Fast local JSON integrity check for critical declarative manifests (including octopus_os.json)."""
    t0 = time.monotonic()
    candidates: list[Path] = []
    for single in ("host.json", "octopus_os.json"):
        p = home / single
        if p.exists():
            candidates.append(p)

    reg_iface_dir = home / "registry" / "interface"
    if reg_iface_dir.is_dir():
        for name in ("octopus_os.json", "interface.json"):
            for f in sorted(reg_iface_dir.glob(f"*/{name}")):
                candidates.append(f)

    errors: list[dict[str, str]] = []
    for path in candidates:
        try:
            raw = path.read_text(encoding="utf-8")
            parsed = json.loads(raw)
            if not isinstance(parsed, dict):
                errors.append({"path": str(path), "error": "expected JSON object"})
        except Exception as exc:
            errors.append({"path": str(path), "error": type(exc).__name__})

    return {
        "name": "declarative_json",
        "ok": len(errors) == 0,
        "checked": len(candidates),
        "errors": errors[:20],
        "error_count": len(errors),
        "duration_ms": int((time.monotonic() - t0) * 1000),
    }


def _run_json_command(
    cmd: list[str],
    timeout: int = 45,
    extra_env: dict[str, str] | None = None,
) -> dict[str, Any]:
    t0 = time.monotonic()
    env = systemd_env()
    if extra_env:
        env.update(extra_env)
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout,
            env=env,
            check=False,
        )
    except FileNotFoundError as exc:
        return {
            "returncode": 127,
            "data": None,
            "stdout": "",
            "stderr": str(exc),
            "parse_error": str(exc),
            "duration_ms": int((time.monotonic() - t0) * 1000),
        }
    except subprocess.TimeoutExpired as exc:
        return {
            "returncode": 124,
            "data": None,
            "stdout": (exc.stdout or "") if isinstance(exc.stdout, str) else "",
            "stderr": f"command timed out after {timeout}s",
            "parse_error": f"timeout after {timeout}s",
            "duration_ms": int((time.monotonic() - t0) * 1000),
        }

    stdout = proc.stdout.strip()
    data: Any = None
    parse_error: str | None = None
    if stdout:
        try:
            data = json.loads(stdout)
        except json.JSONDecodeError as exc:
            # Handle occasional leading log lines before a JSON object.
            brace = stdout.find("{")
            if brace > 0:
                try:
                    data = json.loads(stdout[brace:])
                except json.JSONDecodeError:
                    parse_error = f"invalid JSON stdout: {exc}"
            else:
                parse_error = f"invalid JSON stdout: {exc}"
    else:
        parse_error = "empty stdout"

    return {
        "returncode": proc.returncode,
        "data": data,
        "stdout": stdout[:4000],
        "stderr": proc.stderr.strip()[:2000],
        "parse_error": parse_error,
        "duration_ms": int((time.monotonic() - t0) * 1000),
    }


def check_doctor(
    home: Path, octopus_bin: str | None = None, timeout: int = 60, *,
    extra_env: dict[str, str] | None = None,
) -> dict[str, Any]:
    bin_path = resolve_octopus_bin(octopus_bin)
    res = _run_json_command(
        [bin_path, "doctor", "--home", str(home), "--json"], timeout=timeout, extra_env=extra_env,
    )
    data = res["data"]
    ok = res["returncode"] == 0 and isinstance(data, dict) and data.get("ok") is True
    reason = None
    if not ok:
        if res["parse_error"]:
            reason = res["parse_error"]
        elif isinstance(data, dict):
            reason = data.get("stderr") or data.get("stdout") or f"doctor ok={data.get('ok')}"
        else:
            reason = res["stderr"] or f"exit_code={res['returncode']}"
    return {
        "name": "doctor",
        "ok": ok,
        "returncode": res["returncode"],
        "reason": reason,
        "data": data,
        "duration_ms": res["duration_ms"],
    }


def check_status(
    home: Path, octopus_bin: str | None = None, timeout: int = 90, *,
    extra_env: dict[str, str] | None = None,
) -> dict[str, Any]:
    bin_path = resolve_octopus_bin(octopus_bin)
    res = _run_json_command(
        [bin_path, "status", "--home", str(home), "--json"], timeout=timeout, extra_env=extra_env,
    )
    data = res["data"]
    reasons: list[str] = []
    if res["returncode"] != 0:
        reasons.append(f"exit_code={res['returncode']}")
    if not isinstance(data, dict):
        reasons.append(res["parse_error"] or "non-object JSON")
    else:
        if data.get("ready") is not True:
            reasons.append(f"ready={data.get('ready')}")
        if data.get("runtimeReady") is not True:
            reasons.append(f"runtimeReady={data.get('runtimeReady')}")
        if data.get("clientReady") is not True:
            reasons.append(f"clientReady={data.get('clientReady')}")
        failures = data.get("interfaceFailures")
        if not isinstance(failures, list):
            reasons.append(f"interfaceFailures={failures!r}")
        elif len(failures) > 0:
            reasons.append(f"interfaceFailures({len(failures)})")
        if data.get("reason") and reasons:
            reasons.append(str(data["reason"]))

    ok = len(reasons) == 0
    return {
        "name": "status",
        "ok": ok,
        "returncode": res["returncode"],
        "reason": "; ".join(reasons) if reasons else None,
        "data": data,
        "duration_ms": res["duration_ms"],
    }


def check_packages(
    home: Path, octopus_bin: str | None = None, timeout: int = 60, *,
    extra_env: dict[str, str] | None = None,
) -> dict[str, Any]:
    bin_path = resolve_octopus_bin(octopus_bin)
    res = _run_json_command(
        [bin_path, "packages", "check", "--home", str(home), "--json"],
        timeout=timeout,
        extra_env=extra_env,
    )
    data = res["data"]
    ok = res["returncode"] == 0 and isinstance(data, dict) and data.get("ok") is True
    ignored, classification = [], None
    if res["returncode"] == 1 and not res["parse_error"] and isinstance(data, dict):
        ignored, classification = ignored_runtime_memory(home, data)
        ok = bool(ignored)
    reason = None
    if not ok:
        if res["parse_error"]:
            reason = res["parse_error"]
        elif isinstance(data, dict):
            issues = data.get("issues")
            issue_count = len(issues) if isinstance(issues, list) else "unknown"
            reason = f"packages check ok={data.get('ok')} issues={issue_count}"
            if classification:
                reason += f"; {classification}"
        else:
            reason = res["stderr"] or f"exit_code={res['returncode']}"
    return {
        "name": "packages",
        "ok": ok,
        "returncode": res["returncode"],
        "reason": reason,
        "data": data,
        "duration_ms": res["duration_ms"],
        **({"ignored_runtime_memory_files": ignored} if ignored else {}),
    }


def check_smoke_cmd(
    smoke_cmd: str, home: Path, timeout: int = 60, *, extra_env: dict[str, str] | None = None,
) -> dict[str, Any]:
    t0 = time.monotonic()
    env = systemd_env()
    if extra_env:
        env.update(extra_env)
    env["OCTOPUS_HOME"] = str(home)
    try:
        proc = subprocess.run(
            ["/bin/sh", "-c", smoke_cmd],
            capture_output=True,
            text=True,
            timeout=timeout,
            env=env,
            check=False,
        )
        ok = proc.returncode == 0
        return {
            "name": "smoke",
            "ok": ok,
            "command": smoke_cmd,
            "returncode": proc.returncode,
            "stdout": proc.stdout.strip()[:2000],
            "stderr": proc.stderr.strip()[:2000],
            "reason": None if ok else (proc.stderr.strip()[:300] or f"exit_code={proc.returncode}"),
            "duration_ms": int((time.monotonic() - t0) * 1000),
        }
    except subprocess.TimeoutExpired:
        return {
            "name": "smoke",
            "ok": False,
            "command": smoke_cmd,
            "returncode": 124,
            "stdout": "",
            "stderr": f"smoke command timed out after {timeout}s",
            "reason": f"timeout after {timeout}s",
            "duration_ms": int((time.monotonic() - t0) * 1000),
        }


def run_verify(
    home: Path,
    octopus_bin: str | None = None,
    allow_package_drift: bool = False,
    smoke_cmd: str | None = None,
    include_packages: bool = True,
    *,
    extra_env: dict[str, str] | None = None,
) -> dict[str, Any]:
    """Run all configured verification gates and return a structured report."""
    home = home.resolve()
    gates: dict[str, dict[str, Any]] = {}

    gates["declarative_json"] = check_declarative_json(home)
    gates["doctor"] = check_doctor(home, octopus_bin=octopus_bin, extra_env=extra_env)
    gates["status"] = check_status(home, octopus_bin=octopus_bin, extra_env=extra_env)

    if include_packages and not allow_package_drift:
        gates["packages"] = check_packages(home, octopus_bin=octopus_bin, extra_env=extra_env)
    elif include_packages and allow_package_drift:
        gates["packages"] = {
            "name": "packages",
            "ok": True,
            "skipped": True,
            "reason": "skipped via --allow-package-drift",
        }

    if smoke_cmd:
        gates["smoke"] = check_smoke_cmd(smoke_cmd, home=home, extra_env=extra_env)

    failed_gates = [name for name, g in gates.items() if not g.get("ok")]
    return {
        "ok": len(failed_gates) == 0,
        "home": str(home),
        "failed_gates": failed_gates,
        "gates": gates,
    }
