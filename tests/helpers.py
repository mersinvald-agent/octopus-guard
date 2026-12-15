"""Shared fixtures and fake octopus CLI builder for unit tests."""

from __future__ import annotations

import json
import os
import stat
from pathlib import Path


def build_fake_home(root: Path) -> Path:
    """Create a realistic miniature Octopus home directory tree."""
    home = root / "octopus-home"
    (home / "registry" / "interface" / "world_operator_chat_home").mkdir(parents=True)
    (home / "registry" / "interface" / "world_provider_codex").mkdir(parents=True)
    (home / "state" / "runs").mkdir(parents=True)
    (home / "state" / "runtime-instance").mkdir(parents=True)
    (home / "client" / "package-state" / "receipts").mkdir(parents=True)
    (home / "client" / "logs").mkdir(parents=True)
    (home / "interfaces" / "world_telegram").mkdir(parents=True)
    (home / "interfaces" / "world_provider_custom").mkdir(parents=True)
    (home / "ledger").mkdir(parents=True)
    (home / "app-server-control").mkdir(parents=True)

    (home / "host.json").write_text(
        json.dumps({"host": "test-host", "schema_version": 1}, indent=2) + "\n",
        encoding="utf-8",
    )
    (home / "registry" / "interface" / "world_operator_chat_home" / "octopus_os.json").write_text(
        json.dumps({"interface": "world_operator_chat_home", "ok": True}, indent=2) + "\n",
        encoding="utf-8",
    )
    (home / "registry" / "interface" / "world_operator_chat_home" / "interface.json").write_text(
        json.dumps({"id": "world_operator_chat_home", "role": "user"}, indent=2) + "\n",
        encoding="utf-8",
    )
    # Create a >4 KiB binary-like blob to test cross-snapshot hardlink dedup.
    (home / "registry" / "interface" / "world_provider_codex" / "blob.bin").write_bytes(
        b"BINARYDATA" * 1024
    )
    (home / "state" / "runs" / "run_home.json").write_text(
        json.dumps({"run_id": "run_home", "status": "running"}) + "\n",
        encoding="utf-8",
    )
    # Transient runtime files inside state/ that must be ignored on snapshot & untouched on restore.
    (home / "state" / "runtime-instance" / "state.json").write_text('{"pid": 12345}\n', encoding="utf-8")
    (home / "state" / "runtime-instance.lock").write_text("", encoding="utf-8")
    (home / "state" / "runs" / "transient.lock").write_text("", encoding="utf-8")

    (home / "client" / "package-state" / "receipts" / "pkg.json").write_text(
        json.dumps({"id": "world_telegram", "valid": True}) + "\n",
        encoding="utf-8",
    )
    (home / "client" / "logs" / "runtime.log").write_text("live log line 1\n", encoding="utf-8")

    tg_env = home / "interfaces" / "world_telegram" / "environment.json"
    tg_env.write_text(
        json.dumps(
            {
                "interface": "world_telegram",
                "schema_version": 1,
                "values": {"TELEGRAM_BOT_TOKEN": "123456:TEST_SECRET_TOKEN_XYZ"},
            },
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )
    os.chmod(tg_env, 0o600)

    # Non-declarative sibling file inside interfaces/world_telegram/ that must stay untouched.
    (home / "interfaces" / "world_telegram" / "cursor.state").write_text("seq=42\n", encoding="utf-8")

    custom_env = home / "interfaces" / "world_provider_custom" / "environment.json"
    custom_env.write_text(
        json.dumps({"interface": "world_provider_custom", "values": {"API_KEY": "secret"}}) + "\n",
        encoding="utf-8",
    )
    os.chmod(custom_env, 0o600)

    (home / "ledger" / "movements.jsonl").write_text('{"seq": 1}\n', encoding="utf-8")
    (home / "app-server-control" / "control.pid").write_text("9999\n", encoding="utf-8")
    return home


def write_fake_octopus_cli(
    bin_path: Path,
    doctor_ok: bool = True,
    status_ready: bool = True,
    packages_ok: bool = True,
    interface_failures: list | None = None,
    validate_octopus_os_json: bool = True,
) -> Path:
    """Create a small executable Python script emulating `octopus doctor/status/packages check --json`."""
    failures_json = json.dumps(interface_failures or [])
    script = f"""#!/usr/bin/env python3
import json, sys
from pathlib import Path

args = sys.argv[1:]
home = None
if "--home" in args:
    idx = args.index("--home")
    if idx + 1 < len(args):
        home = Path(args[idx + 1])

def check_json_files(h):
    if h is None:
        return True, ""
    for f in list((h / "registry" / "interface").glob("*/octopus_os.json")) + ([h / "octopus_os.json"] if (h / "octopus_os.json").exists() else []):
        try:
            data = json.loads(f.read_text(encoding="utf-8"))
            if not isinstance(data, dict):
                return False, f"not an object: {{f}}"
        except Exception as e:
            return False, f"corrupt json {{f}}: {{e}}"
    return True, ""

if args and args[0] == "doctor":
    ok = {doctor_ok!r}
    err = ""
    if ok and {validate_octopus_os_json!r}:
        ok, err = check_json_files(home)
    out = {{"command": "doctor", "ok": ok, "exitCode": 0 if ok else 1, "home": str(home), "stdout": "PASS" if ok else "", "stderr": err}}
    print(json.dumps(out))
    sys.exit(0 if ok else 1)

if args and args[0] == "status":
    ready = {status_ready!r}
    out = {{
        "phase": "ready" if ready else "degraded",
        "ready": ready,
        "runtimeReady": ready,
        "clientReady": ready,
        "interfaceFailures": {failures_json},
        "home": str(home),
        "reason": None if ready else "simulated unhealthy runtime",
    }}
    print(json.dumps(out))
    sys.exit(0)

if len(args) >= 2 and args[0] == "packages" and args[1] == "check":
    ok = {packages_ok!r}
    out = {{"schema_version": 1, "ok": ok, "packages": [], "issues": [] if ok else [{{"id": "pkg", "msg": "drift"}}]}}
    print(json.dumps(out))
    sys.exit(0 if ok else 1)

print(json.dumps({{"error": "unknown subcommand", "args": args}}))
sys.exit(2)
"""
    bin_path.write_text(script, encoding="utf-8")
    os.chmod(bin_path, 0o755)
    return bin_path


def file_mode(path: Path) -> int:
    return stat.S_IMODE(os.lstat(path).st_mode)
