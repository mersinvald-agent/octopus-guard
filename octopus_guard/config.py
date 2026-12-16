"""Configuration defaults, environment helpers, and secure file primitives."""

from __future__ import annotations

import json
import os
import secrets
import shutil
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

DEFAULT_MAX_SNAPSHOTS = 20
DEFAULT_TTL_SECONDS = 120
DEFAULT_RESTART_WAIT_SECONDS = 45
DEFAULT_ALERT_COOLDOWN_SECONDS = 900  # 15 minutes
DEFAULT_HEALTHCHECK_FAIL_THRESHOLD = 2

DECLARATIVE_DIRS: tuple[str, ...] = (
    "registry",
    "state",
    "client/package-state",
)

HEALTHCHECK_TIMER_UNIT = "octopus-healthcheck.timer"
OCTOPUS_SERVICE_UNIT = "octopus.service"


def default_octopus_home() -> Path:
    env_home = os.environ.get("OCTOPUS_HOME")
    if env_home:
        return Path(env_home).expanduser()
    return Path.home() / ".octopus"


def default_state_dir() -> Path:
    env_state = os.environ.get("OCTOPUS_GUARD_STATE_DIR")
    if env_state:
        return Path(env_state).expanduser()
    return Path.home() / ".local" / "state" / "octopus-guard"


def default_config_path() -> Path:
    env_cfg = os.environ.get("OCTOPUS_GUARD_CONFIG")
    if env_cfg:
        return Path(env_cfg).expanduser()
    return Path.home() / ".config" / "octopus-guard" / "config.json"


def load_guard_config(config_path: Path | None = None) -> dict[str, Any]:
    path = config_path or default_config_path()
    if not path.is_file():
        return {}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def default_guard_bin() -> Path:
    local_bin = Path.home() / ".local" / "bin" / "octopus-guard"
    if local_bin.exists():
        return local_bin
    argv0 = Path(sys.argv[0]).resolve()
    if argv0.exists() and os.access(argv0, os.X_OK):
        return argv0
    return local_bin


def resolve_octopus_bin(explicit: str | None = None) -> str:
    if explicit:
        return explicit
    env_bin = os.environ.get("OCTOPUS_BIN")
    if env_bin:
        return env_bin
    found = shutil.which("octopus")
    if found:
        return found
    local_bin = Path.home() / ".local" / "bin" / "octopus"
    if local_bin.exists():
        return str(local_bin)
    return "octopus"


def systemd_env(base_env: dict[str, str] | None = None) -> dict[str, str]:
    """Return environment with guaranteed XDG_RUNTIME_DIR and DBUS_SESSION_BUS_ADDRESS."""
    env = dict(os.environ if base_env is None else base_env)
    uid = os.getuid()
    xdg = env.get("XDG_RUNTIME_DIR") or f"/run/user/{uid}"
    env["XDG_RUNTIME_DIR"] = xdg
    if not env.get("DBUS_SESSION_BUS_ADDRESS"):
        env["DBUS_SESSION_BUS_ADDRESS"] = f"unix:path={xdg}/bus"

    # Ensure ~/.local/bin is in PATH for systemd-spawned shells.
    local_bin = str(Path.home() / ".local" / "bin")
    path_parts = [p for p in env.get("PATH", "").split(os.pathsep) if p]
    if local_bin not in path_parts:
        env["PATH"] = os.pathsep.join([local_bin, *path_parts])
    return env


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def iso_utc(dt: datetime | None = None) -> str:
    if dt is None:
        dt = utc_now()
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_iso_utc(raw: str | None) -> datetime | None:
    if not raw:
        return None
    try:
        if raw.endswith("Z"):
            raw = raw[:-1] + "+00:00"
        return datetime.fromisoformat(raw).astimezone(timezone.utc)
    except ValueError:
        return None


def generate_tx_id(now: datetime | None = None) -> str:
    dt = utc_now() if now is None else now.astimezone(timezone.utc)
    stamp = dt.strftime("%Y%m%dT%H%M%SZ")
    suffix = secrets.token_hex(3)
    return f"tx-{stamp}-{suffix}"


def ensure_secure_dir(path: Path, mode: int = 0o700) -> Path:
    path.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(path, mode)
    except PermissionError:
        pass
    return path


def atomic_write_bytes(path: Path, data: bytes, mode: int = 0o600) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp_name = f".{path.name}.{os.getpid()}.{secrets.token_hex(4)}.tmp"
    tmp_path = path.parent / tmp_name
    fd = os.open(tmp_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(tmp_path, mode)
        os.replace(tmp_path, path)
        directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    except Exception:
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def atomic_write_json(path: Path, payload: Any, mode: int = 0o600) -> None:
    encoded = (json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=False) + "\n").encode("utf-8")
    atomic_write_bytes(path, encoded, mode=mode)


def read_json(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


def append_jsonl(path: Path, record: dict[str, Any], mode: int = 0o600) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    line = (json.dumps(record, sort_keys=True, ensure_ascii=False) + "\n").encode("utf-8")
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, mode)
    try:
        with os.fdopen(fd, "ab") as handle:
            handle.write(line)
            handle.flush()
            os.fsync(handle.fileno())
    finally:
        try:
            os.chmod(path, mode)
        except OSError:
            pass
