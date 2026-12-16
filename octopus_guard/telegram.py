"""Zero-token Telegram alert delivery using Octopus world_telegram environment.json.

SECURITY: Never log, return, or print the Telegram bot token or any URL containing it.
"""

from __future__ import annotations

import fcntl
import json
import logging
import re
import stat
import os
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

from .config import default_state_dir, iso_utc, load_guard_config

TELEGRAM_API_BASE = "https://api.telegram.org"


def _resolve_chat_id(explicit: int | None = None, config_path: Path | None = None) -> int | None:
    if explicit is not None:
        return int(explicit)
    env_val = os.environ.get("OCTOPUS_GUARD_TELEGRAM_CHAT_ID")
    if env_val and env_val.strip():
        return int(env_val)
    cfg = load_guard_config(config_path)
    if cfg.get("telegram_chat_id") is not None:
        return int(cfg["telegram_chat_id"])
    return None


def _resolve_thread_id(explicit: int | None = None, config_path: Path | None = None) -> int | None:
    if explicit is not None:
        return int(explicit)
    env_val = os.environ.get("OCTOPUS_GUARD_TELEGRAM_THREAD_ID")
    if env_val is not None:
        return int(env_val) if env_val.strip() else None
    cfg = load_guard_config(config_path)
    if cfg.get("telegram_thread_id") is not None:
        return int(cfg["telegram_thread_id"])
    return None


def redact_token(text: str, token: str | None) -> str:
    if not token:
        return text
    return text.replace(token, "[REDACTED]")


def load_telegram_token(home: Path, env_file_override: Path | None = None) -> str | None:
    """Read TELEGRAM_BOT_TOKEN from `<home>/interfaces/world_telegram/environment.json`."""
    env_path = env_file_override
    if env_path is None:
        override = os.environ.get("OCTOPUS_GUARD_TELEGRAM_ENV")
        env_path = Path(override) if override else (home / "interfaces" / "world_telegram" / "environment.json")

    if not env_path.is_file():
        return None
    try:
        data = json.loads(env_path.read_text(encoding="utf-8"))
    except Exception:
        return None
    if not isinstance(data, dict):
        return None

    token: Any = None
    values = data.get("values")
    if isinstance(values, dict) and "TELEGRAM_BOT_TOKEN" in values:
        token = values.get("TELEGRAM_BOT_TOKEN")
    elif "TELEGRAM_BOT_TOKEN" in data:
        token = data.get("TELEGRAM_BOT_TOKEN")

    if isinstance(token, str) and token.strip():
        return token.strip()
    return None


def telegram_self_test(home: Path) -> dict[str, Any]:
    """Check routing and credential-file metadata only. No secret reads or HTTP."""
    override = os.environ.get("OCTOPUS_GUARD_TELEGRAM_ENV")
    path = Path(override) if override else home / "interfaces/world_telegram/environment.json"
    chat, topic = _resolve_chat_id(), _resolve_thread_id()
    credential_readable = path.is_file() and os.access(path, os.R_OK)
    return {"ok": credential_readable and chat is not None and topic is not None,
            "chat_id": chat, "topic_id": topic, "credential_file_readable": credential_readable,
            "network_used": False}


ALERT_MAX_BYTES = 10 * 1024 * 1024
LOG = logging.getLogger(__name__)


def redact_alert(text: str, token: str | None = None) -> str:
    text = redact_token(text, token)
    text = re.sub(r"(?i)\b[a-z][a-z0-9+.-]*://[^\s<>\"']+", "[REDACTED URL]", text)
    text = re.sub(r"(?i)\b(?:bot)?\d{3,}:[a-z0-9_-]{5,}", "[REDACTED]", text)
    text = re.sub(r"(?i)\b(bearer|basic)\s+[a-z0-9_.~+/=-]+", r"\1 [REDACTED]", text)
    return re.sub(r"(?i)\b(token|api[_-]?key|password|secret|authorization)\s*[:=]\s*(?:\"[^\"]*\"|'[^']*'|[^\s&;,]+)",
                  r"\1=[REDACTED]", text)


def append_alert(state_dir: Path, record: dict[str, Any]) -> None:
    """Serialize appends and rotation across the independent watchdog units."""
    state_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    dfd = os.open(state_dir, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        info = os.fstat(dfd)
        if info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) != 0o700:
            raise PermissionError("unsafe alert state directory")
        flags = os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK
        with os.fdopen(os.open("alerts.lock", flags | os.O_RDWR, 0o600, dir_fd=dfd), "ab") as lock:
            if not stat.S_ISREG(os.fstat(lock.fileno()).st_mode):
                raise OSError("unsafe alert lock")
            fcntl.flock(lock.fileno(), fcntl.LOCK_EX)
            raw = (json.dumps(record, ensure_ascii=True, separators=(",", ":")) + "\n").encode("ascii")
            def open_log():
                fd = os.open("alerts.jsonl", flags | os.O_APPEND | os.O_RDWR, 0o600, dir_fd=dfd)
                if not stat.S_ISREG(os.fstat(fd).st_mode):
                    os.close(fd)
                    raise OSError("unsafe alert log")
                os.fchmod(fd, 0o600)
                return fd

            fd = open_log()
            try:
                size = os.fstat(fd).st_size
                if size and size + len(raw) > ALERT_MAX_BYTES:
                    os.replace("alerts.jsonl", "alerts.jsonl.1", src_dir_fd=dfd, dst_dir_fd=dfd)
                    new_fd = open_log()
                    os.close(fd)
                    fd, size = new_fd, 0
                if size and os.pread(fd, 1, size - 1) != b"\n":
                    # Isolate a partial record left by an interrupted append.
                    raw = b"\n" + raw
                with os.fdopen(os.dup(fd), "ab") as log:
                    log.write(raw)
                    log.flush()
                    os.fsync(log.fileno())
                os.fsync(dfd)
            finally:
                os.close(fd)
    finally:
        os.close(dfd)


def send_telegram_alert(
    home: Path,
    message: str,
    chat_id: int | None = None,
    thread_id: int | None = None,
    env_file_override: Path | None = None,
    timeout: int = 10,
    api_base: str = TELEGRAM_API_BASE,
    config_path: Path | None = None,
    *,
    source: str = "guard",
    alert_type: str = "alert",
    severity: str = "warn",
    state_dir: Path | None = None,
) -> dict[str, Any]:
    """Send via Telegram and independently record the local delivery outcome."""
    token = None
    resolved_chat = resolved_thread = None
    try:
        resolved_chat = _resolve_chat_id(chat_id, config_path=config_path)
        resolved_thread = _resolve_thread_id(thread_id, config_path=config_path)
        token = load_telegram_token(home, env_file_override=env_file_override)
        if not token or resolved_chat is None:
            result = {"sent": False, "status_code": None,
                      "error": "TELEGRAM_BOT_TOKEN unavailable" if not token else "telegram_chat_id not configured"}
        else:
            result = _send(token, message, resolved_chat, resolved_thread, timeout, api_base)
    except Exception as exc:  # Never propagate URL-bearing exceptions.
        result = {"sent": False, "status_code": None, "error": type(exc).__name__}

    delivered = result.get("sent") is True
    # Never copy HTTP response bodies or exceptions into the mirror.
    code = result.get("status_code")
    error = (None if delivered else f"HTTP {code}" if type(code) is int and code >= 400
             else "configuration_or_transport_failure")
    try:
        append_alert(state_dir if state_dir is not None else default_state_dir(), {
            "schema_version": 1, "ts": iso_utc(), "source": redact_alert(source, token)[:80],
            "alert_type": redact_alert(alert_type, token)[:80],
            "severity": severity if severity in ("crit", "warn", "info") else "warn",
            "chat_id": resolved_chat, "topic_id": resolved_thread,
            "text": redact_alert(message, token)[:4000], "delivered": delivered, "error": error,
        })
        result["mirrored"] = True
    except Exception as exc:
        LOG.warning("Local Telegram alert mirror failed: %s", type(exc).__name__)
        result["mirrored"] = False
    if isinstance(result.get("error"), str):
        result["error"] = redact_alert(result["error"], token)
    return result


def _send(token: str, message: str, resolved_chat: int, resolved_thread: int | None,
          timeout: int, api_base: str) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "chat_id": resolved_chat,
        "text": message[:4000],
        "disable_web_page_preview": True,
    }
    if resolved_thread is not None:
        payload["message_thread_id"] = resolved_thread

    url = f"{api_base.rstrip('/')}/bot{token}/sendMessage"
    req = urllib.request.Request(
        url,
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )

    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            body = resp.read().decode("utf-8", errors="replace")
            status_code = getattr(resp, "status", 200)
            parsed = json.loads(body) if body else {}
            ok = bool(parsed.get("ok")) if isinstance(parsed, dict) else (200 <= status_code < 300)
            return {
                "sent": ok,
                "status_code": status_code,
                "chat_id": resolved_chat,
                "message_thread_id": resolved_thread,
                "error": None if ok else redact_token(str(parsed.get("description", "telegram error")), token),
            }
    except urllib.error.HTTPError as exc:
        try:
            err_body = exc.read().decode("utf-8", errors="replace")[:500]
        except Exception:
            err_body = ""
        return {
            "sent": False,
            "status_code": exc.code,
            "chat_id": resolved_chat,
            "message_thread_id": resolved_thread,
            "error": redact_token(f"HTTP {exc.code}: {err_body or exc.reason}", token),
        }
    except Exception as exc:
        return {
            "sent": False,
            "status_code": None,
            "chat_id": resolved_chat,
            "message_thread_id": resolved_thread,
            "error": redact_token(str(exc), token),
        }
