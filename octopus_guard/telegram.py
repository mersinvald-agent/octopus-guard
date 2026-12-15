"""Zero-token Telegram alert delivery using Octopus world_telegram environment.json.

SECURITY: Never log, return, or print the Telegram bot token or any URL containing it.
"""

from __future__ import annotations

import json
import os
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

from .config import load_guard_config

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


def send_telegram_alert(
    home: Path,
    message: str,
    chat_id: int | None = None,
    thread_id: int | None = None,
    env_file_override: Path | None = None,
    timeout: int = 10,
    api_base: str = TELEGRAM_API_BASE,
    config_path: Path | None = None,
) -> dict[str, Any]:
    """Send a plain-text alert directly via Telegram Bot API (0 LLM tokens)."""
    token = load_telegram_token(home, env_file_override=env_file_override)
    if not token:
        return {
            "sent": False,
            "error": "TELEGRAM_BOT_TOKEN unavailable",
            "status_code": None,
        }

    resolved_chat = _resolve_chat_id(chat_id, config_path=config_path)
    resolved_thread = _resolve_thread_id(thread_id, config_path=config_path)
    if resolved_chat is None:
        return {
            "sent": False,
            "error": "telegram_chat_id not configured (set ~/.config/octopus-guard/config.json or OCTOPUS_GUARD_TELEGRAM_CHAT_ID)",
            "status_code": None,
        }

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
