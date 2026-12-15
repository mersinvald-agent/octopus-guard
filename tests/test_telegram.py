"""Unit tests for 0-token Telegram delivery and token redaction."""

from __future__ import annotations

import json
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Any

from octopus_guard.telegram import load_telegram_token, send_telegram_alert
from tests.helpers import build_fake_home


class TestTelegram(unittest.TestCase):
    def test_load_token_nested_and_flat(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            home = build_fake_home(root)
            self.assertEqual(load_telegram_token(home), "123456:TEST_SECRET_TOKEN_XYZ")

            flat = root / "flat_env.json"
            flat.write_text(json.dumps({"TELEGRAM_BOT_TOKEN": "999:FLAT_TOK"}), encoding="utf-8")
            self.assertEqual(load_telegram_token(home, env_file_override=flat), "999:FLAT_TOK")

    def test_send_alert_payload_and_never_leaks_token_on_error(self) -> None:
        received: list[dict[str, Any]] = []
        mode = {"fail": False}

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:
                return

            def do_POST(self) -> None:
                length = int(self.headers.get("Content-Length", "0"))
                body = json.loads(self.rfile.read(length).decode("utf-8"))
                received.append({"path": self.path, "body": body})
                if mode["fail"]:
                    self.send_response(401)
                    self.end_headers()
                    # Deliberately echo token back in error body to prove redaction strips it.
                    self.wfile.write(b'{"ok":false,"description":"bad token 123456:TEST_SECRET_TOKEN_XYZ"}')
                else:
                    self.send_response(200)
                    self.end_headers()
                    self.wfile.write(b'{"ok":true,"result":{"message_id":1}}')

        server = HTTPServer(("127.0.0.1", 0), Handler)
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            with tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                home = build_fake_home(root)
                cfg_path = root / "config.json"
                cfg_path.write_text(
                    json.dumps({"telegram_chat_id": -1001234567890, "telegram_thread_id": 42}),
                    encoding="utf-8",
                )
                res = send_telegram_alert(
                    home=home,
                    message="rollback alert test",
                    api_base=f"http://127.0.0.1:{port}",
                    config_path=cfg_path,
                )
                self.assertTrue(res["sent"])
                self.assertEqual(received[0]["body"]["chat_id"], -1001234567890)
                self.assertEqual(received[0]["body"]["message_thread_id"], 42)
                self.assertNotIn("TEST_SECRET_TOKEN_XYZ", json.dumps(res))

                mode["fail"] = True
                err_res = send_telegram_alert(
                    home=home,
                    message="rollback alert error test",
                    api_base=f"http://127.0.0.1:{port}",
                    config_path=cfg_path,
                )
                self.assertFalse(err_res["sent"])
                self.assertEqual(err_res["status_code"], 401)
                self.assertNotIn("TEST_SECRET_TOKEN_XYZ", json.dumps(err_res))
                self.assertIn("[REDACTED]", err_res["error"])
        finally:
            server.shutdown()
            server.server_close()


if __name__ == "__main__":
    unittest.main()
