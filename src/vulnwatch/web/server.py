"""A small HTTP server on the standard library: Basic auth, CSRF token, form posts."""

import base64
import binascii
import hmac
import logging
import secrets
import threading
import time
from collections.abc import Callable
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.parse import parse_qs, urlencode, urlsplit

from vulnwatch.config import ConfigError
from vulnwatch.config.settings import LEVELS
from vulnwatch.notify.discord import DiscordError
from vulnwatch.notify.messages import text_message
from vulnwatch.redact import redact
from vulnwatch.web import pages
from vulnwatch.web.editor import ConfigEditor, EditError

log = logging.getLogger(__name__)

MAX_BODY = 1024 * 1024  # a pasted package list of a server
FAILED_LOGIN_DELAY = 1.0

Send = Callable[[str, dict[str, Any]], str]


class WebApp:
    def __init__(self, editor: ConfigEditor, password: str, send: Send) -> None:
        self.editor = editor
        self.password = password.encode()
        self.send = send
        self.token = secrets.token_urlsafe(32)

    def authorized(self, header: str | None) -> bool:
        if not self.password:  # only reachable when the UI listens on this machine alone
            return True
        scheme, _, encoded = (header or "").partition(" ")
        if scheme.lower() != "basic":
            return False
        try:
            decoded = base64.b64decode(encoded, validate=True)
        except (binascii.Error, ValueError):
            return False
        _user, _, password = decoded.partition(b":")
        return hmac.compare_digest(password, self.password)

    def render(self, tab: str, nonce: str, message: str, error: str) -> str:
        tab = tab if tab in pages.TABS else "packages"
        try:
            if tab == "sources":
                body = pages.sources_page(self.editor.settings(), self.token)
            elif tab == "notify":
                body = pages.notify_page(
                    self.editor.settings(), self.editor.webhook_status(), self.token
                )
            else:
                body = pages.packages_page(
                    self.editor.watchlist(), self.editor.custom_webhooks(), self.token
                )
        except ConfigError as exc:
            body, error = "", f"File cấu hình đang lỗi, hãy sửa trên máy chủ: {exc}"
        return pages.layout(tab, body, nonce=nonce, message=message, error=error)

    def perform(self, form: dict[str, str]) -> tuple[str, str]:
        """Run one action; return (tab to show, success message)."""
        action = form.get("action", "")
        get = form.get
        editor = self.editor
        package = (get("project", ""), get("ecosystem", ""), get("name", ""))
        if action == "set_version":
            editor.set_version(*package, get("version", ""))
            return "packages", f"Đã đổi version của {package[2]}"
        if action == "add_package":
            editor.add_package(*package, get("version", ""))
            return "packages", f"Đã thêm {package[2]}"
        if action == "remove_package":
            editor.remove_package(*package)
            return "packages", f"Đã bỏ {package[2]}"
        if action == "add_project":
            editor.add_project(*package, get("version", ""))
            return "packages", f"Đã thêm project {package[0]}"
        if action == "remove_project":
            editor.remove_project(package[0])
            return "packages", f"Đã xoá project {package[0]}"
        if action == "import_packages":
            added, updated = editor.import_packages(package[0], package[1], get("text", ""))
            return "packages", f"Đã nhập vào {package[0]}: thêm {added}, cập nhật version {updated}"
        if action == "save_sources":
            editor.update_settings(
                {
                    "sources": {"kev": "kev" in form, "epss": "epss" in form},
                    "severity": {"epss_critical_threshold": get("threshold", "")},
                }
            )
            return "sources", "Đã lưu nguồn"
        if action == "save_notify":
            # A disabled checkbox is not submitted, so CRITICAL is added here.
            levels = [lv for lv in LEVELS if lv == "CRITICAL" or f"ping_{lv}" in form]
            routing = {lv: get(f"route_{lv}", "default") for lv in LEVELS}
            editor.update_settings(
                {
                    "notify": {"levels": levels, "routing": routing},
                    "schedule": {
                        "confirmed_interval_minutes": get("interval", ""),
                        "heartbeat_time": get("heartbeat", ""),
                    },
                }
            )
            return "notify", "Đã lưu thông báo và lịch"
        channel = get("channel", "")
        if action == "set_project_channel":
            editor.set_project_channel(package[0], channel)
            return "packages", f"Đã đổi kênh nhận tin của {package[0]}"
        if action == "add_webhook":
            editor.add_webhook(get("name", ""), get("url", ""))
            return "notify", f"Đã thêm webhook {get('name', '').strip()}"
        if action == "delete_webhook":
            editor.delete_webhook(channel)
            return "notify", f"Đã xoá webhook {channel}"
        if action == "set_webhook":
            editor.set_webhook(channel, get("url", ""))
            return "notify", "Đã lưu webhook"
        if action == "clear_webhook":
            editor.set_webhook(channel, "")
            return "notify", "Đã bỏ webhook lưu từ UI"
        if action == "test_webhook":
            message = text_message(f"[VulnWatch] test message for the {channel} channel")
            try:
                self.send(editor.webhook(channel), message.payload)
            except (ConfigError, DiscordError) as exc:
                raise EditError(f"gửi thử thất bại: {redact(str(exc))}") from exc
            return "notify", "Đã gửi tin thử, hãy kiểm tra Discord"
        raise EditError("thao tác không hợp lệ")


def _handler(app: WebApp) -> type[BaseHTTPRequestHandler]:
    class Handler(BaseHTTPRequestHandler):
        server_version = "VulnWatch"
        sys_version = ""
        timeout = 30

        def log_message(self, format: str, *args: Any) -> None:
            log.debug("web %s %s", self.address_string(), format % args)

        def _respond(self, status: int, body: str, headers: dict[str, str]) -> None:
            data = body.encode()
            self.send_response(status)
            base = {
                "Content-Type": "text/html; charset=utf-8",
                "Content-Length": str(len(data)),
                "Cache-Control": "no-store",
                "X-Content-Type-Options": "nosniff",
                "Referrer-Policy": "no-referrer",
            }
            for name, value in {**base, **headers}.items():
                self.send_header(name, value)
            self.end_headers()
            self.wfile.write(data)

        def _login_ok(self) -> bool:
            header = self.headers.get("Authorization")
            if app.authorized(header):
                return True
            if header:
                time.sleep(FAILED_LOGIN_DELAY)  # slows down guessing
            self._respond(
                401,
                "Cần mật khẩu",
                {"WWW-Authenticate": 'Basic realm="VulnWatch", charset="UTF-8"'},
            )
            return False

        def do_GET(self) -> None:
            if not self._login_ok():
                return
            url = urlsplit(self.path)
            if url.path != "/":
                self._respond(404, "Không tìm thấy", {})
                return
            query = {k: v[0] for k, v in parse_qs(url.query).items()}
            nonce = secrets.token_urlsafe(16)
            policy = (
                "default-src 'none'; style-src 'unsafe-inline'; "
                f"script-src 'nonce-{nonce}'; form-action 'self'; frame-ancestors 'none'"
            )
            try:
                page = app.render(
                    query.get("tab", ""), nonce, query.get("msg", ""), query.get("err", "")
                )
            except Exception:
                log.exception("web page failed")
                self._respond(500, "Lỗi máy chủ, xem log", {})
                return
            self._respond(200, page, {"Content-Security-Policy": policy})

        def do_POST(self) -> None:
            try:
                length = int(self.headers.get("Content-Length", ""))
            except ValueError:
                length = -1
            # Read the body before answering: closing with unread data resets the connection.
            body = self.rfile.read(length) if 0 <= length <= MAX_BODY else None
            if not self._login_ok():
                return
            if body is None:
                self._respond(413, "Yêu cầu không hợp lệ", {})
                return
            raw = body.decode("utf-8", errors="replace")
            form = {k: v[0] for k, v in parse_qs(raw, keep_blank_values=True).items()}
            if not hmac.compare_digest(form.get("token", "").encode(), app.token.encode()):
                self._respond(403, "Phiên đã cũ, hãy tải lại trang", {})
                return
            tabs = {"save_sources": "sources", "save_notify": "notify"}
            try:
                tab, message = app.perform(form)
                query = {"tab": tab, "msg": message}
                log.info("web: %s by %s", form.get("action"), self.address_string())
            except (EditError, ConfigError) as exc:
                action = form.get("action", "")
                tab = tabs.get(action, "notify" if "webhook" in action else "packages")
                query = {"tab": tab, "err": str(exc)[:500]}
            except Exception:
                log.exception("web action failed")
                query = {"err": "Lỗi máy chủ, xem log"}
            self._respond(303, "", {"Location": "/?" + urlencode(query)})

    return Handler


def start_web(app: WebApp, host: str, port: int) -> ThreadingHTTPServer:
    """Serve in a background thread; the caller owns shutdown()."""
    server = ThreadingHTTPServer((host, port), _handler(app))
    server.daemon_threads = True
    threading.Thread(target=server.serve_forever, name="vulnwatch-web", daemon=True).start()
    return server
