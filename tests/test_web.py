"""Web UI: auth, CSRF, edits, and that secrets never reach the page."""

import re
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import httpx
import pytest

from vulnwatch.config import Secrets, load_settings
from vulnwatch.inventory import YamlInventory
from vulnwatch.web import ConfigEditor, WebApp, start_web
from vulnwatch.web import server as web_server

PASSWORD = "correct-horse"
HOOK = "https://discord.com/api/webhooks/123/super-secret-token"
ENV = {"DISCORD_WEBHOOK_URL": "https://discord.com/api/webhooks/1/from-env"}
WATCHLIST = """\
projects:
  - name: web
    packages:
      - { ecosystem: npm, name: lodash, version: "4.17.20" }
products:
  - { vendor: V, product: P, keywords: [p], projects: [web] }
"""


class Site:
    def __init__(self, tmp_path: Path, url: str, token: str) -> None:
        self.path = tmp_path
        self.client = httpx.Client(base_url=url, auth=("any", PASSWORD))
        self.token = token
        self.sent: list[str] = []

    def post(self, action: str, **fields: str) -> httpx.Response:
        return self.client.post("/", data={"token": self.token, "action": action, **fields})

    def packages(self) -> dict[str, str]:
        watchlist = YamlInventory(self.path / "watchlist.yml").load()
        return {p.name: p.version for project in watchlist.projects for p in project.packages}


@pytest.fixture
def site(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[Site]:
    monkeypatch.setattr(web_server, "FAILED_LOGIN_DELAY", 0)
    (tmp_path / "watchlist.yml").write_text(WATCHLIST, encoding="utf-8")
    editor = ConfigEditor(
        tmp_path / "watchlist.yml", tmp_path / "config.yml", tmp_path / "webhooks.json", ENV
    )
    sent: list[str] = []

    def send(url: str, payload: dict[str, Any]) -> str:
        sent.append(url)
        return "1"

    app = WebApp(editor, PASSWORD, send)
    server = start_web(app, "127.0.0.1", 0)
    built = Site(tmp_path, f"http://127.0.0.1:{server.server_address[1]}", app.token)
    built.sent = sent
    yield built
    built.client.close()
    server.shutdown()
    server.server_close()


def test_password_is_required(site: Site) -> None:
    url = str(site.client.base_url)
    assert httpx.get(url).status_code == 401
    assert httpx.get(url, auth=("a", "wrong")).status_code == 401
    assert httpx.post(url, data={"action": "remove_project"}).status_code == 401
    page = site.client.get("/")
    assert page.status_code == 200 and "lodash" in page.text
    assert "default-src 'none'" in page.headers["content-security-policy"]


def test_post_without_token_changes_nothing(site: Site) -> None:
    response = site.client.post("/", data={"action": "set_version", "version": "1.0.0"})
    assert response.status_code == 403
    assert site.packages() == {"lodash": "4.17.20"}


def test_add_edit_remove(site: Site) -> None:
    key = {"project": "web", "ecosystem": "npm"}
    assert site.post("add_package", name="axios", version="1.0.0", **key).status_code == 303
    site.post("set_version", name="lodash", version="4.18.0", **key)
    assert site.packages() == {"lodash": "4.18.0", "axios": "1.0.0"}

    site.post("remove_package", name="axios", **key)
    assert site.packages() == {"lodash": "4.18.0"}
    assert (site.path / "watchlist.yml.bak").exists()
    assert YamlInventory(site.path / "watchlist.yml").load().products[0].projects == ["web"]


@pytest.mark.parametrize(
    ("action", "fields", "problem"),
    [
        ("set_version", {"name": "lodash", "version": "^4.0.0"}, "exact version"),
        ("add_package", {"name": "lodash", "version": "1.0.0"}, "twice"),
        ("remove_package", {"name": "lodash"}, "cuối"),
        ("remove_project", {}, "ít nhất một"),
    ],
)
def test_invalid_edit_is_explained_and_not_saved(
    site: Site, action: str, fields: dict[str, str], problem: str
) -> None:
    response = site.post(action, project="web", ecosystem="npm", **fields)
    assert problem in site.client.get(response.headers["location"]).text
    assert site.packages() == {"lodash": "4.17.20"}


def test_values_are_escaped(site: Site) -> None:
    site.post(
        "add_project",
        project="<script>alert(1)</script>",
        ecosystem="npm",
        name="x",
        version="1.0.0",
    )
    page = site.client.get("/?err=<img src=x>").text
    assert "<script>alert" not in page and "<img src=x>" not in page
    assert "&lt;script&gt;alert(1)" in page


def test_webhooks_are_validated_saved_and_never_shown(site: Site) -> None:
    bad = site.post("set_webhook", channel="default", url="https://evil.test/api/webhooks/1/x")
    assert "err=" in bad.headers["location"]

    site.post("set_webhook", channel="critical", url=HOOK)
    page = site.client.get("/?tab=notify").text
    assert "super-secret-token" not in page and "from-env" not in page
    secrets = Secrets.from_env(ENV, site.path / "webhooks.json")
    assert secrets.webhook_for("critical") == HOOK

    site.post("test_webhook", channel="critical")
    site.post("test_webhook", channel="ops")  # falls back to the default channel
    assert site.sent == [HOOK, ENV["DISCORD_WEBHOOK_URL"]]

    site.post("clear_webhook", channel="critical")
    assert not Secrets.from_env(ENV, site.path / "webhooks.json").has_own_channel("critical")


def test_notification_and_source_settings(site: Site) -> None:
    site.post(
        "save_notify",
        ping_HIGH="1",
        route_HIGH="critical",
        interval="10",
        heartbeat="09:15",
    )
    site.post("save_sources", kev="1", threshold="0.3")

    settings = load_settings(site.path / "config.yml")
    assert settings.notify.levels == ("CRITICAL", "HIGH")
    assert settings.notify.routing["HIGH"] == "critical"
    assert settings.schedule.confirmed_interval_minutes == 10
    assert settings.schedule.heartbeat_time == "09:15"
    assert settings.sources.kev and not settings.sources.epss
    assert settings.severity.epss_critical_threshold == 0.3
    page = site.client.get("/?tab=sources").text
    assert re.search(r'name="kev" value="1" checked', page)

    rejected = site.post("save_sources", threshold="7")
    assert "err=" in rejected.headers["location"]


def test_shared_webhooks_can_be_chosen_per_project(site: Site) -> None:
    def channel() -> str | None:
        return YamlInventory(site.path / "watchlist.yml").load().projects[0].channel

    site.post("add_webhook", name="Team A", url=HOOK)
    page = site.client.get("/?tab=packages").text
    assert "Team A" in page and "super-secret-token" not in page

    site.post("set_project_channel", project="web", channel="Team A")
    assert channel() == "Team A"
    assert Secrets.from_env(ENV, site.path / "webhooks.json").webhook_for("Team A") == HOOK

    refused = site.post("delete_webhook", channel="Team A")
    assert "đang dùng" in site.client.get(refused.headers["location"]).text

    site.post("set_project_channel", project="web", channel="")
    site.post("delete_webhook", channel="Team A")
    assert channel() is None
    assert "Team A" not in Secrets.from_env(ENV, site.path / "webhooks.json").webhooks


@pytest.mark.parametrize("name", ["default", "critical", "a:b", "", "x" * 40])
def test_bad_webhook_names_are_rejected(site: Site, name: str) -> None:
    response = site.post("add_webhook", name=name, url=HOOK)
    assert "err=" in response.headers["location"]
    assert not (site.path / "webhooks.json").exists()


def test_project_cannot_pick_an_unknown_webhook(site: Site) -> None:
    response = site.post("set_project_channel", project="web", channel="nope")
    assert "err=" in response.headers["location"]


def test_no_password_means_open_on_this_machine(site: Site) -> None:
    from vulnwatch.web.editor import ConfigEditor
    from vulnwatch.web.server import WebApp

    editor = ConfigEditor(
        site.path / "watchlist.yml", site.path / "config.yml", site.path / "w.json", {}
    )
    assert WebApp(editor, "", lambda _url, _payload: "").authorized(None)
    assert not WebApp(editor, PASSWORD, lambda _url, _payload: "").authorized(None)
