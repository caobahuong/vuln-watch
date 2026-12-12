"""Validated, atomic edits to the watchlist, settings and saved webhooks.

The scheduler re-reads all three before each run, so edits need no restart.
"""

import json
import os
import re
import shutil
import threading
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml
from pydantic import ValidationError

from vulnwatch.config import ConfigError, Settings, load_settings
from vulnwatch.config.settings import CHANNEL_ENV, read_webhook_overrides
from vulnwatch.inventory import YamlInventory
from vulnwatch.models import PackageRef, Watchlist

# Only Discord: the server must not be usable to POST to arbitrary hosts.
_WEBHOOK = re.compile(r"https://(?:(?:ptb|canary)\.)?discord(?:app)?\.com/api/webhooks/\d+/[\w-]+")
_NAME = re.compile(r"\w[\w -]{0,29}")


class EditError(Exception):
    """The edit was rejected; nothing was written."""


@dataclass(frozen=True)
class WebhookStatus:
    channel: str
    origin: str  # "ui", "env" or ""
    hint: str  # never the token
    used_by: tuple[str, ...] = ()  # projects that chose it
    builtin: bool = True


def _explain(error: ValidationError) -> str:
    return "; ".join(
        f"{'.'.join(str(p) for p in e['loc'])}: {e['msg']}" if e["loc"] else e["msg"]
        for e in error.errors()
    )


def _write_atomically(path: Path, text: str, *, private: bool = False) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(path.name + ".tmp")
    temporary.write_text(text, encoding="utf-8")
    if private:
        temporary.chmod(0o600)
    if path.exists() and not private:
        shutil.copyfile(path, path.with_name(path.name + ".bak"))
    os.replace(temporary, path)


def _dump(data: Mapping[str, Any]) -> str:
    return yaml.safe_dump(
        dict(data), sort_keys=False, allow_unicode=True, default_flow_style=None, width=200
    )


class ConfigEditor:
    def __init__(
        self,
        watchlist_path: Path,
        settings_path: Path,
        webhooks_path: Path,
        env: Mapping[str, str],
    ) -> None:
        self._watchlist_path = watchlist_path
        self._settings_path = settings_path
        self._webhooks_path = webhooks_path
        self._env = env
        self._lock = threading.Lock()  # one writer at a time

    # -- watchlist --------------------------------------------------------

    def watchlist(self) -> Watchlist:
        return YamlInventory(self._watchlist_path).load()

    def _edit_watchlist(self, change: Callable[[dict[str, Any]], None]) -> None:
        with self._lock:
            data = self.watchlist().model_dump(mode="json")
            change(data)
            try:
                valid = Watchlist.model_validate(data)
            except ValidationError as exc:
                raise EditError(_explain(exc)) from exc
            body = valid.model_dump(mode="json", exclude_defaults=True)
            header = "# Edited by the VulnWatch web UI. Previous copy: watchlist.yml.bak\n"
            try:
                _write_atomically(self._watchlist_path, header + _dump(body))
            except OSError as exc:
                raise EditError(f"không ghi được watchlist: {exc}") from exc

    def add_package(self, project: str, ecosystem: str, name: str, version: str) -> None:
        def change(data: dict[str, Any]) -> None:
            _project(data, project)["packages"].append(
                {"ecosystem": ecosystem, "name": name.strip(), "version": version.strip()}
            )

        self._edit_watchlist(change)

    def set_version(self, project: str, ecosystem: str, name: str, version: str) -> None:
        def change(data: dict[str, Any]) -> None:
            _package(data, project, ecosystem, name)["version"] = version.strip()

        self._edit_watchlist(change)

    def remove_package(self, project: str, ecosystem: str, name: str) -> None:
        def change(data: dict[str, Any]) -> None:
            packages = _project(data, project)["packages"]
            if len(packages) == 1:
                raise EditError("đây là thư viện cuối của project; hãy xoá cả project")
            packages.remove(_package(data, project, ecosystem, name))

        self._edit_watchlist(change)

    def import_packages(self, project: str, ecosystem: str, text: str) -> tuple[int, int]:
        """Add or update many packages from "name version" lines. Returns (added, updated)."""
        entries = parse_package_list(ecosystem.strip(), text)
        project = project.strip()
        counts = [0, 0]

        def change(data: dict[str, Any]) -> None:
            existing = next((p for p in data["projects"] if p["name"] == project), None)
            if existing is None:
                existing = {"name": project, "packages": []}
                data["projects"].append(existing)
            known = {(p["ecosystem"], p["name"]): p for p in existing["packages"]}
            for package in entries:
                found = known.get((package.ecosystem, package.name))
                if found is None:
                    existing["packages"].append(package.model_dump())
                    counts[0] += 1
                elif found["version"] != package.version:
                    found["version"] = package.version
                    counts[1] += 1

        self._edit_watchlist(change)
        return counts[0], counts[1]

    def add_project(self, project: str, ecosystem: str, name: str, version: str) -> None:
        def change(data: dict[str, Any]) -> None:
            package = {"ecosystem": ecosystem, "name": name.strip(), "version": version.strip()}
            data["projects"].append({"name": project.strip(), "packages": [package]})

        self._edit_watchlist(change)

    def remove_project(self, project: str) -> None:
        def change(data: dict[str, Any]) -> None:
            if len(data["projects"]) == 1:
                raise EditError("phải còn ít nhất một project")
            data["projects"].remove(_project(data, project))
            for product in data["products"]:
                product["projects"] = [p for p in product["projects"] if p != project]

        self._edit_watchlist(change)

    # -- settings ---------------------------------------------------------

    def settings(self) -> Settings:
        return load_settings(self._settings_path)

    def update_settings(self, changes: Mapping[str, Mapping[str, Any]]) -> None:
        """Merge `changes` into the settings, section by section."""
        with self._lock:
            data = self.settings().model_dump(mode="json")
            for section, values in changes.items():
                data[section].update(values)
            try:
                valid = Settings.model_validate(data)
            except ValidationError as exc:
                raise EditError(_explain(exc)) from exc
            try:
                _write_atomically(
                    self._settings_path,
                    "# Edited by the VulnWatch web UI.\n" + _dump(valid.model_dump(mode="json")),
                )
            except OSError as exc:
                raise EditError(f"không ghi được config: {exc}") from exc

    # -- webhooks ---------------------------------------------------------

    def webhook_status(self) -> list[WebhookStatus]:
        saved = read_webhook_overrides(self._webhooks_path)
        projects = self.watchlist().projects
        result: list[WebhookStatus] = []
        for name in [*CHANNEL_ENV, *self.custom_webhooks()]:
            variable = CHANNEL_ENV.get(name)
            url = saved.get(name) or self._env.get(variable or "", "").strip()
            origin = "ui" if saved.get(name) else "env" if url else ""
            used = tuple(p.name for p in projects if p.channel == name)
            hint = f"…{url[-4:]}" if url else ""
            result.append(WebhookStatus(name, origin, hint, used, variable is not None))
        return result

    def custom_webhooks(self) -> list[str]:
        """Named webhooks a project can choose."""
        saved = read_webhook_overrides(self._webhooks_path)
        return sorted(set(saved) - set(CHANNEL_ENV), key=str.lower)

    def webhook(self, channel: str) -> str:
        """The URL messages for this channel go to, with the usual fallback."""
        saved = read_webhook_overrides(self._webhooks_path)
        urls = {c: saved.get(c) or self._env.get(v, "").strip() for c, v in CHANNEL_ENV.items()}
        url = saved.get(channel) or urls.get(channel) or urls["default"]
        if not url:
            raise ConfigError("chưa cấu hình webhook mặc định")
        return url

    def add_webhook(self, name: str, url: str) -> None:
        name = name.strip()
        if not _NAME.fullmatch(name):
            raise EditError("tên webhook: 1-30 ký tự gồm chữ, số, khoảng trắng, - hoặc _")
        if name.lower() in {*CHANNEL_ENV, *(n.lower() for n in self.custom_webhooks())}:
            raise EditError(f"tên '{name}' đã có")
        if not url.strip():
            raise EditError("thiếu URL webhook")
        self._save_webhook(name, url)

    def set_webhook(self, channel: str, url: str) -> None:
        """For built-in channels an empty URL falls back to the environment."""
        if channel not in {*CHANNEL_ENV, *self.custom_webhooks()}:
            raise EditError("kênh không hợp lệ")
        if not url.strip() and channel not in CHANNEL_ENV:
            raise EditError("thiếu URL webhook")
        self._save_webhook(channel, url)

    def delete_webhook(self, name: str) -> None:
        if name not in self.custom_webhooks():
            raise EditError("không tìm thấy webhook")
        used = [p.name for p in self.watchlist().projects if p.channel == name]
        if used:
            raise EditError(f"webhook đang dùng cho: {', '.join(used)}")
        self._save_webhook(name, "")

    def set_project_channel(self, project: str, channel: str) -> None:
        if channel and channel not in self.custom_webhooks():
            raise EditError("webhook không tồn tại")

        def change(data: dict[str, Any]) -> None:
            _project(data, project)["channel"] = channel or None

        self._edit_watchlist(change)

    def _save_webhook(self, name: str, url: str) -> None:
        url = url.strip()
        if url and not _WEBHOOK.fullmatch(url):
            raise EditError("không phải URL webhook Discord")
        with self._lock:
            saved = read_webhook_overrides(self._webhooks_path)
            if url:
                saved[name] = url
            else:
                saved.pop(name, None)
            try:
                _write_atomically(
                    self._webhooks_path, json.dumps(saved, ensure_ascii=False), private=True
                )
            except OSError as exc:
                raise EditError(f"không lưu được webhook: {type(exc).__name__}") from exc


MAX_IMPORT_LINES = 5000


def parse_package_list(ecosystem: str, text: str) -> list[PackageRef]:
    """Lines of "name version"; blank lines and # comments are ignored. Last duplicate wins."""
    found: dict[str, PackageRef] = {}
    problems: list[str] = []
    for number, line in enumerate(text.splitlines(), start=1):
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split()
        if len(parts) != 2:
            problems.append(f"dòng {number}: cần dạng 'tên version'")
            continue
        try:
            found[parts[0]] = PackageRef(ecosystem=ecosystem, name=parts[0], version=parts[1])
        except ValidationError as exc:
            problems.append(
                f"dòng {number}: {exc.errors()[0]['msg'].removeprefix('Value error, ')}"
            )
    if problems:
        shown = "; ".join(problems[:5])
        raise EditError(shown + (f" (và {len(problems) - 5} lỗi nữa)" if len(problems) > 5 else ""))
    if not found:
        raise EditError("danh sách trống")
    if len(found) > MAX_IMPORT_LINES:
        raise EditError(f"tối đa {MAX_IMPORT_LINES} thư viện mỗi lần nhập")
    return list(found.values())


def _project(data: dict[str, Any], name: str) -> dict[str, Any]:
    for project in data["projects"]:
        if project["name"] == name:
            found: dict[str, Any] = project
            return found
    raise EditError(f"không tìm thấy project '{name}'")


def _package(data: dict[str, Any], project: str, ecosystem: str, name: str) -> dict[str, Any]:
    for package in _project(data, project)["packages"]:
        if package["ecosystem"] == ecosystem and package["name"] == name:
            found: dict[str, Any] = package
            return found
    raise EditError(f"không tìm thấy thư viện '{name}'")
