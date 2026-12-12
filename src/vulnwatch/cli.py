"""Command line entry point."""

import argparse
import logging
import os
from collections.abc import Sequence
from contextlib import closing
from pathlib import Path
from typing import Any

import httpx

from vulnwatch.config import ConfigError, Secrets, Settings, load_settings
from vulnwatch.inventory import ReloadingInventory, YamlInventory
from vulnwatch.matching.severity import severity_of
from vulnwatch.models import Watchlist
from vulnwatch.notify.discord import DiscordClient, DiscordError
from vulnwatch.notify.messages import text_message
from vulnwatch.redact import setup_logging
from vulnwatch.scheduler.jobs import Jobs, is_healthy, run_scheduler
from vulnwatch.sources import FetchRequest, MemoryCache, OsvSource, SourceError
from vulnwatch.store import Database
from vulnwatch.store.db import preferred_id
from vulnwatch.web import ConfigEditor, WebApp, start_web

log = logging.getLogger(__name__)


def _parser() -> argparse.ArgumentParser:
    env = os.environ
    parser = argparse.ArgumentParser(prog="vulnwatch", description=__doc__)
    parser.add_argument("--config", type=Path, default=env.get("VULNWATCH_CONFIG", "config.yml"))
    parser.add_argument(
        "--watchlist", type=Path, default=env.get("VULNWATCH_WATCHLIST", "watchlist.yml")
    )
    parser.add_argument("--db", type=Path, default=env.get("VULNWATCH_DB", "data/vulnwatch.db"))
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("run", help="run the scheduler")
    scan = commands.add_parser("scan", help="scan and print results; sends and stores nothing")
    scan.add_argument("--once", action="store_true", required=True)
    commands.add_parser("check-config", help="validate settings, watchlist and environment")
    commands.add_parser("test-discord", help="send a test message to every channel")
    commands.add_parser("healthcheck", help="exit 0 if the scheduler is alive")
    return parser


def _run(args: argparse.Namespace) -> int:
    inventory = ReloadingInventory(YamlInventory(args.watchlist))
    with closing(Database(args.db)) as db:
        db.migrate()
    jobs = Jobs(
        lambda: load_settings(args.config),
        lambda: Secrets.from_env(os.environ, _webhook_file(args)),
        inventory,
        args.db,
    )
    _start_ui(args, jobs.settings)
    run_scheduler(jobs)
    return 0


def _start_ui(args: argparse.Namespace, settings: Settings) -> None:
    """No password is needed on this machine only; any other address requires one."""
    password = os.environ.get("VULNWATCH_UI_PASSWORD", "")
    host = os.environ.get("VULNWATCH_UI_HOST", "127.0.0.1")
    if not password and host not in ("127.0.0.1", "localhost", "::1"):
        log.info("web UI disabled (set VULNWATCH_UI_PASSWORD to open it beyond this machine)")
        return
    if password and len(password) < 8:
        raise ConfigError("VULNWATCH_UI_PASSWORD must have at least 8 characters")
    port = os.environ.get("VULNWATCH_UI_PORT", "8080")
    editor = ConfigEditor(args.watchlist, args.config, _webhook_file(args), os.environ)

    def send(url: str, payload: dict[str, Any]) -> str:
        with httpx.Client(timeout=settings.http.timeout_seconds) as client:
            return DiscordClient(client).send(url, payload)

    try:
        start_web(WebApp(editor, password, send), host, int(port))
    except (OSError, ValueError, OverflowError) as exc:
        raise ConfigError(f"cannot start the web UI on {host}:{port}: {exc}") from exc
    log.info("web UI on http://%s:%s", host, port)


def _webhook_file(args: argparse.Namespace) -> Path:
    """Webhooks saved from the UI live next to the database, which is writable."""
    return Path(args.db).parent / "webhooks.json"


def _scan(settings: Settings, watchlist: Watchlist) -> int:
    with httpx.Client(timeout=settings.http.timeout_seconds) as client:
        source = OsvSource(client, MemoryCache(), retries=settings.http.retries)
        try:
            result = source.fetch(FetchRequest(packages=tuple(watchlist.unique_packages())))
        except SourceError as exc:
            log.error("source %s failed, result unknown: %s", source.name, exc)
            return 1
    findings = [f for f in result.findings if not f.withdrawn]
    for project in watchlist.projects:
        for package in project.packages:
            matches = sorted(
                (f for f in findings if f.package == package),
                key=lambda f: (-severity_of(f), preferred_id(f.all_ids)),
            )
            print(f"{project.name}  {package.label}: {len(matches)} advisories")
            for finding in matches:
                fixed = ", ".join(finding.fixed_versions) or "no fix"
                print(
                    f"  [{severity_of(finding).name}] {preferred_id(finding.all_ids)} "
                    f"(fix: {fixed}) {finding.summary}"
                )
    return 0


def _check_config(args: argparse.Namespace) -> int:
    load_settings(args.config)
    watchlist = YamlInventory(args.watchlist).load()
    secrets = Secrets.from_env(os.environ, _webhook_file(args))
    packages = sum(len(p.packages) for p in watchlist.projects)
    log.info(
        "config OK: %d project(s), %d package(s), %d product(s), channels: %s",
        len(watchlist.projects),
        packages,
        len(watchlist.products),
        ", ".join(sorted(secrets.webhooks)),
    )
    return 0


def _test_discord(args: argparse.Namespace) -> int:
    settings = load_settings(args.config)
    secrets = Secrets.from_env(os.environ, _webhook_file(args))
    failed = False
    with httpx.Client(timeout=settings.http.timeout_seconds) as client:
        discord = DiscordClient(client)
        extra = sorted(set(secrets.webhooks) - {"default", "critical", "ops"})
        for channel in ("default", "critical", "ops", *extra):
            if channel != "default" and not secrets.has_own_channel(channel):
                log.info("%s channel not set, it uses the default webhook", channel)
                continue
            try:
                message = text_message(f"[VulnWatch] test message for the {channel} channel")
                discord.send(secrets.webhook_for(channel), message.payload)
                log.info("%s channel OK", channel)
            except DiscordError as exc:
                failed = True
                log.error("%s channel failed: %s", channel, exc)
    return 1 if failed else 0


def main(argv: Sequence[str] | None = None) -> int:
    setup_logging()
    args = _parser().parse_args(argv)
    try:
        match args.command:
            case "run":
                return _run(args)
            case "scan":
                return _scan(load_settings(args.config), YamlInventory(args.watchlist).load())
            case "check-config":
                return _check_config(args)
            case "test-discord":
                return _test_discord(args)
            case _:
                return 0 if is_healthy(args.db) else 1
    except ConfigError as exc:
        log.error("configuration error:\n%s", exc)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
