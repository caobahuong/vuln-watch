"""Logging, migrations, scheduler resilience and the CLI scan."""

import io
import json
import logging
from pathlib import Path

import httpx
import pytest
import respx

from conftest import DEFAULT_HOOK, LODASH, FakeOsv, record
from vulnwatch.cli import main
from vulnwatch.config import Secrets, Settings
from vulnwatch.inventory import ReloadingInventory, YamlInventory
from vulnwatch.redact import RedactingFormatter, redact
from vulnwatch.scheduler.jobs import Jobs, is_healthy
from vulnwatch.store import Database

WATCHLIST = """\
projects:
  - name: web
    packages:
      - { ecosystem: npm, name: lodash, version: "4.17.20" }
"""


def test_webhook_token_is_masked_even_in_tracebacks() -> None:
    assert redact(f"POST {DEFAULT_HOOK}?wait=true") == (
        "POST https://discord.com/api/webhooks/***?wait=true"
    )
    stream = io.StringIO()
    handler = logging.StreamHandler(stream)
    handler.setFormatter(RedactingFormatter("[VulnWatch] %(message)s"))
    logger = logging.getLogger("redaction-test")
    logger.addHandler(handler)
    try:
        raise RuntimeError(DEFAULT_HOOK)
    except RuntimeError:
        logger.exception("failed")
    assert "default-token" not in stream.getvalue()
    assert stream.getvalue().startswith("[VulnWatch] failed")


def test_migrations_are_idempotent(tmp_path: Path) -> None:
    for _ in range(2):
        database = Database(tmp_path / "a.db")
        database.migrate()
        assert database.schema_version() == 2
        database.close()


def make_jobs(tmp_path: Path, secrets: Secrets) -> Jobs:
    path = tmp_path / "watchlist.yml"
    path.write_text(WATCHLIST, encoding="utf-8")
    database = Database(tmp_path / "jobs.db")
    database.migrate()
    database.close()
    inventory = ReloadingInventory(YamlInventory(path))
    return Jobs(Settings, lambda: secrets, inventory, tmp_path / "jobs.db")


def test_crashing_job_is_reported_and_does_not_raise(
    tmp_path: Path, router: respx.Router, secrets: Secrets
) -> None:
    hook = router.post(url__startswith=DEFAULT_HOOK).respond(json={"id": "1"})
    jobs = make_jobs(tmp_path, secrets)

    def boom() -> None:
        raise RuntimeError("kaboom")

    guarded = jobs.guarded("confirmed", boom)
    guarded()
    guarded()

    assert hook.call_count == 1  # once per day, no spam
    assert "job confirmed crashed" in json.loads(hook.calls[0].request.content)["content"]


def test_job_reloads_watchlist_and_reports_invalid_one(
    tmp_path: Path, osv: FakeOsv, router: respx.Router, secrets: Secrets
) -> None:
    hook = router.post(url__startswith=DEFAULT_HOOK).respond(json={"id": "1"})
    jobs = make_jobs(tmp_path, secrets)
    jobs.confirmed()
    (tmp_path / "watchlist.yml").write_text("projects: oops", encoding="utf-8")
    jobs.confirmed()
    jobs.confirmed()

    contents = [json.loads(c.request.content).get("content", "") for c in hook.calls]
    assert sum("invalid configuration" in c for c in contents) == 1
    assert osv.batch.call_count == 3  # still watching with the previous copy


def test_healthcheck_follows_the_pulse(tmp_path: Path, secrets: Secrets) -> None:
    jobs = make_jobs(tmp_path, secrets)
    assert not is_healthy(tmp_path / "jobs.db")
    jobs.pulse()
    assert is_healthy(tmp_path / "jobs.db")


def test_scan_prints_and_changes_nothing(
    tmp_path: Path, osv: FakeOsv, capsys: pytest.CaptureFixture[str]
) -> None:
    osv.add(LODASH, record("GHSA-1", LODASH, aliases=("CVE-1",)))
    path = tmp_path / "watchlist.yml"
    path.write_text(WATCHLIST, encoding="utf-8")
    db_path = tmp_path / "none.db"

    code = main(["--watchlist", str(path), "--db", str(db_path), "scan", "--once"])

    assert code == 0
    assert "[MEDIUM] CVE-1 (fix: 9.9.9)" in capsys.readouterr().out
    assert not db_path.exists()


def test_scan_fails_loudly_when_osv_is_down(tmp_path: Path, router: respx.Router) -> None:
    router.post(url__startswith="https://api.osv.dev").mock(
        return_value=httpx.Response(404, text="gone")
    )
    path = tmp_path / "watchlist.yml"
    path.write_text(WATCHLIST, encoding="utf-8")
    assert main(["--watchlist", str(path), "scan", "--once"]) == 1
