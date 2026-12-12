"""Baseline, new alerts and delivery state, end to end against fake OSV and Discord."""

import json
from typing import Any

import httpx
import pytest
import respx

from conftest import (
    CRITICAL_HOOK,
    CRITICAL_VECTOR,
    DEFAULT_HOOK,
    LODASH,
    LOG4J,
    FakeOsv,
    record,
    watchlist,
)
from vulnwatch.config import Secrets
from vulnwatch.config.settings import NotifySettings
from vulnwatch.matching.engine import RunOptions, RunReport, run_confirmed
from vulnwatch.models import Watchlist
from vulnwatch.notify.discord import DiscordClient, flush_outbox
from vulnwatch.sources import EpssEnricher, KevEnricher, OsvSource
from vulnwatch.store import Database


class Harness:
    def __init__(
        self, db: Database, client: httpx.Client, router: respx.Router, secrets: Secrets
    ) -> None:
        self.db = db
        self.client = client
        self.router = router
        self.secrets = secrets
        ok = httpx.Response(200, json={"id": "999"})
        self.default = router.post(url__startswith=DEFAULT_HOOK).mock(return_value=ok)
        self.critical = router.post(url__startswith=CRITICAL_HOOK).mock(return_value=ok)
        self.waits: list[float] = []
        # Everything goes to the default channel unless a test says otherwise.
        self.notify = NotifySettings(routing={})

    def run(self, watched: Watchlist) -> RunReport:
        source = OsvSource(self.client, self.db, retries=0, sleep=lambda _: None)
        options = RunOptions(
            separate_critical_channel=True,
            notify=self.notify,
            url_of=self.secrets.webhook_for,
        )
        enrichers = [
            KevEnricher(self.client, retries=0, sleep=lambda _: None),
            EpssEnricher(self.client, retries=0, sleep=lambda _: None),
        ]
        report = run_confirmed(self.db, source, watched, options, enrichers)
        flush_outbox(self.db, DiscordClient(self.client, sleep=self.waits.append), self.secrets)
        return report

    @staticmethod
    def payloads(route: respx.Route) -> list[dict[str, Any]]:
        return [json.loads(call.request.content) for call in route.calls]

    def text(self, route: respx.Route) -> str:
        return json.dumps(self.payloads(route), ensure_ascii=False)

    def alerted(self) -> list[bool]:
        rows = self.db._conn.execute("SELECT alerted_at FROM findings ORDER BY id")
        return [r["alerted_at"] is not None for r in rows]


@pytest.fixture
def harness(db: Database, client: httpx.Client, router: respx.Router, secrets: Secrets) -> Harness:
    return Harness(db, client, router, secrets)


def test_first_run_sends_one_summary_with_critical_on_top(osv: FakeOsv, harness: Harness) -> None:
    osv.add(LODASH, record("GHSA-med", LODASH))
    osv.add(LOG4J, record("GHSA-crit", LOG4J, vector=CRITICAL_VECTOR, aliases=("CVE-9",)))

    report = harness.run(watchlist(LODASH, LOG4J))

    assert report.new_findings == 0
    assert report.baselined_scopes == 2
    assert harness.default.call_count == 1
    embeds = harness.payloads(harness.default)[0]["embeds"]
    assert embeds[0]["title"] == "[VulnWatch] baseline: 1 CRITICAL"
    assert "CVE-9" in embeds[0]["description"]
    assert "2 known vulnerabilities" in embeds[1]["title"]
    assert harness.critical.call_count == 1
    assert "CVE-9" in harness.text(harness.critical)
    assert "lodash" not in harness.text(harness.critical)
    assert harness.alerted() == [True, True]


def test_second_run_is_silent_then_only_new_vulns_ping(osv: FakeOsv, harness: Harness) -> None:
    osv.add(LODASH, record("GHSA-old", LODASH))
    harness.run(watchlist(LODASH))
    harness.run(watchlist(LODASH))
    assert harness.default.call_count == 1

    osv.add(LODASH, record("GHSA-new", LODASH, vector=CRITICAL_VECTOR, aliases=("CVE-2",)))
    report = harness.run(watchlist(LODASH))

    assert report.new_findings == 1
    assert harness.default.call_count == 2
    embed = harness.payloads(harness.default)[1]["embeds"][0]
    assert embed["title"] == "[CRITICAL][CONFIRMED] CVE-2 — lodash@4.17.20"
    assert "GHSA-old" not in harness.text(harness.default).split("[CRITICAL][CONFIRMED]")[1]


def test_newly_watched_package_is_baselined_not_pinged(osv: FakeOsv, harness: Harness) -> None:
    osv.add(LOG4J, record("GHSA-a", LOG4J))
    osv.add(LOG4J, record("GHSA-b", LOG4J))
    harness.run(watchlist(LODASH))

    report = harness.run(watchlist(LODASH, LOG4J))

    assert report.new_findings == 0 and report.baselined_scopes == 1
    assert harness.default.call_count == 2
    assert "[CONFIRMED]" not in harness.text(harness.default)


def test_aliases_become_one_vulnerability(osv: FakeOsv, harness: Harness) -> None:
    harness.run(watchlist(LODASH))
    osv.add(LODASH, record("GHSA-1", LODASH, aliases=("CVE-7",)))
    osv.add(LODASH, record("PYSEC-1", LODASH, aliases=("CVE-7",)))

    report = harness.run(watchlist(LODASH))

    assert report.new_findings == 1
    assert len(harness.payloads(harness.default)[1]["embeds"]) == 1


def test_source_outage_does_not_baseline(osv: FakeOsv, harness: Harness) -> None:
    osv.down = True
    report = harness.run(watchlist(LODASH))
    assert report.error is not None
    # Only the failure ping goes out, no baseline claiming there is nothing.
    assert "source OSV failed" in harness.text(harness.default)
    assert "baseline" not in harness.text(harness.default)
    assert harness.db.baselined_scopes() == set()

    osv.down = False
    assert harness.run(watchlist(LODASH)).baselined_scopes == 1


def test_discord_failure_is_not_marked_and_is_resent(osv: FakeOsv, harness: Harness) -> None:
    osv.add(LODASH, record("GHSA-1", LODASH))
    harness.default.mock(return_value=httpx.Response(500))

    harness.run(watchlist(LODASH))
    assert harness.alerted() == [False]

    harness.default.mock(return_value=httpx.Response(200, json={"id": "1"}))
    harness.run(watchlist(LODASH))
    assert harness.alerted() == [True]
    assert harness.default.call_count == 2
    assert harness.db.pending_notifications() == []


def test_finding_stays_unalerted_until_both_channels_received_it(
    osv: FakeOsv, harness: Harness
) -> None:
    osv.add(LODASH, record("GHSA-1", LODASH, vector=CRITICAL_VECTOR))
    harness.critical.mock(return_value=httpx.Response(500))
    harness.run(watchlist(LODASH))
    assert harness.default.call_count == 1
    assert harness.alerted() == [False]


def test_discord_429_waits_retry_after(osv: FakeOsv, harness: Harness) -> None:
    harness.default.mock(
        side_effect=[
            httpx.Response(429, json={"retry_after": 1.5, "message": "x", "global": False}),
            httpx.Response(200, json={"id": "1"}),
        ]
    )
    harness.run(watchlist(LODASH))
    assert harness.waits == [1.5]
    assert harness.default.call_count == 2
    assert harness.db.pending_notifications() == []


def test_many_vulnerabilities_respect_discord_limits(osv: FakeOsv, harness: Harness) -> None:
    harness.run(watchlist(LODASH))
    for i in range(35):
        long = record(f"GHSA-{i:02}", LODASH, vector=CRITICAL_VECTOR)
        long["summary"] = "x" * 2000
        osv.add(LODASH, long)

    harness.run(watchlist(LODASH))

    payloads = harness.payloads(harness.default)[1:]
    assert sum(len(p["embeds"]) for p in payloads) == 35
    for payload in payloads:
        size = sum(
            len(e["title"])
            + len(e["description"])
            + sum(len(f["name"]) + len(f["value"]) for f in e["fields"])
            for e in payload["embeds"]
        )
        assert len(payload["embeds"]) <= 10 and size <= 6000
        assert payload["allowed_mentions"] == {"parse": []}
    assert all(harness.alerted())


def test_large_baseline_is_split(osv: FakeOsv, harness: Harness) -> None:
    for i in range(150):
        osv.add(LODASH, record(f"GHSA-{i:03}", LODASH, vector=CRITICAL_VECTOR))
    harness.run(watchlist(LODASH))
    assert harness.default.call_count > 1
    for payload in harness.payloads(harness.default):
        assert all(len(e["description"]) <= 4096 for e in payload["embeds"])
    assert all(harness.alerted())
