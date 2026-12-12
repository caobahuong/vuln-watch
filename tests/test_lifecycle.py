"""Phase 2 and 3: resolved, removal, source alerts, heartbeat, KEV/EPSS, routing."""

import json
from datetime import timedelta

import httpx
import pytest
import respx

from conftest import CRITICAL_VECTOR, LODASH, LOG4J, FakeOsv, record, watchlist
from test_pipeline import Harness
from vulnwatch.config import Secrets
from vulnwatch.config.settings import NotifySettings
from vulnwatch.matching.health import queue_heartbeat
from vulnwatch.models import PackageRef, Project, Watchlist
from vulnwatch.store import Database

LODASH_NEW = PackageRef(ecosystem="npm", name="lodash", version="4.18.0")


@pytest.fixture
def h(db: Database, client: httpx.Client, router: respx.Router, secrets: Secrets) -> Harness:
    return Harness(db, client, router, secrets)


def contents(h: Harness) -> list[str]:
    return [p.get("content", "") for p in h.payloads(h.default)]


def test_upgrade_resolves(osv: FakeOsv, h: Harness) -> None:
    osv.add(LODASH, record("GHSA-1", LODASH, aliases=("CVE-1",)))
    h.run(watchlist(LODASH))
    osv.matches.clear()

    report = h.run(watchlist(LODASH_NEW))

    assert report.resolved == 1
    text = h.text(h.default)
    assert "[VulnWatch] resolved: 1" in text
    assert "lodash@4.17.20 — upgraded to 4.18.0: CVE-1" in text


def test_reappearing_after_resolved_is_announced_again(osv: FakeOsv, h: Harness) -> None:
    osv.add(LODASH, record("GHSA-1", LODASH))
    h.run(watchlist(LODASH))
    saved = dict(osv.matches)
    osv.matches.clear()
    h.run(watchlist(LODASH_NEW))
    osv.matches.update(saved)

    assert h.run(watchlist(LODASH)).new_findings == 1


def test_withdrawn_is_announced_but_a_data_change_is_not(osv: FakeOsv, h: Harness) -> None:
    osv.add(LODASH, record("GHSA-gone", LODASH))
    osv.add(LODASH, record("GHSA-edited", LODASH))
    h.run(watchlist(LODASH))
    osv.matches.clear()
    osv.records["GHSA-gone"]["withdrawn"] = "2026-02-01T00:00:00Z"

    report = h.run(watchlist(LODASH))

    assert report.resolved == 1
    message = json.dumps(h.payloads(h.default)[-1])
    assert "advisory withdrawn: GHSA-gone" in message and "GHSA-edited" not in message
    assert h.db.open_findings() == []


def test_outage_resolves_nothing(osv: FakeOsv, h: Harness) -> None:
    osv.add(LODASH, record("GHSA-1", LODASH))
    h.run(watchlist(LODASH))
    osv.down = True
    assert h.run(watchlist(LODASH_NEW)).resolved == 0
    assert len(h.db.open_findings()) == 1


def test_removed_package_closes_with_one_ops_line(osv: FakeOsv, h: Harness) -> None:
    osv.add(LOG4J, record("GHSA-1", LOG4J))
    h.run(watchlist(LODASH, LOG4J))

    h.run(watchlist(LODASH))
    h.run(watchlist(LODASH))

    lines = [c for c in contents(h) if "removed from watchlist" in c]
    assert lines == [
        "[VulnWatch] removed from watchlist: auction-api/log4j:log4j, closed 1 open findings"
    ]
    # Adding it back is a baseline again, not individual pings.
    report = h.run(watchlist(LODASH, LOG4J))
    assert report.new_findings == 0 and report.baselined_scopes == 1


def test_source_failure_pings_once_then_recovery(osv: FakeOsv, h: Harness) -> None:
    osv.down = True
    h.run(watchlist(LODASH))
    h.run(watchlist(LODASH))
    assert sum("source OSV failed" in c for c in contents(h)) == 1

    osv.down = False
    h.run(watchlist(LODASH))
    assert sum("source OSV recovered" in c for c in contents(h)) == 1


def test_late_alias_merges_records(osv: FakeOsv, h: Harness) -> None:
    h.run(watchlist(LODASH))
    osv.add(LODASH, record("GHSA-1", LODASH))
    osv.add(LODASH, record("PYSEC-1", LODASH))
    assert h.run(watchlist(LODASH)).new_findings == 2

    osv.records["PYSEC-1"]["aliases"] = ["GHSA-1"]
    h.db._conn.execute("DELETE FROM advisory_cache")
    report = h.run(watchlist(LODASH))

    assert report.new_findings == 0 and report.resolved == 0
    assert len(h.db.open_findings()) == 1


def test_heartbeat(osv: FakeOsv, h: Harness) -> None:
    h.run(watchlist(LODASH))
    osv.add(LODASH, record("GHSA-1", LODASH))
    h.run(watchlist(LODASH))

    queue_heartbeat(h.db, ["OSV", "KEV", "EPSS"], timedelta(hours=1))
    message = h.db.pending_notifications()[-1].payload["content"]

    assert message == "[VulnWatch] daily OK | 1 new | sources: OSV ok, KEV ok, EPSS ok"


def test_kev_and_epss_raise_to_critical(osv: FakeOsv, h: Harness) -> None:
    h.run(watchlist(LODASH))
    osv.add(LODASH, record("GHSA-k", LODASH, vector=None, aliases=("CVE-2026-1",)))
    osv.add(LODASH, record("GHSA-e", LODASH, aliases=("CVE-2026-2",)))
    osv.kev = {"CVE-2026-1"}
    osv.epss = {"CVE-2026-2": 0.5}

    h.run(watchlist(LODASH))

    titles = [e["title"] for e in h.payloads(h.default)[-1]["embeds"]]
    assert len(titles) == 2
    assert all(t.startswith("[CRITICAL][CONFIRMED]") for t in titles)


def test_update_when_entering_kev_even_if_already_critical(osv: FakeOsv, h: Harness) -> None:
    osv.add(LODASH, record("GHSA-a", LODASH, vector=CRITICAL_VECTOR, aliases=("CVE-2026-1",)))
    osv.add(LODASH, record("GHSA-b", LODASH, aliases=("CVE-2026-2",)))
    h.run(watchlist(LODASH))

    osv.kev = {"CVE-2026-1"}
    osv.epss = {"CVE-2026-2": 0.9}
    assert h.run(watchlist(LODASH)).updated == 2
    assert "[CRITICAL][UPDATE] CVE-2026-1" in h.text(h.default)
    assert "[CRITICAL][UPDATE] CVE-2026-2" in h.text(h.default)

    osv.epss = {"CVE-2026-2": 0.01}  # a drop is never announced
    assert h.run(watchlist(LODASH)).updated == 0


def test_kev_outage_pings_and_keeps_scanning(osv: FakeOsv, h: Harness) -> None:
    osv.kev_route.mock(return_value=httpx.Response(503))
    report = h.run(watchlist(LODASH))
    assert report.error is None and report.baselined_scopes == 1
    assert any("source KEV failed" in c for c in contents(h))


def test_routing_and_level_filter(osv: FakeOsv, h: Harness) -> None:
    h.notify = NotifySettings(levels=("CRITICAL", "HIGH"), routing={"CRITICAL": "critical"})
    h.run(watchlist(LODASH))
    osv.add(LODASH, record("GHSA-crit", LODASH, vector=CRITICAL_VECTOR))
    osv.add(LODASH, record("GHSA-medium", LODASH))
    h.run(watchlist(LODASH))

    assert "GHSA-crit" in h.text(h.critical)
    assert "GHSA-medium" not in h.text(h.default) + h.text(h.critical)


def project(name: str, package: PackageRef, channel: str | None = None) -> Project:
    return Project(name=name, packages=[package], channel=channel)


def test_projects_use_the_webhook_they_chose(osv: FakeOsv, h: Harness) -> None:
    team = "https://discord.com/api/webhooks/9/team-token"
    h.secrets = Secrets(webhooks={**h.secrets.webhooks, "team-a": team})
    team_route = h.router.post(url__startswith=team).mock(
        return_value=httpx.Response(200, json={"id": "1"})
    )
    watched = Watchlist(projects=[project("alpha", LODASH, "team-a"), project("beta", LODASH)])
    h.run(watched)
    assert "alpha" in h.text(team_route) and "beta" not in h.text(team_route)
    assert "beta" in h.text(h.default) and "alpha" not in h.text(h.default)

    h.notify = NotifySettings()  # CRITICAL is also routed to its own channel
    osv.add(LODASH, record("GHSA-med", LODASH))
    osv.add(LODASH, record("GHSA-crit", LODASH, vector=CRITICAL_VECTOR))
    h.run(watched)

    assert "GHSA-crit" in h.text(team_route) and "GHSA-med" in h.text(team_route)
    assert "GHSA-med" in h.text(h.default) and "GHSA-med" not in h.text(h.critical)
    both = json.dumps(h.payloads(h.critical)[-1])
    assert "GHSA-crit" in both and "alpha, beta" in both
    assert all(h.alerted())
