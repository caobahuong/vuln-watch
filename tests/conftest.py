from collections.abc import Iterator
from pathlib import Path
from typing import Any

import httpx
import pytest
import respx

from vulnwatch.config import Secrets
from vulnwatch.models import PackageRef, Project, Watchlist
from vulnwatch.store import Database

DEFAULT_HOOK = "https://discord.com/api/webhooks/1/default-token"
CRITICAL_HOOK = "https://discord.com/api/webhooks/2/critical-token"
OSV = "https://api.osv.dev/v1"

CRITICAL_VECTOR = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"  # 9.8
MEDIUM_VECTOR = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N"  # 6.5

LODASH = PackageRef(ecosystem="npm", name="lodash", version="4.17.20")
LOG4J = PackageRef(ecosystem="Maven", name="log4j:log4j", version="1.2.17")


def watchlist(*packages: PackageRef, project: str = "auction-api") -> Watchlist:
    return Watchlist(projects=[Project(name=project, packages=list(packages))])


def record(
    advisory_id: str,
    package: PackageRef,
    *,
    vector: str | None = MEDIUM_VECTOR,
    aliases: tuple[str, ...] = (),
    fixed: str | None = "9.9.9",
) -> dict[str, Any]:
    events = [{"introduced": "0"}] + ([{"fixed": fixed}] if fixed else [])
    return {
        "id": advisory_id,
        "summary": f"summary of {advisory_id}",
        "aliases": list(aliases),
        "severity": [{"type": "CVSS_V3", "score": vector}] if vector else [],
        "affected": [
            {
                "package": {"ecosystem": package.ecosystem, "name": package.name},
                "ranges": [{"type": "ECOSYSTEM", "events": events}],
            }
        ],
        "references": [{"url": "https://example.test/advisory"}],
    }


class FakeOsv:
    """Serves querybatch and vulns/{id} from an in-memory table."""

    def __init__(self, router: respx.Router) -> None:
        self.records: dict[str, dict[str, Any]] = {}
        self.matches: dict[str, list[str]] = {}
        self.down = False
        self.kev: set[str] = set()
        self.epss: dict[str, float] = {}
        self.kev_route = router.get(url__startswith="https://www.cisa.gov/").mock(
            side_effect=self._kev
        )
        router.get(url__startswith="https://api.first.org/").mock(side_effect=self._epss)
        self.batch = router.post(f"{OSV}/querybatch").mock(side_effect=self._batch)
        self.detail = router.get(url__startswith=f"{OSV}/vulns/").mock(side_effect=self._detail)

    def _kev(self, request: httpx.Request) -> httpx.Response:
        listed = [{"cveID": cve} for cve in self.kev | {"CVE-1999-0001"}]
        return httpx.Response(200, json={"vulnerabilities": listed})

    def _epss(self, request: httpx.Request) -> httpx.Response:
        wanted = request.url.params["cve"].split(",")
        data = [{"cve": c, "epss": str(self.epss[c])} for c in wanted if c in self.epss]
        return httpx.Response(200, json={"status": "OK", "data": data})

    def add(self, package: PackageRef, advisory: dict[str, Any]) -> None:
        self.records[advisory["id"]] = advisory
        self.matches.setdefault(package.name, []).append(advisory["id"])

    def _batch(self, request: httpx.Request) -> httpx.Response:
        if self.down:
            return httpx.Response(503, text="unavailable")
        queries = __import__("json").loads(request.content)["queries"]
        results = [
            {
                "vulns": [
                    {"id": i, "modified": "2026-01-01T00:00:00Z"}
                    for i in self.matches.get(q["package"]["name"], [])
                ]
            }
            for q in queries
        ]
        return httpx.Response(200, json={"results": results})

    def _detail(self, request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json=self.records[request.url.path.rsplit("/", 1)[1]])


@pytest.fixture
def router() -> Iterator[respx.Router]:
    with respx.mock(assert_all_called=False) as mock:
        yield mock


@pytest.fixture
def osv(router: respx.Router) -> FakeOsv:
    return FakeOsv(router)


@pytest.fixture
def db(tmp_path: Path) -> Iterator[Database]:
    database = Database(tmp_path / "test.db")
    database.migrate()
    yield database
    database.close()


@pytest.fixture
def client() -> Iterator[httpx.Client]:
    with httpx.Client(timeout=5) as http:
        yield http


@pytest.fixture
def secrets() -> Secrets:
    return Secrets(webhooks={"default": DEFAULT_HOOK, "critical": CRITICAL_HOOK})
