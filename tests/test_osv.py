import json
from typing import Any

import httpx
import pytest
import respx

from conftest import LODASH, LOG4J, OSV, FakeOsv, record
from vulnwatch.matching.severity import severity_of
from vulnwatch.models import PackageRef, Severity
from vulnwatch.sources import FetchRequest, MemoryCache, OsvSource, SourceError
from vulnwatch.sources import osv as osv_module


def make_source(client: httpx.Client, cache: MemoryCache | None = None) -> OsvSource:
    return OsvSource(client, cache or MemoryCache(), retries=2, sleep=lambda _: None)


def vuln(advisory_id: str) -> dict[str, str]:
    return {"id": advisory_id, "modified": "2026-01-01T00:00:00Z"}


def test_querybatch_follows_page_tokens(router: respx.Router, client: httpx.Client) -> None:
    sent: list[list[dict[str, Any]]] = []

    def batch(request: httpx.Request) -> httpx.Response:
        queries = json.loads(request.content)["queries"]
        sent.append(queries)
        if len(sent) == 1:
            results = [
                {"vulns": [vuln("A")], "next_page_token": "page2"},
                {"vulns": [vuln("B")]},
            ]
        else:
            results = [{"vulns": [vuln("C")]}]
        return httpx.Response(200, json={"results": results})

    router.post(f"{OSV}/querybatch").mock(side_effect=batch)
    for advisory_id, package in (("A", LODASH), ("B", LOG4J), ("C", LODASH)):
        router.get(f"{OSV}/vulns/{advisory_id}").respond(json=record(advisory_id, package))

    result = make_source(client).fetch(FetchRequest(packages=(LODASH, LOG4J)))

    assert [(f.advisory_id, f.package.name) for f in result.findings] == [
        ("A", "lodash"),
        ("C", "lodash"),
        ("B", "log4j:log4j"),
    ]
    assert [q["package"]["name"] for q in sent[1]] == ["lodash"]
    assert sent[1][0]["page_token"] == "page2"
    assert sent[1][0]["version"] == "4.17.20"


def test_queries_are_split_into_batches(
    osv: FakeOsv, client: httpx.Client, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(osv_module, "MAX_BATCH", 2)
    packages = tuple(PackageRef(ecosystem="npm", name=f"p{i}", version="1.0.0") for i in range(5))
    make_source(client).fetch(FetchRequest(packages=packages))
    sizes = [len(json.loads(call.request.content)["queries"]) for call in osv.batch.calls]
    assert sizes == [2, 2, 1]


def test_details_are_cached_until_modified(osv: FakeOsv, client: httpx.Client) -> None:
    osv.add(LODASH, record("GHSA-1", LODASH))
    source = make_source(client)
    source.fetch(FetchRequest(packages=(LODASH,)))
    source.fetch(FetchRequest(packages=(LODASH,)))
    assert osv.detail.call_count == 1


@pytest.mark.parametrize(
    "response",
    [
        httpx.Response(503),
        httpx.Response(400, json={"message": "too many queries"}),
        httpx.Response(200, text="<html>"),
        httpx.Response(200, json={"results": []}),
    ],
)
def test_broken_source_raises_instead_of_returning_nothing(
    router: respx.Router, client: httpx.Client, response: httpx.Response
) -> None:
    router.post(f"{OSV}/querybatch").mock(return_value=response)
    with pytest.raises(SourceError):
        make_source(client).fetch(FetchRequest(packages=(LODASH,)))


def test_timeout_is_retried_then_raised(router: respx.Router, client: httpx.Client) -> None:
    route = router.post(f"{OSV}/querybatch").mock(side_effect=httpx.ReadTimeout("slow"))
    with pytest.raises(SourceError, match="3 attempts"):
        make_source(client).fetch(FetchRequest(packages=(LODASH,)))
    assert route.call_count == 3


def test_record_parsing(osv: FakeOsv, client: httpx.Client) -> None:
    no_fix = record("GHSA-x", LOG4J, vector=None, aliases=("CVE-1",), fixed=None)
    no_fix["database_specific"] = {"severity": "MODERATE"}
    osv.add(LOG4J, no_fix)
    osv.add(LOG4J, record("OTHER-1", LOG4J, vector=None, fixed=None))

    first, second = make_source(client).fetch(FetchRequest(packages=(LOG4J,))).findings

    assert first.fixed_versions == ()
    assert first.all_ids == {"GHSA-x", "CVE-1"}
    assert severity_of(first) is Severity.MEDIUM
    assert severity_of(second) is Severity.UNKNOWN
