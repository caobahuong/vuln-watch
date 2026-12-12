"""OSV.dev adapter: querybatch for IDs, then /v1/vulns/{id} for details.

https://google.github.io/osv.dev/post-v1-querybatch/
"""

import re
import time
from collections.abc import Callable, Sequence
from typing import Any

import httpx
from pydantic import BaseModel, ValidationError

from vulnwatch.models import CvssRating, Finding, PackageRef, Tier, osv_family
from vulnwatch.sources.base import AdvisoryCache, FetchRequest, FetchResult, SourceError
from vulnwatch.sources.http import request_with_retry

BASE_URL = "https://api.osv.dev"
MAX_BATCH = 1000  # the API answers 400 "too many queries" above this
MAX_PAGES = 100  # guard against a server that never stops paginating


class _VulnId(BaseModel):
    id: str
    modified: str


class _Result(BaseModel):
    vulns: list[_VulnId] = []
    next_page_token: str | None = None


class _BatchResponse(BaseModel):
    results: list[_Result]


class _Severity(BaseModel):
    type: str
    score: str


class _Package(BaseModel):
    ecosystem: str
    name: str


class _Range(BaseModel):
    type: str
    events: list[dict[str, str]] = []


class _Affected(BaseModel):
    package: _Package | None = None
    severity: list[_Severity] = []
    ranges: list[_Range] = []
    ecosystem_specific: dict[str, Any] = {}


class _Reference(BaseModel):
    url: str


class _Record(BaseModel):
    id: str
    summary: str = ""
    details: str = ""
    aliases: list[str] = []
    # Distribution records name the CVE here and leave `aliases` empty.
    upstream: list[str] = []
    withdrawn: str | None = None
    severity: list[_Severity] = []
    affected: list[_Affected] = []
    references: list[_Reference] = []
    database_specific: dict[str, Any] = {}


class OsvSource:
    name = "OSV"
    tier = Tier.CONFIRMED

    def __init__(
        self,
        client: httpx.Client,
        cache: AdvisoryCache,
        *,
        retries: int = 3,
        sleep: Callable[[float], None] = time.sleep,
    ) -> None:
        self._client = client
        self._cache = cache
        self._retries = retries
        self._sleep = sleep

    def fetch(self, request: FetchRequest) -> FetchResult:
        matches = self._query_ids(request.packages)
        records: dict[str, _Record] = {}
        findings: list[Finding] = []
        for package, ids in matches.items():
            for advisory_id, modified in ids.items():
                if advisory_id not in records:
                    records[advisory_id] = self._load_record(advisory_id, modified)
                if not _distro_says_unimportant(records[advisory_id], package):
                    findings.append(_to_finding(records[advisory_id], package))
        return FetchResult(findings=tuple(findings))

    def withdrawn(self, advisory_ids: Sequence[str]) -> set[str]:
        """Which of these records OSV has since withdrawn. Querybatch just omits them."""
        found: set[str] = set()
        for advisory_id in advisory_ids:
            response = request_with_retry(
                self._client,
                "GET",
                f"{BASE_URL}/v1/vulns/{advisory_id}",
                retries=self._retries,
                allow_404=True,
                sleep=self._sleep,
            )
            if response.status_code == 404:
                continue
            try:
                record = _Record.model_validate_json(response.content)
            except ValidationError as exc:
                raise SourceError(f"unexpected record for {advisory_id}: {exc}") from exc
            if record.withdrawn:
                found.add(advisory_id)
        return found

    def _query_ids(self, packages: Sequence[PackageRef]) -> dict[PackageRef, dict[str, str]]:
        found: dict[PackageRef, dict[str, str]] = {package: {} for package in packages}
        pending: list[tuple[PackageRef, str | None]] = [(package, None) for package in found]
        for _ in range(MAX_PAGES):
            if not pending:
                return found
            following: list[tuple[PackageRef, str | None]] = []
            for start in range(0, len(pending), MAX_BATCH):
                chunk = pending[start : start + MAX_BATCH]
                results = self._query_batch(chunk)
                for (package, _token), result in zip(chunk, results, strict=True):
                    found[package].update({v.id: v.modified for v in result.vulns})
                    if result.next_page_token:
                        following.append((package, result.next_page_token))
            pending = following
        raise SourceError(f"OSV pagination did not finish after {MAX_PAGES} pages")

    def _query_batch(self, chunk: list[tuple[PackageRef, str | None]]) -> list[_Result]:
        queries: list[dict[str, Any]] = []
        for package, token in chunk:
            query: dict[str, Any] = {
                "package": {"ecosystem": package.ecosystem, "name": package.name},
                "version": package.version,
            }
            if token:
                query["page_token"] = token
            queries.append(query)
        response = self._request("POST", f"{BASE_URL}/v1/querybatch", json={"queries": queries})
        try:
            parsed = _BatchResponse.model_validate_json(response.content)
        except ValidationError as exc:
            raise SourceError(f"unexpected querybatch response: {exc}") from exc
        if len(parsed.results) != len(queries):
            raise SourceError(
                f"querybatch returned {len(parsed.results)} results for {len(queries)} queries"
            )
        return parsed.results

    def _load_record(self, advisory_id: str, modified: str) -> _Record:
        # Keyed by the querybatch timestamp: the detail endpoint formats it with more digits.
        raw = self._cache.get_advisory(self.name, advisory_id, modified)
        fresh = raw is None
        if raw is None:
            raw = self._request("GET", f"{BASE_URL}/v1/vulns/{advisory_id}").text
        try:
            record = _Record.model_validate_json(raw)
        except ValidationError as exc:
            raise SourceError(f"unexpected record for {advisory_id}: {exc}") from exc
        if fresh:
            self._cache.put_advisory(self.name, advisory_id, modified, raw)
        return record

    def _request(self, method: str, url: str, json: Any = None) -> httpx.Response:
        return request_with_retry(
            self._client, method, url, retries=self._retries, json=json, sleep=self._sleep
        )


def _same_package(affected: _Package, package: PackageRef) -> bool:
    if osv_family(affected.ecosystem) != osv_family(package.ecosystem):
        return False
    if package.ecosystem == "PyPI":
        return _pypi_name(affected.name) == _pypi_name(package.name)
    return affected.name == package.name


def _distro_says_unimportant(record: _Record, package: PackageRef) -> bool:
    """Debian marks issues it will never fix or that do not matter as "unimportant"."""
    mine = [a for a in record.affected if a.package and _same_package(a.package, package)]
    return bool(mine) and all(a.ecosystem_specific.get("urgency") == "unimportant" for a in mine)


def _pypi_name(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def _to_finding(record: _Record, package: PackageRef) -> Finding:
    matching = [a for a in record.affected if a.package and _same_package(a.package, package)]
    severities = [s for a in matching for s in a.severity] or record.severity
    fixed = dict.fromkeys(
        event["fixed"]
        for affected in matching
        for version_range in affected.ranges
        if version_range.type != "GIT"
        for event in version_range.events
        if "fixed" in event
    )
    label = record.database_specific.get("severity")
    return Finding(
        source=OsvSource.name,
        advisory_id=record.id,
        aliases=frozenset([*record.aliases, *record.upstream]),
        package=package,
        summary=record.summary or record.details[:300],
        cvss=tuple(CvssRating(type=s.type, vector=s.score) for s in severities),
        severity_label=label if isinstance(label, str) else None,
        fixed_versions=tuple(fixed),
        references=tuple(r.url for r in record.references),
        withdrawn=record.withdrawn is not None,
    )
