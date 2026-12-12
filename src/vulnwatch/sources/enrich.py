"""CISA KEV and FIRST EPSS.

https://www.cisa.gov/known-exploited-vulnerabilities-catalog
https://api.first.org/epss/
"""

import time
from collections.abc import Callable

import httpx
from pydantic import BaseModel, Field, ValidationError

from vulnwatch.sources.base import Enrichment, SourceError
from vulnwatch.sources.http import request_with_retry

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
EPSS_URL = "https://api.first.org/data/v1/epss"
# Stays under the 2000 character limit of `cve` and the default page size of 100.
EPSS_BATCH = 100


class _KevEntry(BaseModel):
    cve_id: str = Field(alias="cveID")


class _KevFeed(BaseModel):
    vulnerabilities: list[_KevEntry] = Field(min_length=1)


class _EpssEntry(BaseModel):
    cve: str
    epss: float


class _EpssResponse(BaseModel):
    data: list[_EpssEntry]


class _HttpEnricher:
    def __init__(
        self,
        client: httpx.Client,
        *,
        retries: int = 3,
        sleep: Callable[[float], None] = time.sleep,
    ) -> None:
        self._client = client
        self._retries = retries
        self._sleep = sleep

    def _get(self, url: str, params: dict[str, str] | None = None) -> bytes:
        return request_with_retry(
            self._client,
            "GET",
            url,
            params=params,
            retries=self._retries,
            sleep=self._sleep,
        ).content


class KevEnricher(_HttpEnricher):
    name = "KEV"

    def enrich(self, cve_ids: set[str]) -> dict[str, Enrichment]:
        try:
            feed = _KevFeed.model_validate_json(self._get(KEV_URL))
        except ValidationError as exc:
            raise SourceError(f"unexpected KEV feed: {exc}") from exc
        listed = {entry.cve_id for entry in feed.vulnerabilities}
        return {cve: Enrichment(in_kev=True) for cve in cve_ids & listed}


class EpssEnricher(_HttpEnricher):
    name = "EPSS"

    def enrich(self, cve_ids: set[str]) -> dict[str, Enrichment]:
        found: dict[str, Enrichment] = {}
        ordered = sorted(cve_ids)
        for start in range(0, len(ordered), EPSS_BATCH):
            batch = ",".join(ordered[start : start + EPSS_BATCH])
            try:
                parsed = _EpssResponse.model_validate_json(self._get(EPSS_URL, {"cve": batch}))
            except ValidationError as exc:
                raise SourceError(f"unexpected EPSS response: {exc}") from exc
            found.update({entry.cve: Enrichment(epss=entry.epss) for entry in parsed.data})
        return found
