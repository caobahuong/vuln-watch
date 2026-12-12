"""The contract every vulnerability source implements."""

from collections.abc import Sequence
from typing import Protocol

from vulnwatch.models import Finding, PackageRef, Product, StrictModel, Tier


class SourceError(Exception):
    """The source could not give a complete answer. Never treat this as "no findings"."""


class FetchRequest(StrictModel):
    packages: tuple[PackageRef, ...] = ()
    products: tuple[Product, ...] = ()
    cursor: str | None = None


class FetchResult(StrictModel):
    findings: tuple[Finding, ...] = ()
    # The core persists this only after the findings have been stored.
    next_cursor: str | None = None


class VulnerabilitySource(Protocol):
    name: str
    tier: Tier

    def fetch(self, request: FetchRequest) -> FetchResult:
        """Return every finding, or raise SourceError."""
        ...

    def withdrawn(self, advisory_ids: Sequence[str]) -> set[str]:
        """The subset of these advisories that has been withdrawn, or raise SourceError."""
        ...


class Enrichment(StrictModel):
    in_kev: bool = False
    epss: float | None = None


class Enricher(Protocol):
    name: str

    def enrich(self, cve_ids: set[str]) -> dict[str, Enrichment]:
        """Extra facts per CVE, or raise SourceError."""
        ...


class AdvisoryCache(Protocol):
    def get_advisory(self, source: str, advisory_id: str, modified: str) -> str | None: ...

    def put_advisory(self, source: str, advisory_id: str, modified: str, raw: str) -> None: ...


class MemoryCache:
    def __init__(self) -> None:
        self._items: dict[tuple[str, str], tuple[str, str]] = {}

    def get_advisory(self, source: str, advisory_id: str, modified: str) -> str | None:
        item = self._items.get((source, advisory_id))
        return item[1] if item and item[0] == modified else None

    def put_advisory(self, source: str, advisory_id: str, modified: str, raw: str) -> None:
        self._items[(source, advisory_id)] = (modified, raw)
