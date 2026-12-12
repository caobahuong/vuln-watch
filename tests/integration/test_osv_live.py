"""Real call to OSV. Run with: uv run pytest -m integration"""

import httpx
import pytest

from vulnwatch.matching.severity import severity_of
from vulnwatch.models import PackageRef, Severity
from vulnwatch.sources import FetchRequest, MemoryCache, OsvSource


@pytest.mark.integration
def test_log4j_1_2_17_is_reported_by_osv() -> None:
    package = PackageRef(ecosystem="Maven", name="log4j:log4j", version="1.2.17")
    with httpx.Client(timeout=60) as client:
        findings = (
            OsvSource(client, MemoryCache()).fetch(FetchRequest(packages=(package,))).findings
        )

    by_id = {identifier: f for f in findings for identifier in f.all_ids}
    assert "CVE-2019-17571" in by_id
    assert severity_of(by_id["CVE-2019-17571"]) is Severity.CRITICAL
