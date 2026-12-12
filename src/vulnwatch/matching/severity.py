"""Turn CVSS vectors (or an advisory's own label) into a severity level."""

import logging

from cvss import CVSS2, CVSS3, CVSS4
from cvss.exceptions import CVSSError

from vulnwatch.models import Finding, Severity

log = logging.getLogger(__name__)

_PARSERS = {"CVSS_V2": CVSS2, "CVSS_V3": CVSS3, "CVSS_V4": CVSS4}
_LABELS = {
    "LOW": Severity.LOW,
    "MODERATE": Severity.MEDIUM,
    "MEDIUM": Severity.MEDIUM,
    "HIGH": Severity.HIGH,
    "CRITICAL": Severity.CRITICAL,
}


def cvss_score(finding: Finding) -> float | None:
    """Highest base score among the finding's ratings."""
    scores: list[float] = []
    for rating in finding.cvss:
        parser = _PARSERS.get(rating.type)
        if parser is None:
            continue
        try:
            scores.append(float(parser(rating.vector).base_score))
        except CVSSError as exc:
            log.warning("%s: bad CVSS vector: %s", finding.advisory_id, exc)
    return max(scores, default=None)


def level_from_score(score: float) -> Severity:
    if score >= 9.0:
        return Severity.CRITICAL
    if score >= 7.0:
        return Severity.HIGH
    if score >= 4.0:
        return Severity.MEDIUM
    return Severity.LOW


def severity_of(finding: Finding) -> Severity:
    score = cvss_score(finding)
    if score is not None:
        return level_from_score(score)
    return _LABELS.get((finding.severity_label or "").upper(), Severity.UNKNOWN)
