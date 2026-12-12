"""The CONFIRMED pipeline: fetch, store, decide what changed, queue the messages."""

import hashlib
import json
import logging
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime

from vulnwatch.config.settings import NotifySettings
from vulnwatch.matching.health import queue_ops, source_failed, source_ok
from vulnwatch.matching.severity import cvss_score, severity_of
from vulnwatch.models import Finding, PackageRef, Severity, Watchlist, scope_key
from vulnwatch.notify.messages import (
    Message,
    Resolution,
    alert_messages,
    baseline_critical_messages,
    baseline_messages,
    resolved_messages,
    update_messages,
)
from vulnwatch.sources import (
    Enricher,
    Enrichment,
    FetchRequest,
    SourceError,
    VulnerabilitySource,
)
from vulnwatch.store import Database, FindingRow, OpenFinding

log = logging.getLogger(__name__)

# (project, package ref) currently in the watchlist, keyed by scope_key().
Scopes = dict[str, tuple[str, PackageRef]]


@dataclass(frozen=True)
class RunOptions:
    separate_critical_channel: bool = False
    notify: NotifySettings = field(default_factory=NotifySettings)
    epss_threshold: float = 0.5
    # Channel name -> destination, so two names for one webhook do not send twice.
    url_of: Callable[[str], str] = str


@dataclass(frozen=True)
class RunReport:
    new_findings: int = 0
    baselined_scopes: int = 0
    updated: int = 0
    resolved: int = 0
    error: str | None = None


def run_confirmed(
    db: Database,
    source: VulnerabilitySource,
    watchlist: Watchlist,
    options: RunOptions,
    enrichers: Sequence[Enricher] = (),
) -> RunReport:
    scopes: Scopes = {
        scope_key(project.name, package): (project.name, package)
        for project in watchlist.projects
        for package in project.packages
    }
    own = {p.name: p.channel for p in watchlist.projects if p.channel}
    with db.transaction():
        _close_removed(db, scopes)

    try:
        result = source.fetch(FetchRequest(packages=tuple(watchlist.unique_packages())))
    except SourceError as exc:
        # Nothing is stored, baselined or resolved: an outage is not "no vulnerabilities".
        with db.transaction():
            return RunReport(error=source_failed(db, source.name, str(exc)))

    # All network calls happen before the write transaction.
    open_before = db.open_findings()
    gone = _missing(open_before, result.findings, scopes)
    gone, withdrawn = _explain_missing(source, gone, scopes, result.findings)
    cves = {i for f in result.findings for i in f.all_ids} | {i for o in open_before for i in o.ids}
    facts, failures, succeeded = _enrich(enrichers, {i for i in cves if i.startswith("CVE-")})

    with db.transaction():
        before = {o.row.id: (o.row.severity, o.row.in_kev) for o in open_before}
        new_ids = _store_findings(db, result.findings, watchlist)
        _apply_enrichment(db, facts, options.epss_threshold)

        fresh = set(scopes) - db.baselined_scopes()
        rows = db.finding_rows(new_ids)
        baseline_rows = [r for r in rows if scope_key(r.project, r.package) in fresh]
        alert_rows = [r for r in rows if scope_key(r.project, r.package) not in fresh]
        if fresh:
            _queue_baseline(db, baseline_rows, [scopes[key] for key in sorted(fresh)], options, own)
            db.mark_baselined(sorted(fresh))
        _queue_by_channel(db, "new", alert_rows, options, own, alert_messages)
        updated = _queue_updates(db, before, set(new_ids), options, own)
        resolved = _close_gone(db, gone, scopes, withdrawn, options, own)

        source_ok(db, source.name)
        for name, error in failures.items():
            source_failed(db, name, error)
        for name in succeeded:
            source_ok(db, name)

    log.info(
        "%s: %d findings, %d new, %d updated, %d resolved, %d package(s) baselined",
        source.name,
        len(result.findings),
        len(alert_rows),
        updated,
        resolved,
        len(fresh),
    )
    return RunReport(
        new_findings=len(alert_rows),
        baselined_scopes=len(fresh),
        updated=updated,
        resolved=resolved,
    )


def _close_removed(db: Database, scopes: Scopes) -> None:
    """Close what is no longer watched, and tell OPS in case it was deleted by mistake."""
    open_by_scope: dict[str, list[OpenFinding]] = {}
    for finding in db.open_findings():
        key = scope_key(finding.row.project, finding.row.package)
        open_by_scope.setdefault(key, []).append(finding)

    lines: list[str] = []
    for key in sorted((db.baselined_scopes() | set(open_by_scope)) - set(scopes)):
        found = open_by_scope.get(key, [])
        for finding in found:
            db.close_finding(finding.row.id, "removed", notified=False)
        db.forget_baseline(key)
        project, _ecosystem, package = json.loads(key)
        lines.append(
            f"[VulnWatch] removed from watchlist: {project}/{package}, "
            f"closed {len(found)} open findings"
        )

    # Grouped so that removing a whole project does not become hundreds of messages.
    chunks: list[list[str]] = []
    for line in lines:
        if not chunks or len("\n".join([*chunks[-1], line])) > 1900:
            chunks.append([])
        chunks[-1].append(line)
    stamp = datetime.now(UTC).isoformat()
    for index, chunk in enumerate(chunks):
        queue_ops(db, f"removed:{stamp}:{index}", "\n".join(chunk))


def _missing(
    open_findings: Sequence[OpenFinding], reported: Sequence[Finding], scopes: Scopes
) -> list[OpenFinding]:
    """Open findings the source no longer reports for the watched version."""
    ids_by_package: dict[PackageRef, set[str]] = {}
    for finding in reported:
        if not finding.withdrawn:
            ids_by_package.setdefault(finding.package, set()).update(finding.all_ids)
    missing: list[OpenFinding] = []
    for candidate in open_findings:
        scope = scopes.get(scope_key(candidate.row.project, candidate.row.package))
        if scope and not candidate.ids & ids_by_package.get(scope[1], set()):
            missing.append(candidate)
    return missing


def _current_version(finding: OpenFinding, scopes: Scopes) -> str:
    return scopes[scope_key(finding.row.project, finding.row.package)][1].version


def _advisories_of(finding: OpenFinding) -> list[str]:
    return list(finding.advisory_ids) or [i for i in finding.ids if not i.startswith("CVE-")]


def _explain_missing(
    source: VulnerabilitySource,
    gone: list[OpenFinding],
    scopes: Scopes,
    reported: Sequence[Finding],
) -> tuple[list[OpenFinding], set[str]]:
    """A finding that vanished for the same version needs a reason. Unknown ones stay open."""
    known = {f.advisory_id for f in reported if f.withdrawn}
    same = [g for g in gone if _current_version(g, scopes) == g.row.package.version]
    wanted = sorted({i for g in same for i in _advisories_of(g)} - known)
    if not wanted:
        return gone, known
    try:
        return gone, known | source.withdrawn(wanted)
    except SourceError as exc:
        log.warning("cannot check withdrawn advisories, keeping them open: %s", exc)
        return [g for g in gone if g not in same], known


def _enrich(
    enrichers: Sequence[Enricher], cves: set[str]
) -> tuple[dict[str, Enrichment], dict[str, str], list[str]]:
    facts: dict[str, Enrichment] = {}
    failures: dict[str, str] = {}
    succeeded: list[str] = []
    for enricher in enrichers:
        try:
            found = enricher.enrich(cves)
        except SourceError as exc:
            failures[enricher.name] = str(exc)
            continue
        succeeded.append(enricher.name)
        for cve, extra in found.items():
            old = facts.get(cve, Enrichment())
            facts[cve] = Enrichment(
                in_kev=old.in_kev or extra.in_kev,
                epss=extra.epss if extra.epss is not None else old.epss,
            )
    return facts, failures, succeeded


def _apply_enrichment(db: Database, facts: dict[str, Enrichment], threshold: float) -> None:
    for vuln_id in sorted({o.row.vuln_id for o in db.open_findings()}):
        found = [facts[i] for i in db.aliases(vuln_id) if i in facts]
        if not found:
            continue
        in_kev = any(f.in_kev for f in found)
        epss = max((f.epss for f in found if f.epss is not None), default=None)
        critical = in_kev or (epss is not None and epss >= threshold)
        db.set_enrichment(vuln_id, in_kev, epss, critical)


def _store_findings(db: Database, findings: Sequence[Finding], watchlist: Watchlist) -> list[int]:
    users: dict[PackageRef, list[str]] = {}
    for project in watchlist.projects:
        for package in project.packages:
            users.setdefault(package, []).append(project.name)

    new_ids: list[int] = []
    for finding in findings:
        if finding.withdrawn:
            continue
        vuln_id = db.upsert_vulnerability(
            finding.all_ids, finding.summary, severity_of(finding), cvss_score(finding)
        )
        for project_name in users.get(finding.package, []):
            finding_id, announce = db.upsert_finding(
                vuln_id,
                project_name,
                finding.package,
                finding.fixed_versions,
                finding.advisory_id,
            )
            if announce:
                new_ids.append(finding_id)
    return new_ids


def _digest(parts: Sequence[object]) -> str:
    # The time makes every decision unique; the decision itself is only taken once.
    stamped = [datetime.now(UTC).isoformat(), *parts]
    return hashlib.sha256(repr(stamped).encode()).hexdigest()[:24]


def _queue(db: Database, kind: str, channel: str, key: str, messages: Sequence[Message]) -> None:
    for index, message in enumerate(messages):
        db.enqueue(
            f"{kind}:{channel}:{key}:{index}",
            kind,
            "CONFIRMED",
            channel,
            message.payload,
            message.finding_ids,
        )


def _queue_baseline(
    db: Database,
    rows: Sequence[FindingRow],
    scopes: Sequence[tuple[str, PackageRef]],
    options: RunOptions,
    own: dict[str, str],
) -> None:
    """One summary per receiving channel, plus the CRITICAL ones in their own channel."""
    key = _digest([(project, package.name) for project, package in scopes])
    channels: dict[str, list[tuple[str, str]]] = {}
    for project, package in scopes:
        channels.setdefault(own.get(project, "default"), []).append((project, package.label))
    for channel, labels in channels.items():
        mine = [r for r in rows if own.get(r.project, "default") == channel]
        _queue(db, "baseline", channel, key, baseline_messages(mine, labels))
    if options.separate_critical_channel:
        critical = options.url_of("critical")
        others = [r for r in rows if options.url_of(own.get(r.project, "default")) != critical]
        _queue(db, "baseline", "critical", key, baseline_critical_messages(others))


def _targets(row: FindingRow, options: RunOptions, own: dict[str, str]) -> list[str]:
    """A project's own channel replaces severity routing, but CRITICAL still gets both."""
    routed = options.notify.channel_for(row.severity)
    mine = own.get(row.project)
    if mine is None:
        return [routed]
    elsewhere = {options.url_of("default"), options.url_of(mine)}
    if row.severity is Severity.CRITICAL and options.url_of(routed) not in elsewhere:
        return [mine, routed]
    return [mine]


def _queue_by_channel(
    db: Database,
    kind: str,
    rows: Sequence[FindingRow],
    options: RunOptions,
    own: dict[str, str],
    build: Callable[[Sequence[Sequence[FindingRow]]], list[Message]],
) -> None:
    """Group by (vulnerability, package version) within each receiving channel."""
    channels: dict[str, dict[tuple[int, str, str], list[FindingRow]]] = {}
    for row in rows:
        if not options.notify.wants(row.severity):
            continue
        key = (row.vuln_id, row.package.ecosystem, row.package.label)
        for channel in _targets(row, options, own):
            channels.setdefault(channel, {}).setdefault(key, []).append(row)
    for channel, groups in channels.items():
        ids = sorted(row.id for group in groups.values() for row in group)
        _queue(db, kind, channel, _digest(ids), build(list(groups.values())))


def _queue_updates(
    db: Database,
    before: dict[int, tuple[Severity, bool]],
    announced: set[int],
    options: RunOptions,
    own: dict[str, str],
) -> int:
    """Findings announced earlier that became CRITICAL or entered KEV."""
    changed = [
        row
        for row in db.finding_rows([i for i in before if i not in announced])
        if (row.severity is Severity.CRITICAL and before[row.id][0] is not Severity.CRITICAL)
        or (row.in_kev and not before[row.id][1])
    ]
    _queue_by_channel(db, "update", changed, options, own, update_messages)
    return len(changed)


def _close_gone(
    db: Database,
    gone: Sequence[OpenFinding],
    scopes: Scopes,
    withdrawn: set[str],
    options: RunOptions,
    own: dict[str, str],
) -> int:
    resolutions: dict[str, list[Resolution]] = {}
    count = 0
    still_open = {o.row.id for o in db.open_findings()}
    for finding in gone:
        row = finding.row
        if row.id not in still_open:
            continue
        current = _current_version(finding, scopes)
        if current != row.package.version:
            reason = f"upgraded to {current}"
        elif set(_advisories_of(finding)) <= withdrawn:
            reason = "advisory withdrawn"
        else:
            # The source changed its data; close quietly.
            log.info("%s no longer affects %s, closing", row.primary_id, row.package.label)
            db.close_finding(row.id, "resolved", notified=False)
            continue
        announce = options.notify.wants(row.severity)
        db.close_finding(row.id, "resolved", notified=announce)
        count += 1
        if announce:
            for channel in _targets(row, options, own):
                resolutions.setdefault(channel, []).append(Resolution(row, reason))
    for channel, items in resolutions.items():
        key = _digest(sorted(r.row.id for r in items))
        _queue(db, "resolved", channel, key, resolved_messages(items))
    return count
