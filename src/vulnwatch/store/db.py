"""SQLite persistence. One Database object per thread."""

import json
import sqlite3
from collections.abc import Iterator, Sequence
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from vulnwatch.models import PackageRef, Severity

MIGRATIONS = Path(__file__).parent / "migrations"


def now() -> str:
    return datetime.now(UTC).isoformat()


@dataclass(frozen=True)
class FindingRow:
    id: int
    vuln_id: int
    primary_id: str
    summary: str
    severity: Severity
    project: str
    package: PackageRef
    fixed_versions: tuple[str, ...]
    in_kev: bool = False
    epss: float | None = None


@dataclass(frozen=True)
class OpenFinding:
    row: FindingRow
    ids: frozenset[str]  # every alias of the vulnerability
    advisory_ids: tuple[str, ...]  # the source records that reported it


@dataclass(frozen=True)
class SourceState:
    last_ok_at: str | None = None
    last_error: str | None = None
    failing_since: str | None = None
    last_notified_at: str | None = None


@dataclass(frozen=True)
class PendingNotification:
    id: int
    channel: str
    payload: dict[str, Any]


class Database:
    def __init__(self, path: Path | str) -> None:
        if str(path) != ":memory:":
            Path(path).parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(path, isolation_level=None, timeout=30)
        self._conn.row_factory = sqlite3.Row
        self._conn.execute("PRAGMA journal_mode=WAL")
        self._conn.execute("PRAGMA foreign_keys=ON")

    def close(self) -> None:
        self._conn.close()

    @contextmanager
    def transaction(self) -> Iterator[None]:
        self._conn.execute("BEGIN IMMEDIATE")
        try:
            yield
        except BaseException:
            self._conn.execute("ROLLBACK")
            raise
        self._conn.execute("COMMIT")

    # -- migrations -------------------------------------------------------

    def migrate(self) -> None:
        self._conn.execute(
            "CREATE TABLE IF NOT EXISTS schema_version "
            "(version INTEGER PRIMARY KEY, applied_at TEXT NOT NULL)"
        )
        current = self.schema_version()
        for script in sorted(MIGRATIONS.glob("*.sql")):
            version = int(script.name.split("_", 1)[0])
            if version <= current:
                continue
            # executescript() commits on its own, so the transaction lives in the script.
            try:
                self._conn.executescript(
                    f"BEGIN IMMEDIATE;\n{script.read_text(encoding='utf-8')}\n"
                    f"INSERT INTO schema_version VALUES ({version}, '{now()}');\nCOMMIT;"
                )
            except sqlite3.Error:
                if self._conn.in_transaction:
                    self._conn.execute("ROLLBACK")
                raise

    def schema_version(self) -> int:
        row = self._conn.execute("SELECT MAX(version) AS v FROM schema_version").fetchone()
        return int(row["v"] or 0)

    # -- advisory cache and source state ----------------------------------

    def get_advisory(self, source: str, advisory_id: str, modified: str) -> str | None:
        row = self._conn.execute(
            "SELECT raw_json FROM advisory_cache "
            "WHERE source = ? AND advisory_id = ? AND modified = ?",
            (source, advisory_id, modified),
        ).fetchone()
        return str(row["raw_json"]) if row else None

    def put_advisory(self, source: str, advisory_id: str, modified: str, raw: str) -> None:
        self._conn.execute(
            "INSERT OR REPLACE INTO advisory_cache VALUES (?, ?, ?, ?, ?)",
            (source, advisory_id, modified, raw, now()),
        )

    def source_state(self, source: str) -> SourceState:
        r = self._conn.execute(
            "SELECT last_ok_at, last_error, failing_since, last_notified_at "
            "FROM source_state WHERE source = ?",
            (source,),
        ).fetchone()
        return SourceState(**dict(r)) if r else SourceState()

    def record_source_ok(self, source: str) -> None:
        self._conn.execute(
            "INSERT INTO source_state (source, last_ok_at) VALUES (?, ?) "
            "ON CONFLICT(source) DO UPDATE SET last_ok_at = excluded.last_ok_at, "
            "last_error = NULL, consecutive_failures = 0, failing_since = NULL, "
            "last_notified_at = NULL",
            (source, now()),
        )

    def record_source_failure(self, source: str, error: str) -> None:
        self._conn.execute(
            "INSERT INTO source_state (source, last_error, consecutive_failures, failing_since) "
            "VALUES (?, ?, 1, ?) ON CONFLICT(source) DO UPDATE SET "
            "last_error = excluded.last_error, consecutive_failures = consecutive_failures + 1, "
            "failing_since = COALESCE(failing_since, excluded.failing_since)",
            (source, error, now()),
        )

    def record_source_notified(self, source: str) -> None:
        self._conn.execute(
            "UPDATE source_state SET last_notified_at = ? WHERE source = ?", (now(), source)
        )

    # -- vulnerabilities and findings -------------------------------------

    def upsert_vulnerability(
        self,
        ids: frozenset[str],
        summary: str,
        severity: Severity,
        cvss_score: float | None,
    ) -> int:
        """Find the record sharing any alias, or create one. Severity only goes up."""
        marks = ",".join("?" * len(ids))
        rows = self._conn.execute(
            f"SELECT DISTINCT vuln_id FROM vuln_aliases WHERE alias IN ({marks}) ORDER BY vuln_id",
            tuple(ids),
        ).fetchall()
        if rows:
            vuln_id = int(rows[0]["vuln_id"])
            for other in rows[1:]:  # a new alias shows these records are the same flaw
                self._merge(vuln_id, int(other["vuln_id"]))
        else:
            cursor = self._conn.execute(
                "INSERT INTO vulnerabilities (primary_id, first_seen_at, updated_at) "
                "VALUES (?, ?, ?)",
                (preferred_id(ids), now(), now()),
            )
            assert cursor.lastrowid is not None
            vuln_id = cursor.lastrowid
        self._conn.executemany(
            "INSERT OR IGNORE INTO vuln_aliases VALUES (?, ?)",
            [(alias, vuln_id) for alias in ids],
        )
        known = self.aliases(vuln_id)
        self._conn.execute(
            "UPDATE vulnerabilities SET primary_id = :primary_id, "
            "summary = CASE WHEN summary = '' THEN :summary ELSE summary END, "
            "severity = MAX(severity, :severity), "
            "cvss_score = CASE WHEN :cvss IS NULL THEN cvss_score "
            "ELSE MAX(COALESCE(cvss_score, 0), :cvss) END, "
            "updated_at = :now WHERE id = :id",
            {
                "primary_id": preferred_id(known),
                "summary": summary,
                "severity": int(severity),
                "cvss": cvss_score,
                "now": now(),
                "id": vuln_id,
            },
        )
        return vuln_id

    def _merge(self, keep: int, drop: int) -> None:
        self._conn.execute(
            "UPDATE vulnerabilities SET (severity, in_kev) = "
            "(SELECT MAX(severity), MAX(in_kev) FROM vulnerabilities WHERE id IN (?1, ?2)) "
            "WHERE id = ?1",
            (keep, drop),
        )
        for r in self._conn.execute(
            "SELECT d.id AS dropped, k.id AS kept FROM findings d JOIN findings k "
            "ON k.project = d.project AND k.ecosystem = d.ecosystem AND k.package = d.package "
            "WHERE d.vuln_id = ? AND k.vuln_id = ?",
            (drop, keep),
        ).fetchall():
            self._conn.execute(
                "UPDATE findings SET alerted_at = COALESCE(alerted_at, "
                "(SELECT alerted_at FROM findings WHERE id = ?1)) WHERE id = ?2",
                (r["dropped"], r["kept"]),
            )
            self._conn.execute(
                "UPDATE OR IGNORE notification_findings SET finding_id = ? WHERE finding_id = ?",
                (r["kept"], r["dropped"]),
            )
            self._conn.execute(
                "DELETE FROM notification_findings WHERE finding_id = ?", (r["dropped"],)
            )
            self._conn.execute("DELETE FROM findings WHERE id = ?", (r["dropped"],))
        self._conn.execute("UPDATE findings SET vuln_id = ? WHERE vuln_id = ?", (keep, drop))
        self._conn.execute("UPDATE vuln_aliases SET vuln_id = ? WHERE vuln_id = ?", (keep, drop))
        self._conn.execute("DELETE FROM vulnerabilities WHERE id = ?", (drop,))

    def aliases(self, vuln_id: int) -> frozenset[str]:
        return frozenset(
            str(r["alias"])
            for r in self._conn.execute(
                "SELECT alias FROM vuln_aliases WHERE vuln_id = ?", (vuln_id,)
            )
        )

    def set_enrichment(
        self, vuln_id: int, in_kev: bool, epss: float | None, critical: bool
    ) -> None:
        """KEV membership and severity only ever go up."""
        floor = int(Severity.CRITICAL) if critical else 0
        self._conn.execute(
            "UPDATE vulnerabilities SET in_kev = MAX(in_kev, ?), epss = COALESCE(?, epss), "
            "severity = MAX(severity, ?), updated_at = ? WHERE id = ?",
            (int(in_kev), epss, floor, now(), vuln_id),
        )

    def upsert_finding(
        self,
        vuln_id: int,
        project: str,
        package: PackageRef,
        fixed: Sequence[str],
        advisory_id: str,
    ) -> tuple[int, bool]:
        """Return (finding id, True if it has to be announced)."""
        row = self._conn.execute(
            "SELECT * FROM findings "
            "WHERE vuln_id = ? AND project = ? AND ecosystem = ? AND package = ?",
            (vuln_id, project, package.ecosystem, package.name),
        ).fetchone()
        if row is None:
            cursor = self._conn.execute(
                "INSERT INTO findings (vuln_id, project, ecosystem, package, version, "
                "fixed_versions, advisory_ids, first_seen_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    vuln_id,
                    project,
                    package.ecosystem,
                    package.name,
                    package.version,
                    json.dumps(list(fixed)),
                    json.dumps([advisory_id]),
                    now(),
                ),
            )
            assert cursor.lastrowid is not None
            return cursor.lastrowid, True
        same_version = row["version"] == package.version
        previous = json.loads(row["fixed_versions"]) if same_version else []
        merged = list(dict.fromkeys([*previous, *fixed]))
        advisories = list(dict.fromkeys([*json.loads(row["advisory_ids"]), advisory_id]))
        announce = row["status"] == "removed" or bool(row["close_notified"])
        self._conn.execute(
            "UPDATE findings SET version = ?, fixed_versions = ?, advisory_ids = ?, "
            "status = 'open', resolved_at = NULL, close_notified = 0, "
            "alerted_at = CASE WHEN ? THEN NULL ELSE alerted_at END WHERE id = ?",
            (package.version, json.dumps(merged), json.dumps(advisories), announce, row["id"]),
        )
        return int(row["id"]), announce

    def close_finding(self, finding_id: int, status: str, *, notified: bool) -> None:
        self._conn.execute(
            "UPDATE findings SET status = ?, resolved_at = ?, close_notified = ? WHERE id = ?",
            (status, now(), int(notified), finding_id),
        )

    def open_findings(self) -> list[OpenFinding]:
        found = self._conn.execute(
            "SELECT id, advisory_ids FROM findings WHERE status = 'open' ORDER BY id"
        ).fetchall()
        advisories = {int(r["id"]): json.loads(r["advisory_ids"]) for r in found}
        return [
            OpenFinding(row, self.aliases(row.vuln_id), tuple(advisories[row.id]))
            for row in self.finding_rows(list(advisories))
        ]

    def count_new_findings(self, since: str) -> int:
        row = self._conn.execute(
            "SELECT COUNT(DISTINCT nf.finding_id) AS n FROM notification_findings nf "
            "JOIN notifications n ON n.id = nf.notification_id "
            "WHERE n.kind = 'new' AND n.created_at >= ?",
            (since,),
        ).fetchone()
        return int(row["n"])

    def forget_baseline(self, scope: str) -> None:
        self._conn.execute("DELETE FROM baselines WHERE scope_key = ?", (scope,))

    def finding_rows(self, finding_ids: Sequence[int]) -> list[FindingRow]:
        rows: list[FindingRow] = []
        for finding_id in finding_ids:
            r = self._conn.execute(
                "SELECT f.*, v.primary_id, v.summary, v.severity, v.in_kev, v.epss "
                "FROM findings f JOIN vulnerabilities v ON v.id = f.vuln_id WHERE f.id = ?",
                (finding_id,),
            ).fetchone()
            if r is None:  # merged into another record meanwhile
                continue
            rows.append(
                FindingRow(
                    id=r["id"],
                    vuln_id=r["vuln_id"],
                    primary_id=r["primary_id"],
                    summary=r["summary"],
                    severity=Severity(r["severity"]),
                    project=r["project"],
                    package=PackageRef(
                        ecosystem=r["ecosystem"], name=r["package"], version=r["version"]
                    ),
                    fixed_versions=tuple(json.loads(r["fixed_versions"])),
                    in_kev=bool(r["in_kev"]),
                    epss=r["epss"],
                )
            )
        return rows

    # -- baselines --------------------------------------------------------

    def baselined_scopes(self) -> set[str]:
        return {str(r["scope_key"]) for r in self._conn.execute("SELECT scope_key FROM baselines")}

    def mark_baselined(self, scopes: Sequence[str]) -> None:
        self._conn.executemany(
            "INSERT OR IGNORE INTO baselines VALUES (?, ?)", [(s, now()) for s in scopes]
        )

    # -- outbox -----------------------------------------------------------

    def enqueue(
        self,
        dedup_key: str,
        kind: str,
        tier: str | None,
        channel: str,
        payload: dict[str, Any],
        finding_ids: Sequence[int] = (),
    ) -> bool:
        cursor = self._conn.execute(
            "INSERT OR IGNORE INTO notifications "
            "(dedup_key, kind, tier, channel, payload_json, created_at) VALUES (?, ?, ?, ?, ?, ?)",
            (dedup_key, kind, tier, channel, json.dumps(payload), now()),
        )
        if cursor.rowcount == 0:
            return False
        self._conn.executemany(
            "INSERT OR IGNORE INTO notification_findings VALUES (?, ?)",
            [(cursor.lastrowid, finding_id) for finding_id in finding_ids],
        )
        return True

    def pending_notifications(self) -> list[PendingNotification]:
        return [
            PendingNotification(r["id"], r["channel"], json.loads(r["payload_json"]))
            for r in self._conn.execute(
                "SELECT id, channel, payload_json FROM notifications "
                "WHERE status = 'pending' ORDER BY id"
            )
        ]

    def mark_sent(self, notification_id: int, message_id: str) -> None:
        with self.transaction():
            self._conn.execute(
                "UPDATE notifications SET status = 'sent', sent_at = ?, discord_message_id = ?, "
                "attempts = attempts + 1, last_error = NULL WHERE id = ?",
                (now(), message_id, notification_id),
            )
            # A finding counts as alerted only once every message carrying it has arrived.
            self._conn.execute(
                "UPDATE findings SET alerted_at = ? WHERE alerted_at IS NULL AND id IN "
                "(SELECT finding_id FROM notification_findings WHERE notification_id = ?) "
                "AND NOT EXISTS (SELECT 1 FROM notification_findings nf "
                "JOIN notifications n ON n.id = nf.notification_id "
                "WHERE nf.finding_id = findings.id AND n.status != 'sent')",
                (now(), notification_id),
            )

    def mark_send_failed(self, notification_id: int, error: str) -> None:
        self._conn.execute(
            "UPDATE notifications SET attempts = attempts + 1, last_error = ? WHERE id = ?",
            (error, notification_id),
        )

    # -- meta -------------------------------------------------------------

    def set_meta(self, key: str, value: str) -> None:
        self._conn.execute("INSERT OR REPLACE INTO meta VALUES (?, ?)", (key, value))

    def get_meta(self, key: str) -> str | None:
        row = self._conn.execute("SELECT value FROM meta WHERE key = ?", (key,)).fetchone()
        return str(row["value"]) if row else None


def preferred_id(ids: frozenset[str] | set[str]) -> str:
    """CVE first, then GHSA, then whatever the source calls it."""
    return min(ids, key=lambda i: (0 if i.startswith("CVE-") else 1 if i[:5] == "GHSA-" else 2, i))
