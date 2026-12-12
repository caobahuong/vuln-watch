"""Source failure alerts and the daily heartbeat."""

import logging
from collections.abc import Sequence
from datetime import UTC, datetime, timedelta

from vulnwatch.notify.messages import text_message
from vulnwatch.redact import redact
from vulnwatch.store import Database

log = logging.getLogger(__name__)

REMIND_EVERY = timedelta(hours=6)


def queue_ops(db: Database, key: str, content: str) -> None:
    """Queue an operational message; the same key is only ever sent once."""
    db.enqueue(f"ops:{key}", "ops", None, "ops", text_message(content).payload)


def source_failed(db: Database, name: str, error: str) -> str:
    """Record the failure; ping at once, then every six hours while it lasts."""
    error = redact(error)
    log.error("source %s failed: %s", name, error)
    db.record_source_failure(name, error)
    state = db.source_state(name)
    last = state.last_notified_at
    if last is None or datetime.now(UTC) - datetime.fromisoformat(last) >= REMIND_EVERY:
        since = f" (failing since {state.failing_since})" if last else ""
        queue_ops(
            db,
            f"source:{name}:{datetime.now(UTC).isoformat()}",
            f"[VulnWatch] source {name} failed: {error[:1500]}{since}",
        )
        db.record_source_notified(name)
    return error


def source_ok(db: Database, name: str) -> None:
    state = db.source_state(name)
    if state.failing_since and state.last_notified_at:
        queue_ops(
            db, f"recovered:{name}:{state.failing_since}", f"[VulnWatch] source {name} recovered"
        )
    db.record_source_ok(name)


def queue_heartbeat(db: Database, source_names: Sequence[str], max_age: timedelta) -> None:
    now = datetime.now(UTC)
    statuses: list[str] = []
    healthy = True
    for name in source_names:
        state = db.source_state(name)
        if state.failing_since:
            status = "FAILED"
        elif state.last_ok_at is None or now - datetime.fromisoformat(state.last_ok_at) > max_age:
            status = "no recent success"
        else:
            status = "ok"
        healthy = healthy and status == "ok"
        statuses.append(f"{name} {status}")
    new = db.count_new_findings((now - timedelta(days=1)).isoformat())
    verdict = "OK" if healthy else "DEGRADED"
    queue_ops(
        db,
        f"heartbeat:{now.date().isoformat()}",
        f"[VulnWatch] daily {verdict} | {new} new | sources: {', '.join(statuses)}",
    )
