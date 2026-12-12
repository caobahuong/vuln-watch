"""APScheduler wiring. Each job opens its own SQLite connection (one per thread)."""

import hashlib
import logging
import signal
from collections.abc import Callable
from contextlib import closing
from datetime import UTC, datetime, timedelta
from pathlib import Path

import httpx
from apscheduler.schedulers.blocking import BlockingScheduler
from apscheduler.triggers.cron import CronTrigger
from apscheduler.triggers.interval import IntervalTrigger

from vulnwatch.config import ConfigError, Secrets, Settings
from vulnwatch.inventory import ReloadingInventory
from vulnwatch.matching.engine import RunOptions, run_confirmed
from vulnwatch.matching.health import queue_heartbeat, queue_ops
from vulnwatch.notify.discord import DiscordClient, flush_outbox
from vulnwatch.redact import redact
from vulnwatch.sources import Enricher, EpssEnricher, KevEnricher, OsvSource
from vulnwatch.store import Database

log = logging.getLogger(__name__)

PULSE_KEY = "scheduler_pulse"
PULSE_MAX_AGE = timedelta(minutes=5)
TIMEZONE = "Asia/Ho_Chi_Minh"


class Jobs:
    def __init__(
        self,
        load_settings: Callable[[], Settings],
        load_secrets: Callable[[], Secrets],
        inventory: ReloadingInventory,
        db_path: Path,
    ) -> None:
        self._load_settings = load_settings
        self._load_secrets = load_secrets
        self._inventory = inventory
        self._db_path = db_path
        # Invalid at startup stops the program; later errors keep the last good copy.
        self.settings = load_settings()
        self._secrets = load_secrets()
        self._scheduler: BlockingScheduler | None = None
        self._planned: tuple[int, str] | None = None

    def refresh(self) -> list[str]:
        """Re-read settings and webhooks, which the web UI may have changed."""
        errors: list[str] = []
        try:
            self.settings = self._load_settings()
        except ConfigError as exc:
            errors.append(str(exc))
        try:
            self._secrets = self._load_secrets()
        except ConfigError as exc:
            errors.append(str(exc))
        return errors

    def _enrichers(self, client: httpx.Client) -> list[Enricher]:
        retries = self.settings.http.retries
        enrichers: list[Enricher] = []
        if self.settings.sources.kev:
            enrichers.append(KevEnricher(client, retries=retries))
        if self.settings.sources.epss:
            enrichers.append(EpssEnricher(client, retries=retries))
        return enrichers

    def _client(self) -> httpx.Client:
        return httpx.Client(timeout=self.settings.http.timeout_seconds)

    def confirmed(self) -> None:
        errors = self.refresh()
        watchlist, reload_error = self._inventory.current()
        if reload_error:
            errors.append(reload_error)
        with closing(Database(self._db_path)) as db, self._client() as client:
            for error in errors:
                log.error("reload failed, keeping the previous version: %s", error)
                digest = hashlib.sha256(error.encode()).hexdigest()[:24]
                queue_ops(
                    db,
                    f"config:{digest}",
                    "[VulnWatch] invalid configuration, still using the previous version:\n"
                    f"{redact(error)}",
                )
            run_confirmed(
                db,
                OsvSource(client, db, retries=self.settings.http.retries),
                watchlist,
                RunOptions(
                    separate_critical_channel=self._secrets.has_own_channel("critical"),
                    notify=self.settings.notify,
                    epss_threshold=self.settings.severity.epss_critical_threshold,
                    url_of=self._secrets.webhook_for,
                ),
                self._enrichers(client),
            )
            flush_outbox(db, DiscordClient(client), self._secrets)

    def heartbeat(self) -> None:
        self.refresh()
        interval = self.settings.schedule.confirmed_interval_minutes
        with closing(Database(self._db_path)) as db, self._client() as client:
            names = ["OSV", *(e.name for e in self._enrichers(client))]
            queue_heartbeat(db, names, timedelta(minutes=2 * interval + 10))
            flush_outbox(db, DiscordClient(client), self._secrets)

    def pulse(self) -> None:
        with closing(Database(self._db_path)) as db:
            db.set_meta(PULSE_KEY, datetime.now(UTC).isoformat())
        self.refresh()
        self.reschedule()

    def report_crash(self, job: str, error: Exception) -> None:
        day = datetime.now(UTC).date().isoformat()
        reason = redact(f"{type(error).__name__}: {error}")
        with closing(Database(self._db_path)) as db, self._client() as client:
            queue_ops(db, f"crash:{job}:{day}", f"[VulnWatch] job {job} crashed: {reason}")
            flush_outbox(db, DiscordClient(client), self._secrets)

    def guarded(self, name: str, job: Callable[[], None]) -> Callable[[], None]:
        """A failing job is logged and reported; the scheduler keeps going."""

        def run() -> None:
            try:
                job()
            except Exception as exc:
                log.exception("job %s crashed", name)
                try:
                    self.report_crash(name, exc)
                except Exception:
                    log.exception("could not report the crash of job %s", name)

        return run

    def attach(self, scheduler: BlockingScheduler) -> None:
        self._scheduler = scheduler
        scheduler.add_job(
            self.guarded("pulse", self.pulse),
            "interval",
            minutes=1,
            id="pulse",
            next_run_time=datetime.now(UTC),
            misfire_grace_time=None,
            coalesce=True,
        )
        scheduler.add_job(
            self.guarded("confirmed", self.confirmed),
            self._interval(),
            id="confirmed",
            next_run_time=datetime.now(UTC),
            misfire_grace_time=None,
            coalesce=True,
        )
        scheduler.add_job(
            self.guarded("heartbeat", self.heartbeat),
            self._daily(),
            id="heartbeat",
            misfire_grace_time=3600,
            coalesce=True,
        )
        self._planned = self._plan()

    def _plan(self) -> tuple[int, str]:
        schedule = self.settings.schedule
        return schedule.confirmed_interval_minutes, schedule.heartbeat_time

    def _interval(self) -> IntervalTrigger:
        return IntervalTrigger(
            minutes=self.settings.schedule.confirmed_interval_minutes, timezone=TIMEZONE
        )

    def _daily(self) -> CronTrigger:
        hour, minute = self.settings.schedule.heartbeat_time.split(":")
        return CronTrigger(hour=int(hour), minute=int(minute), timezone=TIMEZONE)

    def reschedule(self) -> None:
        if self._scheduler is None or self._planned == self._plan():
            return
        self._scheduler.reschedule_job("confirmed", trigger=self._interval())
        self._scheduler.reschedule_job("heartbeat", trigger=self._daily())
        self._planned = self._plan()
        log.info("schedule changed: every %d min, heartbeat %s", *self._planned)


def is_healthy(db_path: Path) -> bool:
    if not db_path.exists():
        return False
    with closing(Database(db_path)) as db:
        pulse = db.get_meta(PULSE_KEY)
    return pulse is not None and datetime.now(UTC) - datetime.fromisoformat(pulse) < PULSE_MAX_AGE


def run_scheduler(jobs: Jobs) -> None:
    scheduler = BlockingScheduler(timezone=TIMEZONE)
    jobs.attach(scheduler)

    def stop(signum: int, _frame: object) -> None:
        log.info("signal %d received, stopping", signum)
        scheduler.shutdown(wait=False)

    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    log.info("scheduler started")
    scheduler.start()
