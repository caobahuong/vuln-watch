"""Webhook delivery and the outbox flush.

https://docs.discord.com/developers/resources/webhook#execute-webhook
"""

import logging
import time
from collections.abc import Callable
from typing import Any

import httpx

from vulnwatch.config import Secrets
from vulnwatch.redact import redact
from vulnwatch.store import Database

log = logging.getLogger(__name__)

MAX_RATE_LIMIT_RETRIES = 5
MAX_WAIT_SECONDS = 60.0


class DiscordError(Exception):
    def __init__(self, message: str, *, bad_payload: bool = False) -> None:
        super().__init__(message)
        # True when this particular message is rejected, so others may still go through.
        self.bad_payload = bad_payload


class DiscordClient:
    def __init__(self, client: httpx.Client, sleep: Callable[[float], None] = time.sleep) -> None:
        self._client = client
        self._sleep = sleep

    def send(self, webhook_url: str, payload: dict[str, Any]) -> str:
        """Deliver one message and return its Discord id."""
        for _ in range(MAX_RATE_LIMIT_RETRIES + 1):
            try:
                # wait=true makes Discord confirm the message was created.
                response = self._client.post(webhook_url, params={"wait": "true"}, json=payload)
            except httpx.HTTPError as exc:
                # No blind retry: the message may already have arrived.
                raise DiscordError(redact(f"{type(exc).__name__}: {exc}")) from None
            if response.status_code == 429:
                wait = _retry_after(response)
                if wait > MAX_WAIT_SECONDS:
                    raise DiscordError(f"rate limited for {wait:.0f}s")
                log.warning("Discord rate limit, waiting %.2fs", wait)
                self._sleep(wait)
                continue
            if not response.is_success:
                raise DiscordError(
                    f"HTTP {response.status_code}: {redact(response.text[:300])}",
                    bad_payload=response.status_code == 400,
                )
            self._respect_bucket(response)
            return _message_id(response)
        raise DiscordError("still rate limited after several retries")

    def _respect_bucket(self, response: httpx.Response) -> None:
        if response.headers.get("X-RateLimit-Remaining") == "0":
            reset = _float(response.headers.get("X-RateLimit-Reset-After"))
            self._sleep(min(reset or 1.0, MAX_WAIT_SECONDS))


def _float(value: object) -> float | None:
    try:
        return float(value)  # type: ignore[arg-type]
    except (TypeError, ValueError):
        return None


def _retry_after(response: httpx.Response) -> float:
    try:
        wait = _float(response.json().get("retry_after"))
    except (ValueError, AttributeError):
        wait = None
    if wait is None:
        wait = _float(response.headers.get("Retry-After"))
    return 1.0 if wait is None else wait


def _message_id(response: httpx.Response) -> str:
    try:
        return str(response.json()["id"])
    except (ValueError, KeyError, TypeError):
        return ""


def flush_outbox(db: Database, discord: DiscordClient, secrets: Secrets) -> tuple[int, int]:
    """Send everything still pending. Returns (sent, failed)."""
    sent = failed = 0
    blocked: set[str] = set()
    for notification in db.pending_notifications():
        url = secrets.webhook_for(notification.channel)
        if url in blocked:
            continue
        try:
            message_id = discord.send(url, notification.payload)
        except DiscordError as exc:
            failed += 1
            db.mark_send_failed(notification.id, str(exc))
            log.error("Discord send failed (%s channel): %s", notification.channel, exc)
            if not exc.bad_payload:
                blocked.add(url)  # keep the order; retry on the next run
            continue
        db.mark_sent(notification.id, message_id)
        sent += 1
    return sent, failed
