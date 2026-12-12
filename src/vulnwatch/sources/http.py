"""HTTP requests with timeout and exponential backoff for read-only source APIs."""

import logging
import time
from collections.abc import Callable
from typing import Any

import httpx

from vulnwatch.sources.base import SourceError

log = logging.getLogger(__name__)

RETRY_STATUS = {429, 500, 502, 503, 504}


def request_with_retry(
    client: httpx.Client,
    method: str,
    url: str,
    *,
    retries: int,
    json: Any = None,
    params: dict[str, str] | None = None,
    allow_404: bool = False,
    sleep: Callable[[float], None] = time.sleep,
) -> httpx.Response:
    for attempt in range(retries + 1):
        try:
            response = client.request(method, url, json=json, params=params)
        except httpx.HTTPError as exc:
            reason = f"{type(exc).__name__}: {exc}"
        else:
            if response.is_success or (allow_404 and response.status_code == 404):
                return response
            reason = f"HTTP {response.status_code}: {response.text[:200]}"
            if response.status_code not in RETRY_STATUS:
                raise SourceError(f"{method} {url} -> {reason}")
        if attempt < retries:
            delay = 2.0**attempt
            log.warning("%s %s failed (%s), retry in %.0fs", method, url, reason, delay)
            sleep(delay)
    raise SourceError(f"{method} {url} failed after {retries + 1} attempts: {reason}")
