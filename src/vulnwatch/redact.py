"""Mask Discord webhook tokens anywhere they might be printed."""

import logging
import re
import sys

_WEBHOOK = re.compile(r"(/api(?:/v\d+)?/webhooks/)[^\s\"'?]+")


def redact(text: str) -> str:
    return _WEBHOOK.sub(r"\1***", text)


class RedactingFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        # Applied to the final string so that tracebacks are covered too.
        return redact(super().format(record))


def setup_logging(level: int = logging.INFO) -> None:
    handler = logging.StreamHandler(sys.stdout)
    handler.setFormatter(RedactingFormatter("[VulnWatch] %(message)s"))
    logging.basicConfig(level=level, handlers=[handler], force=True)
    # httpx logs every request URL at INFO, webhook included.
    for noisy in ("httpx", "httpcore", "apscheduler"):
        logging.getLogger(noisy).setLevel(logging.WARNING)
