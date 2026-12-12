"""Application settings (YAML file) and secrets (environment, overridable from the UI)."""

import json
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Literal

from pydantic import Field, field_validator

from vulnwatch.config.yaml_loader import ConfigError, load_yaml_model
from vulnwatch.models import Severity, StrictModel

WEBHOOK_DEFAULT = "DISCORD_WEBHOOK_URL"
CHANNEL_ENV = {
    "default": WEBHOOK_DEFAULT,
    "critical": "DISCORD_WEBHOOK_CRITICAL",
    "ops": "DISCORD_WEBHOOK_OPS",
}

Channel = Literal["default", "critical", "ops"]
Level = Literal["CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"]
LEVELS: tuple[Level, ...] = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN")


def _default_routing() -> dict[Level, Channel]:
    return {"CRITICAL": "critical"}


class ScheduleSettings(StrictModel):
    confirmed_interval_minutes: int = Field(default=30, ge=1, le=1440)
    heartbeat_time: str = Field(default="08:30", pattern=r"^([01]\d|2[0-3]):[0-5]\d$")


class HttpSettings(StrictModel):
    timeout_seconds: float = Field(default=30.0, gt=0)
    retries: int = Field(default=3, ge=0, le=10)


class SourceSettings(StrictModel):
    # OSV is the only source of findings so far, so it cannot be switched off.
    kev: bool = True
    epss: bool = True


class SeveritySettings(StrictModel):
    epss_critical_threshold: float = Field(default=0.5, ge=0, le=1)


class NotifySettings(StrictModel):
    levels: tuple[Level, ...] = LEVELS
    routing: dict[Level, Channel] = Field(default_factory=_default_routing)

    @field_validator("levels")
    @classmethod
    def _keep_critical(cls, levels: tuple[Level, ...]) -> tuple[Level, ...]:
        if "CRITICAL" not in levels:
            raise ValueError("CRITICAL cannot be turned off")
        return levels

    def wants(self, severity: Severity) -> bool:
        return severity.name in self.levels

    def channel_for(self, severity: Severity) -> str:
        for level, channel in self.routing.items():
            if level == severity.name:
                return channel
        return "default"


class Settings(StrictModel):
    schedule: ScheduleSettings = ScheduleSettings()
    http: HttpSettings = HttpSettings()
    sources: SourceSettings = SourceSettings()
    severity: SeveritySettings = SeveritySettings()
    notify: NotifySettings = NotifySettings()


def load_settings(path: Path) -> Settings:
    """A missing settings file means "use the defaults"."""
    if not path.exists():
        return Settings()
    return load_yaml_model(path, Settings)


def read_webhook_overrides(path: Path | None) -> dict[str, str]:
    """Webhooks saved from the web UI."""
    if path is None or not path.exists():
        return {}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return {str(name): str(url) for name, url in data.items() if url}
    except (OSError, ValueError, AttributeError) as exc:
        raise ConfigError(f"{path}: cannot read saved webhooks: {type(exc).__name__}") from None


@dataclass(frozen=True)
class Secrets:
    # repr=False so a stray log of this object cannot leak webhook URLs.
    webhooks: Mapping[str, str] = field(repr=False)

    @classmethod
    def from_env(cls, env: Mapping[str, str], overrides: Path | None = None) -> "Secrets":
        saved = read_webhook_overrides(overrides)
        webhooks: dict[str, str] = {}
        for channel, variable in CHANNEL_ENV.items():
            value = saved.get(channel) or env.get(variable, "").strip()
            if value:
                if not value.startswith("https://"):
                    raise ConfigError(f"{variable} must be an https:// webhook URL")
                webhooks[channel] = value
        # Extra webhooks added in the UI, which projects can choose.
        for name, url in saved.items():
            webhooks.setdefault(name, url)
        if "default" not in webhooks:
            raise ConfigError(f"environment variable {WEBHOOK_DEFAULT} is required")
        return cls(webhooks=webhooks)

    def webhook_for(self, channel: str) -> str:
        return self.webhooks.get(channel) or self.webhooks["default"]

    def has_own_channel(self, channel: str) -> bool:
        """False when the channel would land in the same place as the default one."""
        return self.webhook_for(channel) != self.webhooks["default"]
