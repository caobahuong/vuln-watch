"""Where the list of watched packages comes from.

v2 can add providers that read pom.xml or lockfiles by implementing InventoryProvider.
"""

from pathlib import Path
from typing import Protocol

from vulnwatch.config.yaml_loader import ConfigError, load_yaml_model
from vulnwatch.models import Watchlist


class InventoryProvider(Protocol):
    def load(self) -> Watchlist: ...


class YamlInventory:
    def __init__(self, path: Path) -> None:
        self.path = path

    def load(self) -> Watchlist:
        return load_yaml_model(self.path, Watchlist)


class ReloadingInventory:
    """Re-reads the watchlist before every run, keeping the last valid copy."""

    def __init__(self, provider: InventoryProvider) -> None:
        self._provider = provider
        self._last_good = provider.load()  # invalid at startup must stop the program

    def current(self) -> tuple[Watchlist, str | None]:
        try:
            self._last_good = self._provider.load()
        except ConfigError as exc:
            return self._last_good, str(exc)
        return self._last_good, None
