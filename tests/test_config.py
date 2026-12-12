from pathlib import Path

import pytest

from vulnwatch.cli import main
from vulnwatch.config import ConfigError, Secrets, load_settings
from vulnwatch.inventory import ReloadingInventory, YamlInventory

VALID = """\
projects:
  - name: auction-api
    packages:
      - { ecosystem: Maven, name: "org.springframework:spring-core", version: "6.1.5" }
      - { ecosystem: npm, name: "lodash", version: "4.17.21" }
products:
  - { vendor: VMware, product: Spring Framework, keywords: [spring-core] }
"""


def write(tmp_path: Path, text: str) -> Path:
    path = tmp_path / "watchlist.yml"
    path.write_text(text, encoding="utf-8")
    return path


def test_valid_watchlist(tmp_path: Path) -> None:
    loaded = YamlInventory(write(tmp_path, VALID)).load()
    assert [p.name for p in loaded.unique_packages()] == [
        "org.springframework:spring-core",
        "lodash",
    ]


@pytest.mark.parametrize(
    ("old", "new", "expected"),
    [
        ('version: "4.17.21"', 'version: "^4.17.0"', "line 5: projects.0.packages.1: "),
        ('version: "4.17.21"', "version: 1.10", "line 5: projects.0.packages.1.version"),
        ("ecosystem: npm", "ecosystem: NPM", "unknown ecosystem 'NPM'"),
        ('"org.springframework:spring-core"', '"spring-core"', "groupId:artifactId"),
        ('name: "lodash", ', "", "line 5: projects.0.packages.1.name: Field required"),
        ("keywords: [spring-core]", "keywords: [a], projects: [nope]", "unknown projects: nope"),
        ("products:", "projects:", "duplicate key 'projects'"),
    ],
)
def test_invalid_watchlist_names_the_problem(
    tmp_path: Path, old: str, new: str, expected: str
) -> None:
    with pytest.raises(ConfigError) as error:
        YamlInventory(write(tmp_path, VALID.replace(old, new))).load()
    assert expected in str(error.value)


def test_reload_picks_up_changes_and_keeps_last_good(tmp_path: Path) -> None:
    path = write(tmp_path, VALID)
    inventory = ReloadingInventory(YamlInventory(path))

    path.write_text(VALID.replace("4.17.21", "4.18.0"), encoding="utf-8")
    current, error = inventory.current()
    assert error is None
    assert current.projects[0].packages[1].version == "4.18.0"

    path.write_text("projects: [", encoding="utf-8")
    current, error = inventory.current()
    assert error is not None and "invalid YAML" in error
    assert current.projects[0].packages[1].version == "4.18.0"


def test_invalid_watchlist_at_startup_stops(tmp_path: Path) -> None:
    with pytest.raises(ConfigError):
        ReloadingInventory(YamlInventory(write(tmp_path, "projects: []")))


def test_secrets_fall_back_to_default_and_hide_values() -> None:
    secrets = Secrets.from_env({"DISCORD_WEBHOOK_URL": "https://x.test/api/webhooks/1/abc"})
    assert secrets.webhook_for("critical") == secrets.webhook_for("default")
    assert not secrets.has_own_channel("critical")
    assert "abc" not in repr(secrets)
    with pytest.raises(ConfigError, match="DISCORD_WEBHOOK_URL"):
        Secrets.from_env({})


def test_settings_defaults_and_unknown_key(tmp_path: Path) -> None:
    assert load_settings(tmp_path / "missing.yml").schedule.confirmed_interval_minutes == 30
    path = tmp_path / "config.yml"
    path.write_text("schedule: { confirmed_minutes: 5 }", encoding="utf-8")
    with pytest.raises(ConfigError, match="confirmed_minutes"):
        load_settings(path)


def test_check_config_exit_codes(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    path = write(tmp_path, VALID)
    monkeypatch.setenv("DISCORD_WEBHOOK_URL", "https://x.test/api/webhooks/1/abc")
    args = ["--config", str(tmp_path / "none.yml"), "--watchlist", str(path), "check-config"]
    assert main(args) == 0
    monkeypatch.delenv("DISCORD_WEBHOOK_URL")
    assert main(args) == 2
