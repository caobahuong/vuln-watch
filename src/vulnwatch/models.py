"""Data models shared by every layer."""

import json
import re
from enum import IntEnum, StrEnum
from typing import Annotated, Self

from pydantic import BaseModel, ConfigDict, Field, StringConstraints, model_validator

NonEmpty = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1)]

# OSV ecosystem names are case-sensitive; a typo would silently return no results.
ECOSYSTEMS = (
    "Maven",
    "npm",
    "PyPI",
    "Go",
    "NuGet",
    "crates.io",
    "Packagist",
    "RubyGems",
    "Pub",
    "Hex",
    "SwiftURL",
)

# Operating-system releases are part of the OSV ecosystem name ("Debian:12"). Only the
# families checked against the live API are accepted.
DISTRO_ECOSYSTEMS = re.compile(
    r"Debian:\d+|Ubuntu:\d\d\.\d\d(?::LTS)?|Alpine:v\d+\.\d+|AlmaLinux:\d+|Rocky Linux:\d+"
)
DISTRO_EXAMPLES = (
    "Debian:12",
    "Debian:13",
    "Ubuntu:24.04",
    "Ubuntu:22.04",
    "Alpine:v3.20",
    "AlmaLinux:9",
    "Rocky Linux:9",
)

_RANGE_CHARS = re.compile(r"[\^~<>=*\s,|]")
# Debian-style versions use "~" legitimately (1.2~rc1), so it is not a range there.
_DISTRO_RANGE_CHARS = re.compile(r"[\^<>=*\s,|]")


def is_distro(ecosystem: str) -> bool:
    return DISTRO_ECOSYSTEMS.fullmatch(ecosystem) is not None


def osv_family(ecosystem: str) -> str:
    """Ubuntu writes "Ubuntu:22.04" in a query but "Ubuntu:22.04:LTS" in its records."""
    return ecosystem.removesuffix(":LTS")


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class PackageRef(StrictModel):
    ecosystem: NonEmpty
    name: NonEmpty
    version: NonEmpty

    @model_validator(mode="after")
    def _check(self) -> Self:
        distro = is_distro(self.ecosystem)
        if self.ecosystem not in ECOSYSTEMS and not distro:
            raise ValueError(
                f"unknown ecosystem '{self.ecosystem}', use one of: {', '.join(ECOSYSTEMS)} "
                f"or a release such as {', '.join(DISTRO_EXAMPLES)}"
            )
        if self.ecosystem == "Maven" and self.name.count(":") != 1:
            raise ValueError(f"Maven name must be 'groupId:artifactId', got '{self.name}'")
        if (_DISTRO_RANGE_CHARS if distro else _RANGE_CHARS).search(self.version):
            raise ValueError(f"version must be one exact version, got '{self.version}'")
        if self.ecosystem == "Go" and self.version.startswith("v"):
            raise ValueError(f"Go versions have no leading 'v', got '{self.version}'")
        return self

    @property
    def label(self) -> str:
        return f"{self.name}@{self.version}"


class Project(StrictModel):
    name: NonEmpty
    packages: list[PackageRef] = Field(min_length=1)
    # Name of a saved webhook; None means routing by severity.
    channel: NonEmpty | None = None

    @model_validator(mode="after")
    def _unique_packages(self) -> Self:
        seen: set[tuple[str, str]] = set()
        for package in self.packages:
            key = (package.ecosystem, package.name)
            if key in seen:
                raise ValueError(
                    f"project '{self.name}' lists {package.ecosystem} '{package.name}' twice; "
                    "declare the second version under another project name"
                )
            seen.add(key)
        return self


class Product(StrictModel):
    vendor: NonEmpty
    product: NonEmpty
    keywords: list[NonEmpty] = Field(min_length=1)
    projects: list[NonEmpty] = []


class Watchlist(StrictModel):
    projects: list[Project] = Field(min_length=1)
    products: list[Product] = []

    @model_validator(mode="after")
    def _check_projects(self) -> Self:
        names = [project.name for project in self.projects]
        duplicates = sorted({name for name in names if names.count(name) > 1})
        if duplicates:
            raise ValueError(f"duplicate project names: {', '.join(duplicates)}")
        unknown = sorted(
            {name for product in self.products for name in product.projects} - set(names)
        )
        if unknown:
            raise ValueError(f"products reference unknown projects: {', '.join(unknown)}")
        return self

    def unique_packages(self) -> list[PackageRef]:
        return list(dict.fromkeys(pkg for project in self.projects for pkg in project.packages))


def scope_key(project: str, package: PackageRef) -> str:
    """Identity of a (project, package) pair, independent of the version."""
    return json.dumps([project, package.ecosystem, package.name])


class Tier(StrEnum):
    CONFIRMED = "CONFIRMED"
    EARLY = "EARLY"


class Severity(IntEnum):
    """Ordered so that max() picks the worst. UNKNOWN is deliberately not LOW."""

    UNKNOWN = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4


class CvssRating(StrictModel):
    type: str
    vector: str


class Finding(StrictModel):
    """One advisory affecting one package version, normalised across sources."""

    source: str
    advisory_id: str
    aliases: frozenset[str] = frozenset()
    package: PackageRef
    summary: str = ""
    cvss: tuple[CvssRating, ...] = ()
    severity_label: str | None = None
    fixed_versions: tuple[str, ...] = ()
    references: tuple[str, ...] = ()
    withdrawn: bool = False

    @property
    def all_ids(self) -> frozenset[str]:
        return self.aliases | {self.advisory_id}
