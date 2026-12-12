"""Operating-system packages: ecosystems, distro records, and bulk import."""

import json
from pathlib import Path
from typing import Any

import httpx
import pytest
import respx

from conftest import OSV
from test_web import ENV, PASSWORD, Site, site  # noqa: F401 (fixture)
from vulnwatch.inventory import YamlInventory
from vulnwatch.models import PackageRef
from vulnwatch.sources import FetchRequest, MemoryCache, OsvSource
from vulnwatch.web.editor import EditError, parse_package_list

NGINX = PackageRef(ecosystem="Debian:12", name="nginx", version="1.22.1-9")


@pytest.mark.parametrize(
    ("ecosystem", "version"),
    [
        ("Debian:12", "1:9.2p1-2+deb12u1"),
        ("Debian:13", "1.2~rc1-1"),
        ("Ubuntu:24.04", "1.24.0-2ubuntu7"),
        ("Ubuntu:22.04:LTS", "1.18.0-6ubuntu14"),
        ("Alpine:v3.20", "1.26.0-r0"),
        ("AlmaLinux:9", "1:1.20.1-14.el9"),
        ("Rocky Linux:9", "1:1.20.1-14.el9"),
    ],
)
def test_distro_ecosystems_are_accepted(ecosystem: str, version: str) -> None:
    assert PackageRef(ecosystem=ecosystem, name="nginx", version=version).label


@pytest.mark.parametrize(
    ("ecosystem", "version"),
    [
        ("Debian", "1.0"),  # without a release OSV mixes every release together
        ("Ubuntu:jammy", "1.0"),
        ("Debian:12", ">=1.0"),
        ("npm", "1.0~rc1"),  # "~" stays a range marker outside the distros
    ],
)
def test_bad_ecosystems_and_versions_are_rejected(ecosystem: str, version: str) -> None:
    with pytest.raises(ValueError, match=r"ecosystem|exact version"):
        PackageRef(ecosystem=ecosystem, name="nginx", version=version)


def distro_record(
    advisory_id: str, ecosystem: str, *, upstream: tuple[str, ...], urgency: str | None = None
) -> dict[str, Any]:
    specific = {"urgency": urgency} if urgency else {}
    return {
        "id": advisory_id,
        "summary": f"summary of {advisory_id}",
        "upstream": list(upstream),
        "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}],
        "affected": [
            {
                "package": {"ecosystem": ecosystem, "name": "nginx"},
                "ranges": [
                    {
                        "type": "ECOSYSTEM",
                        "events": [{"introduced": "0"}, {"fixed": "1.22.1-9+deb12u2"}],
                    }
                ],
                "ecosystem_specific": specific,
            }
        ],
    }


def fetch(router: respx.Router, package: PackageRef, records: list[dict[str, Any]]):
    router.post(f"{OSV}/querybatch").respond(
        json={
            "results": [
                {"vulns": [{"id": r["id"], "modified": "2026-01-01T00:00:00Z"} for r in records]}
            ]
        }
    )
    for record in records:
        router.get(f"{OSV}/vulns/{record['id']}").respond(json=record)
    with httpx.Client() as client:
        return OsvSource(client, MemoryCache()).fetch(FetchRequest(packages=(package,))).findings


def test_cve_in_upstream_is_used_as_alias(router: respx.Router) -> None:
    (finding,) = fetch(
        router,
        NGINX,
        [distro_record("DEBIAN-CVE-2023-44487", "Debian:12", upstream=("CVE-2023-44487",))],
    )
    assert "CVE-2023-44487" in finding.all_ids
    assert finding.fixed_versions == ("1.22.1-9+deb12u2",)


def test_debian_unimportant_is_skipped(router: respx.Router) -> None:
    findings = fetch(
        router,
        NGINX,
        [
            distro_record("DEBIAN-CVE-1", "Debian:12", upstream=("CVE-1",), urgency="unimportant"),
            distro_record("DEBIAN-CVE-2", "Debian:12", upstream=("CVE-2",), urgency="high"),
            # A different release being unimportant does not hide this one.
            distro_record("DEBIAN-CVE-3", "Debian:12", upstream=("CVE-3",)),
        ],
    )
    assert [f.advisory_id for f in findings] == ["DEBIAN-CVE-2", "DEBIAN-CVE-3"]


def test_ubuntu_lts_suffix_still_matches_the_package(router: respx.Router) -> None:
    ubuntu = PackageRef(ecosystem="Ubuntu:22.04", name="nginx", version="1.18.0-6ubuntu14")
    (finding,) = fetch(
        router, ubuntu, [distro_record("UBUNTU-CVE-1", "Ubuntu:22.04:LTS", upstream=("CVE-1",))]
    )
    assert finding.fixed_versions == ("1.22.1-9+deb12u2",)
    assert finding.cvss  # taken from the matching entry, not lost


def test_parse_package_list() -> None:
    parsed = parse_package_list(
        "Debian:12", "# comment\n\nnginx 1.22.1-9\nopenssl 3.0.9-1\nnginx 1.22.1-10\n"
    )
    assert [(p.name, p.version) for p in parsed] == [("nginx", "1.22.1-10"), ("openssl", "3.0.9-1")]


@pytest.mark.parametrize(
    ("text", "problem"),
    [
        ("nginx\n", "dòng 1: cần dạng"),
        ("nginx 1.0 extra\n", "dòng 1"),
        ("ok 1.0\nbad >=1.0\n", "dòng 2"),
        ("# only a comment\n", "trống"),
    ],
)
def test_parse_package_list_errors(text: str, problem: str) -> None:
    with pytest.raises(EditError, match=problem):
        parse_package_list("Debian:12", text)


def test_import_through_the_web_page(site: Site) -> None:  # noqa: F811
    listing = "\n".join(f"pkg{i} 1.{i}-1" for i in range(600))
    response = site.post(
        "import_packages",
        project="vm-web-01",
        ecosystem="Debian:12",
        text="nginx 1.22.1-9\n" + listing,
    )
    assert "Đã nhập vào vm-web-01: thêm 601" in site.client.get(response.headers["location"]).text

    # Importing again updates versions and adds nothing, and never removes.
    again = site.post(
        "import_packages", project="vm-web-01", ecosystem="Debian:12", text="nginx 1.22.1-10\n"
    )
    assert "thêm 0, cập nhật version 1" in site.client.get(again.headers["location"]).text
    watchlist = YamlInventory(Path(site.path) / "watchlist.yml").load()
    vm = next(p for p in watchlist.projects if p.name == "vm-web-01")
    assert len(vm.packages) == 601
    assert {p.name: p.version for p in vm.packages}["nginx"] == "1.22.1-10"
    assert len(watchlist.projects) == 2  # the original project is untouched

    bad = site.post("import_packages", project="vm", ecosystem="Debian", text="nginx 1.0\n")
    assert "err=" in bad.headers["location"]
    assert json.dumps(ENV) and len(YamlInventory(site.path / "watchlist.yml").load().projects) == 2
