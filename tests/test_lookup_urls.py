"""The name and version of a package stay the segment of the URL they were put in."""

from unittest.mock import Mock, patch

import pytest
import requests
from packageurl import PackageURL

from sbomify_action._enrichment.enricher import clear_all_caches
from sbomify_action._enrichment.sources import (
    ClearlyDefinedSource,
    CratesIOSource,
    DebianSource,
    DepsDevSource,
    PubDevSource,
    RepologySource,
)
from sbomify_action._hash_enrichment.parsers.platformio import _fetch_sha256
from sbomify_action._platformio import InstalledLibrary

CRATES = "https://crates.io/api/v1/crates"
DEBIAN = "https://sources.debian.org/api/info/package"
PUBDEV = "https://pub.dev/api/packages"
REPOLOGY = "https://repology.org/api/v1/project"
PLATFORMIO = "https://api.registry.platformio.org/v3/packages"


@pytest.fixture(autouse=True)
def nothing_remembered():
    clear_all_caches()
    yield
    clear_all_caches()


def _sent(get: Mock) -> list[str | None]:
    """The URLs as they go out, which is after requests and urllib3 have normalized them."""
    return [requests.Request("GET", call.args[0]).prepare().url for call in get.call_args_list]


def _asked(source, purl: PackageURL) -> list[str | None]:
    session = Mock()
    session.get.return_value.status_code = 404
    source().fetch(purl, session)
    return _sent(session.get)


@pytest.mark.parametrize(
    "source, purl, url",
    [
        (CratesIOSource, "pkg:cargo/serde_json@1.0.0-rc.1%2Bbuild.5", f"{CRATES}/serde_json/1.0.0-rc.1+build.5"),
        (CratesIOSource, "pkg:cargo/serde", f"{CRATES}/serde"),
        (DebianSource, "pkg:deb/debian/libstdc%2B%2B6@1:12.2.0-14%2Bdeb12u1~1", f"{DEBIAN}/libstdc++6/1:12.2.0-14+deb12u1~1/"),
        (PubDevSource, "pkg:pub/http@1.2.0", f"{PUBDEV}/http"),
        (RepologySource, "pkg:rpm/redhat/gtk%2B@3", f"{REPOLOGY}/gtk+"),
    ],
)  # fmt: skip
def test_an_ordinary_name_is_sent_as_it_is(source, purl, url):
    assert _asked(source, PackageURL.from_string(purl))[0] == url


ODD = "a/../b?c#d%2F"
QUOTED = "a%2F..%2Fb%3Fc%23d%252F"


@pytest.mark.parametrize(
    "source, purl, url",
    [
        (CratesIOSource, PackageURL("cargo", name=ODD, version=ODD), f"{CRATES}/{QUOTED}/{QUOTED}"),
        (CratesIOSource, PackageURL("cargo", name=ODD), f"{CRATES}/{QUOTED}"),
        (DebianSource, PackageURL("deb", "debian", ODD, ODD), f"{DEBIAN}/{QUOTED}/{QUOTED}/"),
        # PackageURL leaves only letters, digits and underscores in the name of a Dart package
        (PubDevSource, PackageURL("pub", name=ODD, version="1"), f"{PUBDEV}/a____b_c_d_2f"),
        (RepologySource, PackageURL("rpm", "redhat", ODD, "1"), f"{REPOLOGY}/{QUOTED}"),
    ],
)
def test_no_name_or_version_leads_to_another_address(source, purl, url):
    assert _asked(source, purl)[0] == url


@pytest.mark.parametrize("step", [".", ".."])
@pytest.mark.parametrize(
    "source, type_, namespace",
    [
        (ClearlyDefinedSource, "npm", None),
        (CratesIOSource, "cargo", None),
        (DebianSource, "deb", "debian"),
        (DepsDevSource, "npm", None),
        (RepologySource, "rpm", "redhat"),
    ],
)
def test_a_step_in_the_path_is_not_asked_for(source, type_, namespace, step):
    session = Mock()
    with pytest.raises(requests.exceptions.InvalidURL):
        source().fetch(PackageURL(type_, namespace, name=step, version="1"), session)
    session.get.assert_not_called()


def test_platformio_libraries_are_asked_for_by_name_too():
    with patch("sbomify_action._hash_enrichment.parsers.platformio.requests.get") as get:
        get.return_value.status_code = 404
        _fetch_sha256(InstalledLibrary(name="Adafruit BusIO", version="1.2.3", owner="adafruit"))
        _fetch_sha256(InstalledLibrary(name=ODD, version="1.2.3", owner="acme"))
        assert _fetch_sha256(InstalledLibrary(name="..", version="1.2.3", owner="acme")) is None

    assert _sent(get) == [f"{PLATFORMIO}/adafruit/library/Adafruit%20BusIO", f"{PLATFORMIO}/acme/library/{QUOTED}"]
