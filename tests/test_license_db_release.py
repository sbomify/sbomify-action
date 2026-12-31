"""Where the license databases are downloaded from.

sbom-tools builds and publishes them now, under the same release tag as the
bundles, so a build fetches the databases from the sbom-tools release it pins.
Until that release carries them, the sbomify-action releases that always have
are the fallback.
"""

import gzip
import io
import json
import os
import time
from collections.abc import Iterator
from unittest.mock import Mock, patch

import pytest
import requests
from packageurl import PackageURL

import sbomify_action._enrichment.sources.license_db as mod
from sbomify_action._enrichment import cache
from sbomify_action._enrichment.exceptions import OutOfTimeError
from sbomify_action._enrichment.registry import SourceRegistry
from sbomify_action.tool_manifest import tools_release

DB = {"metadata": {"distro": "alpine", "version": "3.20"}, "packages": {}}


def _gz(obj) -> bytes:
    buf = io.BytesIO()
    with gzip.GzipFile(fileobj=buf, mode="wb") as gz:
        gz.write(json.dumps(obj).encode())
    return buf.getvalue()


class _Resp:
    def __init__(self, status_code=200, content=b"", payload=None):
        self.status_code = status_code
        self.content = content
        self._payload = payload

    def raise_for_status(self):
        if self.status_code >= 400:
            raise AssertionError(f"unexpected HTTP {self.status_code}")

    def json(self):
        return self._payload


class _Session:
    def __init__(self, routes):
        self.routes = routes
        self.urls = []

    def get(self, url, params=None, timeout=None, headers=None):
        self.urls.append(url)
        return self.routes.get(url, _Resp(404))


def _sbom_tools_url(release, filename="alpine-3.20.json.gz"):
    return f"https://github.com/sbomify/sbom-tools/releases/download/{release}/{filename}"


def setup_function():
    mod.clear_cache()


def teardown_function():
    mod.clear_cache()


def test_downloads_from_the_pinned_sbom_tools_release(tmp_path):
    with patch.dict(os.environ, {}, clear=True):
        url = _sbom_tools_url(tools_release())
        session = _Session({url: _Resp(content=_gz(DB))})
        db = mod.LicenseDBSource(cache_dir=tmp_path)._download_from_release("alpine", "3.20", session)

    assert db == DB
    # Found, so the rate-limited releases API is never asked.
    assert session.urls == [url]


def test_a_master_image_fetches_from_rolling(tmp_path):
    with patch.dict(os.environ, {"SBOMIFY_GITHUB_ACTION_VCS_REF": "master"}, clear=True):
        url = _sbom_tools_url("rolling")
        session = _Session({url: _Resp(content=_gz(DB))})
        db = mod.LicenseDBSource(cache_dir=tmp_path)._download_from_release("alpine", "3.20", session)

    assert db == DB
    assert session.urls == [url]


def test_falls_back_to_sbomify_action_releases(tmp_path):
    legacy = "https://github.com/sbomify/sbomify-action/releases/download/v26.10.3/alpine-3.20.json.gz"
    releases = [{"tag_name": "v26.10.3", "assets": [{"name": "alpine-3.20.json.gz", "browser_download_url": legacy}]}]
    with patch.dict(os.environ, {}, clear=True):
        session = _Session(
            {
                mod.GITHUB_RELEASES_API: _Resp(payload=releases),
                legacy: _Resp(content=_gz(DB)),
            }
        )
        db = mod.LicenseDBSource(cache_dir=tmp_path)._download_from_release("alpine", "3.20", session)

    assert db == DB
    assert session.urls == [_sbom_tools_url(tools_release()), mod.GITHUB_RELEASES_API, legacy]


@pytest.mark.parametrize("token", ["GITHUB_TOKEN", "GH_TOKEN"])
@pytest.mark.parametrize(
    "api_url, sent",
    [
        (None, True),
        ("", True),
        ("https://api.github.com", True),
        ("https://api.github.com/", True),
        ("https://github.corp.example/api/v3", False),
        ("https://api.github.com.corp.example", False),
    ],
)
def test_the_releases_are_listed_with_a_token_of_github_only(token, api_url, sent, tmp_path, monkeypatch):
    for name in ("GITHUB_TOKEN", "GH_TOKEN", "GITHUB_API_URL"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv(token, "ghs_example")
    if api_url is not None:
        monkeypatch.setenv("GITHUB_API_URL", api_url)
    session = Mock()
    session.get.return_value = _Resp(payload=[])

    assert mod.LicenseDBSource(cache_dir=tmp_path)._get_release_assets(session) == {}

    assert ("Authorization" in session.get.call_args.kwargs["headers"]) is sent


# --- a release that cannot be reached -------------------------------------


class _FailingSession(_Session):
    """Answers with an exception where the route is one, and with one after the other where it has several."""

    def get(self, url, **kwargs):
        response = super().get(url, **kwargs)
        if isinstance(response, Iterator):
            response = next(response)
        if isinstance(response, Exception):
            raise response
        return response


@pytest.fixture
def ask(tmp_path, monkeypatch):
    """Look packages up in what `routes` answers. Gives the URLs asked for and what was stored."""
    monkeypatch.setenv("SBOMIFY_CACHE_DIR", str(tmp_path))
    monkeypatch.delenv("SBOMIFY_ENRICHMENT_CACHE")
    cache.close()

    def ask(routes):
        registry = SourceRegistry()
        registry.register(mod.LicenseDBSource(cache_dir=tmp_path / "db"))
        session = _FailingSession(routes)
        purls = [PackageURL.from_string(f"pkg:apk/alpine/lib{i}@1?distro=3.20") for i in range(3)]
        for purl in purls:
            registry.fetch_metadata(purl, session)
        return session.urls, [cache.get("license-db", purl.to_string()) for purl in purls]

    yield ask
    cache.close()


@pytest.mark.parametrize(
    "failure",
    [requests.exceptions.ConnectTimeout(), _Resp(503), _Resp(content=b"<html>")],
    ids=["timeout", "503", "page"],
)
def test_a_failed_download_is_given_up_once_in_a_run_and_not_stored(ask, failure):
    urls, stored = ask({_sbom_tools_url(tools_release()): failure})
    assert urls == [_sbom_tools_url(tools_release()), mod.GITHUB_RELEASES_API] * mod.DOWNLOAD_ATTEMPTS
    assert stored == [(False, None)] * 3


def test_releases_that_cannot_be_listed_are_given_up_once_in_a_run_and_not_stored(ask):
    urls, stored = ask({mod.GITHUB_RELEASES_API: _Resp(403)})
    assert urls == [_sbom_tools_url(tools_release()), mod.GITHUB_RELEASES_API] * mod.DOWNLOAD_ATTEMPTS
    assert stored == [(False, None)] * 3


def test_a_hiccup_does_not_cost_the_image_its_licences(ask):
    """The list of releases is asked for a moment after the download failed, so the same hiccup hits both."""
    database = {
        "packages": {f"pkg:apk/alpine/lib{i}@1?distro=3.20": {"name": f"lib{i}", "spdx": "MIT"} for i in (0, 2)}
    }
    download = iter([requests.exceptions.ConnectionError(), _Resp(content=_gz(database))])
    urls, stored = ask({_sbom_tools_url(tools_release()): download, mod.GITHUB_RELEASES_API: _Resp(403)})
    assert urls == [_sbom_tools_url(tools_release()), mod.GITHUB_RELEASES_API, _sbom_tools_url(tools_release())]
    assert [metadata and metadata.licenses for _, metadata in stored] == [["MIT"], None, ["MIT"]]


def test_a_database_that_cannot_be_had_does_not_switch_off_the_others(tmp_path, caplog):
    """The one of the second distribution is on disk and needs no request."""
    with gzip.open(tmp_path / "ubuntu-24.04.json.gz", "wt") as f:
        json.dump({"packages": {f"pkg:deb/ubuntu/u{i}@1": {"name": f"u{i}", "spdx": "MIT"} for i in range(10)}}, f)
    registry = SourceRegistry()
    registry.register(mod.LicenseDBSource(cache_dir=tmp_path))
    purls = [f"pkg:apk/alpine/a{i}@1?distro=3.20" for i in range(6)]
    purls += [f"pkg:deb/ubuntu/u{i}@1?distro=ubuntu-24.04" for i in range(10)]
    session = _FailingSession({_sbom_tools_url(tools_release()): _Resp(503), mod.GITHUB_RELEASES_API: _Resp(403)})
    found = registry.fetch_all([PackageURL.from_string(purl) for purl in purls], session)

    assert [bool(metadata) for metadata in found] == [False] * 6 + [True] * 10
    # One line for all of them.
    assert caplog.text.count("No answer from license-db") == 1
    assert "No answer from license-db for a0 and 5 other package(s)" in caplog.text


def test_a_database_nobody_publishes_is_an_answer(ask):
    urls, stored = ask({mod.GITHUB_RELEASES_API: _Resp(payload=[])})
    assert urls == [_sbom_tools_url(tools_release()), mod.GITHUB_RELEASES_API]
    assert stored == [(True, None)] * 3


def test_the_earlier_releases_are_still_used_when_sbom_tools_is_down(ask):
    legacy = "https://github.com/sbomify/sbomify-action/releases/download/v26.10.3/alpine-3.20.json.gz"
    releases = [{"tag_name": "v26.10.3", "assets": [{"name": "alpine-3.20.json.gz", "browser_download_url": legacy}]}]
    database = {"packages": {"pkg:apk/alpine/lib1@1?distro=3.20": {"name": "lib1", "spdx": "MIT"}}}
    _, stored = ask(
        {
            _sbom_tools_url(tools_release()): requests.exceptions.ConnectionError(),
            mod.GITHUB_RELEASES_API: _Resp(payload=releases),
            legacy: _Resp(content=_gz(database)),
        }
    )
    assert [hit for hit, _ in stored] == [True] * 3
    assert stored[1][1].licenses == ["MIT"]


# --- a database that is on disk already -----------------------------------


NEW_DB = {"packages": {"pkg:apk/alpine/lib@1": {"name": "lib", "spdx": "MIT"}}}


@pytest.mark.parametrize(
    "days, published, used, requests_sent",
    [
        (29, _Resp(content=_gz(NEW_DB)), DB, 0),
        (31, _Resp(content=_gz(NEW_DB)), NEW_DB, 1),
        # And the old one is used if there is no newer one, after one attempt
        (31, _Resp(503), DB, 2),
        (31, OutOfTimeError("no time left"), DB, 2),
        (31, _Resp(404), DB, 2),
    ],
)
def test_an_old_database_is_replaced_when_there_is_a_newer_one(tmp_path, days, published, used, requests_sent):
    source = mod.LicenseDBSource(cache_dir=tmp_path)
    file = tmp_path / "alpine-3.20.json.gz"
    source._save_to_file(file, DB)
    written = time.time() - days * 24 * 3600
    os.utime(file, (written, written))
    session = _FailingSession({_sbom_tools_url(tools_release()): published, mod.GITHUB_RELEASES_API: _Resp(payload=[])})

    assert [source._load_database("alpine", "3.20", session) for _ in range(2)] == [used] * 2

    assert source._load_from_file(file) == used
    assert len(session.urls) == requests_sent
    assert os.listdir(tmp_path) == [file.name]
