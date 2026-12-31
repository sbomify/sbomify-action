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
from unittest.mock import patch

import pytest
import requests
from packageurl import PackageURL

import sbomify_action._enrichment.sources.license_db as mod
from sbomify_action._enrichment import cache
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


# --- a release that cannot be reached -------------------------------------


class _FailingSession(_Session):
    """Answers with an exception where the route is one."""

    def get(self, url, **kwargs):
        response = super().get(url, **kwargs)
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
def test_a_failed_download_is_tried_once_and_not_stored(ask, failure):
    urls, stored = ask({_sbom_tools_url(tools_release()): failure})
    assert urls == [_sbom_tools_url(tools_release()), mod.GITHUB_RELEASES_API]
    assert stored == [(False, None)] * 3


def test_releases_that_cannot_be_listed_are_asked_once_and_not_stored(ask):
    urls, stored = ask({mod.GITHUB_RELEASES_API: _Resp(403)})
    assert urls == [_sbom_tools_url(tools_release()), mod.GITHUB_RELEASES_API]
    assert stored == [(False, None)] * 3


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
