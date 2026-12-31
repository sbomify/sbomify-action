"""A source that could not be asked has said nothing about a package.

The registry stores what a source returns, a "no metadata" for a day. So every
source has to tell the two apart, and only an answer may be stored.
"""

import json
from unittest.mock import Mock

import pytest
import requests
from packageurl import PackageURL

from sbomify_action._enrichment import cache
from sbomify_action._enrichment.enricher import clear_all_caches
from sbomify_action._enrichment.registry import SourceRegistry
from sbomify_action._enrichment.sources import (
    ClearlyDefinedSource,
    CratesIOSource,
    DebianSource,
    DepsDevSource,
    EcosystemsSource,
    PubDevSource,
    PyPISource,
    RepologySource,
)

SOURCES = [
    (ClearlyDefinedSource, "pkg:npm/lib@1"),
    (CratesIOSource, "pkg:cargo/lib@1.0.0"),
    (DebianSource, "pkg:deb/debian/lib@1"),
    (DepsDevSource, "pkg:npm/lib@1"),
    (EcosystemsSource, "pkg:npm/lib@1"),
    (PubDevSource, "pkg:pub/lib@1"),
    (PyPISource, "pkg:pypi/lib@1"),
    (RepologySource, "pkg:rpm/redhat/lib@1"),
]
each_source = pytest.mark.parametrize(("source", "purl"), SOURCES, ids=[source.__name__ for source, _ in SOURCES])


@pytest.fixture(autouse=True)
def stored(tmp_path, monkeypatch):
    monkeypatch.setenv("SBOMIFY_CACHE_DIR", str(tmp_path))
    monkeypatch.delenv("SBOMIFY_ENRICHMENT_CACHE")
    cache.close()
    clear_all_caches()
    yield
    clear_all_caches()


def _response(status: int = 200, body: object = None) -> Mock:
    response = Mock(status_code=status)
    response.json.return_value = body
    return response


def _ask(source, purl: str, *answers: object) -> tuple[bool, object]:
    """What is stored for the package after the source was asked about it."""
    package = PackageURL.from_string(purl)
    registry = SourceRegistry()
    registry.register(source())
    session = Mock(spec=requests.Session)
    session.get.side_effect = answers
    assert registry.fetch_metadata(package, session) is None
    assert session.get.called
    return cache.get(source().name, package.to_string())


@each_source
@pytest.mark.parametrize("status", [400, 401, 403, 429, 500, 502, 503, 504])
def test_a_status_that_is_no_answer_is_not_stored(source, purl, status):
    assert _ask(source, purl, _response(status)) == (False, None)


@each_source
@pytest.mark.parametrize(
    "error",
    [requests.exceptions.Timeout(), requests.exceptions.ConnectionError(), requests.exceptions.ChunkedEncodingError()],
    ids=lambda e: type(e).__name__,
)
def test_a_broken_connection_is_not_stored(source, purl, error):
    assert _ask(source, purl, error) == (False, None)


@each_source
def test_an_error_page_is_not_stored(source, purl):
    page = _response()
    page.json.side_effect = json.JSONDecodeError("no JSON", "<html>", 0)
    assert _ask(source, purl, page) == (False, None)


@each_source
def test_a_package_the_source_does_not_have_is_stored(source, purl):
    """Two answers: some sources ask for the latest version when there is none of the one asked for."""
    assert _ask(source, purl, _response(404), _response(404)) == (True, None)


@pytest.mark.parametrize("source, purl", [(PyPISource, "pkg:pypi/lib@1"), (DebianSource, "pkg:deb/debian/lib@1")])
def test_a_failure_to_ask_for_the_latest_version_is_not_stored(source, purl):
    assert _ask(source, purl, _response(404), _response(503)) == (False, None)


def test_only_a_missing_package_is_stored_of_the_errors_debian_puts_in_the_body():
    assert _ask(DebianSource, "pkg:deb/debian/lib@1", _response(body={"error": 500})) == (False, None)
    missing = _response(body={"error": 404})
    assert _ask(DebianSource, "pkg:deb/debian/lib@1", missing, missing) == (True, None)
