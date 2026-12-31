"""Several packages are looked up at a time, and the document does not show it."""

import json
import random
import subprocess
import sys
import threading
import time
from unittest.mock import Mock, patch

import pytest
from packageurl import PackageURL

from sbomify_action._enrichment import sanitization
from sbomify_action._enrichment.enricher import Enricher, clear_all_caches
from sbomify_action._enrichment.exceptions import TransientSourceError
from sbomify_action._enrichment.metadata import NormalizedMetadata
from sbomify_action._enrichment.registry import FAILURE_LIMIT, SourceRegistry
from sbomify_action._enrichment.session import PARALLEL_REQUESTS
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
from sbomify_action.console import reset_audit_trail
from sbomify_action.enrichment import enrich_sbom


class _Source:
    """Answers after a random time, and keeps for which packages it was asked."""

    def __init__(self, name, priority, seed, answer, max_parallel=PARALLEL_REQUESTS):
        self.name, self.priority, self.answer, self.max_parallel = name, priority, answer, max_parallel
        self.random, self.asked = random.Random(seed), []

    def supports(self, purl):
        return True

    def fetch(self, purl, session):
        self.asked.append(purl.name)
        time.sleep(self.random.random() / 200)
        return self.answer(int(purl.name.removeprefix("lib")))


def _registry(*sources):
    registry = SourceRegistry()
    for source in sources:
        registry.register(source)
    return registry


def _first(number):
    if number % 7 == 3:
        raise TransientSourceError("busy")
    return NormalizedMetadata(description=f"about {number}", source="first") if number % 3 else None


def _second(number):
    return NormalizedMetadata(description="other", licenses=["MIT"], supplier=f"by {number}", source="second")


def test_the_document_is_the_same_whichever_answer_comes_first(tmp_path):
    components = [
        {"type": "library", "name": f"lib{i}", "bom-ref": f"lib{i}", "purl": f"pkg:npm/lib{i}@1"} for i in range(40)
    ]
    document = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": "urn:uuid:3e671687-395b-41f5-a30f-a58921a69b79",
        "version": 1,
        "metadata": {"timestamp": "2024-01-01T00:00:00Z"},
        "components": components,
    }
    source, output = tmp_path / "sbom.json", tmp_path / "enriched.json"
    source.write_text(json.dumps(document), encoding="utf-8")

    written = set()
    for seed, parallel in [(0, 1), (1, PARALLEL_REQUESTS), (2, PARALLEL_REQUESTS), (3, PARALLEL_REQUESTS)]:
        registry = _registry(_Source("first", 1, seed, _first, parallel), _Source("second", 2, seed, _second, parallel))
        with patch("sbomify_action._enrichment.enricher.create_default_registry", return_value=registry):
            enrich_sbom(str(source), str(output))
        written.add(output.read_bytes())

    assert len(written) == 1
    assert b"about 37" in written.pop()


def test_when_a_source_is_given_up_on_does_not_depend_on_timing():
    def down_from_the_third_on(number):
        if number >= 3:
            raise TransientSourceError("down")
        return _second(number)

    purls = [PackageURL.from_string(f"pkg:npm/lib{i}@1") for i in range(60)]
    outcomes = set()
    for seed in range(4):
        clear_all_caches()
        source = _Source("down", 1, seed, down_from_the_third_on)
        found = _registry(source).fetch_all(purls, Mock())
        assert [metadata is not None for metadata in found] == [True] * 3 + [False] * 57
        outcomes.add(tuple(sorted(source.asked)))

    assert len(outcomes) == 1
    assert len(outcomes.pop()) == 3 + FAILURE_LIMIT + PARALLEL_REQUESTS - 1


def test_the_audit_trail_has_what_other_threads_changed_in_the_order_of_the_packages(monkeypatch):
    def get(url, **kwargs):
        number = int(url.split("/lib")[1].split("/")[0])
        time.sleep(random.random() / 100)
        # Every third package comes from the same repository, which is one entry.
        repository = f"https://github.com/x/{number if number % 3 else 'shared'}"
        info = {"summary": "s", "project_urls": {"Source": repository}}
        return Mock(status_code=200, **{"json.return_value": {"info": info}})

    purls = [PackageURL.from_string(f"pkg:pypi/lib{i}@1") for i in range(20)]
    trails = []
    for parallel in (1, PARALLEL_REQUESTS, PARALLEL_REQUESTS):
        clear_all_caches()
        monkeypatch.setattr(sanitization, "_logged_vcs_normalizations", set())
        monkeypatch.setattr(PyPISource, "max_parallel", parallel)
        trail = reset_audit_trail()
        found = _registry(PyPISource()).fetch_all(purls, Mock(get=get))
        assert all(metadata.repository_url.startswith("git+https://") for metadata in found)
        trails.append([(entry.field, entry.old_value, entry.new_value) for entry in trail.entries])

    assert trails[0] == trails[1] == trails[2]
    assert len(trails[0]) == 14
    assert ("vcs.url", "https://github.com/x/1", "git+https://github.com/x/1") in trails[0]


@pytest.mark.parametrize(
    ("source", "purl", "parallel"),
    [
        (ClearlyDefinedSource, "pkg:npm/lib@1", PARALLEL_REQUESTS),
        (DebianSource, "pkg:deb/debian/lib@1", PARALLEL_REQUESTS),
        (DepsDevSource, "pkg:npm/lib@1", PARALLEL_REQUESTS),
        (EcosystemsSource, "pkg:npm/lib@1", PARALLEL_REQUESTS),
        (PubDevSource, "pkg:pub/lib@1", PARALLEL_REQUESTS),
        (PyPISource, "pkg:pypi/lib@1", PARALLEL_REQUESTS),
        # Their operators ask for one request a second.
        (CratesIOSource, "pkg:cargo/lib@1.0.0", 1),
        (RepologySource, "pkg:rpm/redhat/lib@1", 1),
    ],
)
def test_how_many_requests_a_service_gets_at_a_time(source, purl, parallel):
    clear_all_caches()
    together = threading.Barrier(parallel)
    running, most = [], []

    def get(url, **kwargs):
        running.append(url)
        most.append(len(running))
        # Every request waits for the others, so this ends only if there are that many at once.
        together.wait(timeout=10)
        running.pop()
        return Mock(status_code=404)

    package = PackageURL.from_string(purl)
    packages = [package._replace(name=f"lib{i}") for i in range(PARALLEL_REQUESTS * 2)]
    _registry(source()).fetch_all(packages, Mock(get=get))

    assert max(most) == parallel
    assert len(most) >= len(packages)
    assert not together.broken


def test_licences_can_be_read_by_several_threads_from_the_start():
    """Built on first use, the table of licences is seen half full by the other threads."""
    check = "from sbomify_action._enrichment import license_utils as l; assert l._spdx_licensing.advanced_tokenizer"
    subprocess.run([sys.executable, "-c", check], check=True)


def test_a_package_is_looked_up_once_however_often_it_is_there():
    source = _Source("one", 1, 0, _second)
    with Enricher(_registry(source)) as enricher:
        found = enricher.fetch_all_metadata(["pkg:npm/lib1@1", "pkg:npm/lib1@1", "pkg:NPM/lib1@1", "no purl"])
    assert source.asked == ["lib1"]
    assert found["pkg:npm/lib1@1"] is found["pkg:NPM/lib1@1"]
    assert found["pkg:npm/lib1@1"].supplier == "by 1"
    assert found["no purl"] is None
