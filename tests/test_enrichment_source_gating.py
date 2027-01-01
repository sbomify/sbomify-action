"""A source is worth a network call only if it can fill something missing.

The early stop needed *all three* core fields -- description, licenses,
supplier -- before it would stop asking. clearlydefined sits at priority 75
and can essentially only supply licences, so it was consulted whenever
`description` or `supplier` was missing, neither of which it can supply,
and its licence arrived redundant.

Across a 251-project run that filled the persistent cache with 1,178
clearlydefined entries, 1,020 of them holding real licence data, while
contributing zero fields to the finished SBOMs. Those lookups are not free:
a cold one runs to a 25-second upstream deadline, and five consecutive
failures latch the source off for the rest of the run -- so the wasted calls
were also spending the budget that should have been there when licences
really were missing.
"""

from unittest.mock import Mock

import pytest
import requests
from packageurl import PackageURL

from sbomify_action._enrichment.metadata import NormalizedMetadata
from sbomify_action._enrichment.registry import EXCLUDE_ENV_VAR, SourceRegistry, _can_contribute, _still_missing
from sbomify_action._enrichment.sources import PURLSource, clearlydefined


class _Source:
    def __init__(self, name, priority, returns, provides=None):
        self._name, self._priority, self._returns = name, priority, returns
        self._provides = provides
        self.called = False

    name = property(lambda self: self._name)
    priority = property(lambda self: self._priority)

    @property
    def provides(self):
        return self._provides

    def supports(self, _purl):
        return True

    def fetch(self, _purl, _session):
        self.called = True
        return self._returns


PURL = PackageURL.from_string("pkg:maven/org.example/thing@1.0.0")


def _registry(*sources):
    registry = SourceRegistry()
    for source in sources:
        registry.register(source)
    return registry


def test_a_licence_only_source_is_skipped_when_the_licence_is_present(monkeypatch):
    """The clearlydefined case: consulted for gaps it cannot fill."""
    monkeypatch.setattr("sbomify_action._enrichment.registry.cache.get", lambda *_a: (False, None))
    monkeypatch.setattr("sbomify_action._enrichment.registry.cache.set", lambda *_a: None)

    primary = _Source("deps.dev", 30, NormalizedMetadata(licenses=["MIT"], source="deps.dev"))
    licence_only = _Source(
        "clearlydefined.io", 75, NormalizedMetadata(licenses=["MIT"]), provides=frozenset({"licenses"})
    )

    _registry(primary, licence_only).fetch_metadata(PURL, requests.Session())

    assert primary.called
    assert not licence_only.called, "nothing it supplies was missing"


def test_it_is_still_consulted_when_the_licence_is_missing(monkeypatch):
    """Which is the case it exists for, and where the JVM needs it.

    36% of Java components in the survey carried no licence at all.
    """
    monkeypatch.setattr("sbomify_action._enrichment.registry.cache.get", lambda *_a: (False, None))
    monkeypatch.setattr("sbomify_action._enrichment.registry.cache.set", lambda *_a: None)

    primary = _Source("deps.dev", 30, NormalizedMetadata(description="a thing", source="deps.dev"))
    licence_only = _Source(
        "clearlydefined.io", 75, NormalizedMetadata(licenses=["Apache-2.0"]), provides=frozenset({"licenses"})
    )

    result = _registry(primary, licence_only).fetch_metadata(PURL, requests.Session())

    assert licence_only.called, "the licence was missing; this is exactly when to ask"
    assert result is not None and result.licenses == ["Apache-2.0"]


def test_a_source_that_declares_nothing_is_always_consulted(monkeypatch):
    """Undeclared means unknown, which must behave as it always did."""
    monkeypatch.setattr("sbomify_action._enrichment.registry.cache.get", lambda *_a: (False, None))
    monkeypatch.setattr("sbomify_action._enrichment.registry.cache.set", lambda *_a: None)

    primary = _Source("deps.dev", 30, NormalizedMetadata(licenses=["MIT"], source="deps.dev"))
    undeclared = _Source("ecosyste.ms", 40, NormalizedMetadata(description="x"))

    _registry(primary, undeclared).fetch_metadata(PURL, requests.Session())

    assert undeclared.called


def test_still_missing_reports_unfilled_fields():
    assert "licenses" in _still_missing(None)
    filled = NormalizedMetadata(licenses=["MIT"], description="d", supplier="s")
    missing = _still_missing(filled)
    assert "licenses" not in missing
    assert "homepage" in missing


LINKS = {"homepage": "https://a.example", "repository_url": "https://github.com/a/a"}


@pytest.mark.parametrize(
    "known, requests_sent",
    [
        ({**LINKS, "licenses": ["MIT"]}, 0),
        ({"licenses": ["MIT"], "homepage": "https://a.example"}, 1),
        (LINKS, 1),
        # Known by its text alone, so its id is still to be found
        ({**LINKS, "licenses": ["LicenseRef-a"], "license_texts": {"LicenseRef-a": "Permission is granted"}}, 1),
    ],
)
def test_clearlydefined_is_asked_only_for_what_it_can_add(known, requests_sent):
    clearlydefined.clear_cache()
    session = Mock()
    session.get.return_value.status_code = 404
    primary = _Source("deps.dev", 40, NormalizedMetadata(source="deps.dev", supplier="Maven Central", **known))

    _registry(primary, clearlydefined.ClearlyDefinedSource()).fetch_metadata(PURL, session)

    assert session.get.call_count == requests_sent


SCOPED = "pkg:npm/%40acme/ui@1.0"
PLAIN = "pkg:npm/acme-tools@1.0"
SYSTEM = "pkg:deb/debian/lib@1"
HOSTED = "pkg:npm/lib@1?repository_url=https://npm.corp.example/"


@pytest.mark.parametrize(
    "exclude, asked",
    [
        ("", [SCOPED, PLAIN, SYSTEM, HOSTED]),
        (" , ", [SCOPED, PLAIN, SYSTEM, HOSTED]),
        ("pkg:npm/@acme/", [PLAIN, SYSTEM, HOSTED]),
        ("pkg:npm/%40Acme/*, debian", [PLAIN, HOSTED]),
        ("pkg:npm/*tools\npkg:npm/@acme/ui", [SYSTEM, HOSTED]),
        ("npm.corp.example", [SCOPED, PLAIN, SYSTEM]),
    ],
)
def test_no_service_is_asked_about_an_excluded_package(monkeypatch, exclude, asked):
    monkeypatch.setenv(EXCLUDE_ENV_VAR, exclude)
    service = Mock(priority=1, max_parallel=1, provides=None, local=False)
    service.name = "service"
    service.fetch.return_value = None
    purls = [PackageURL.from_string(purl) for purl in (SCOPED, PLAIN, SYSTEM, HOSTED)]

    found = _registry(service, PURLSource()).fetch_all(purls, Mock())

    assert [call.args[0] for call in service.fetch.call_args_list] == [PackageURL.from_string(purl) for purl in asked]
    # What ships with the action needs no service
    assert [bool(metadata) for metadata in found] == [False, False, True, False]


@pytest.mark.parametrize(
    "name, purl",
    [
        ("my_internal_pkg", "pkg:pypi/my_internal_pkg@1.0"),
        ("pkg:pypi/My.Internal_Pkg@1.0", "pkg:pypi/my-internal-pkg@1.0"),
        ("my__internal_*", "pkg:pypi/my-internal-pkg@1.0"),
        ("acme-ui", "pkg:pub/acme_ui@1.0"),
    ],
)
def test_a_package_is_excluded_however_its_name_is_written(monkeypatch, caplog, name, purl):
    monkeypatch.setenv(EXCLUDE_ENV_VAR, f"{name}, acme-tpyo")
    service = _Source("service", 1, NormalizedMetadata(description="a public package"))

    with caplog.at_level("INFO"):
        found = _registry(service).fetch_all([PackageURL.from_string(purl)], Mock())

    assert found == [None] and not service.called
    assert f"No package here matches acme-tpyo in {EXCLUDE_ENV_VAR}" in caplog.text


def test_can_contribute_is_permissive_without_a_declaration():
    class Bare:
        name = "bare"

    assert _can_contribute(Bare(), {"licenses"})
    assert _can_contribute(Bare(), set())


@pytest.fixture
def no_cache(monkeypatch):
    monkeypatch.setattr("sbomify_action._enrichment.registry.cache.get", lambda *_a: (False, None))
    monkeypatch.setattr("sbomify_action._enrichment.registry.cache.set", lambda *_a: None)


#: What PyPI has for a package that states its licence as the full text: everything but its id.
FULL_TEXT = NormalizedMetadata(
    description="a thing",
    supplier="PyPI",
    licenses=["LicenseRef-Custom-1"],
    license_texts={"LicenseRef-Custom-1": "Permission is granted"},
    source="pypi.org",
)


def test_a_licence_text_does_not_keep_the_next_source_from_naming_it(no_cache):
    pypi = _Source("pypi.org", 10, FULL_TEXT)
    silent = _Source("ecosyste.ms", 20, NormalizedMetadata(licenses=["non-standard"], source="ecosyste.ms"))
    depsdev = _Source("deps.dev", 40, NormalizedMetadata(licenses=["MIT"], source="deps.dev"))
    last = _Source("clearlydefined.io", 75, NormalizedMetadata(licenses=["ISC"], source="clearlydefined.io"))

    result = _registry(pypi, silent, depsdev, last).fetch_metadata(PURL, requests.Session())

    assert result.licenses == ["MIT"]
    assert result.field_sources["licenses"] == "deps.dev"
    assert not last.called, "the licence is known by now"


@pytest.mark.parametrize("others", [[], ["non-standard"], ["LicenseRef-scancode-x"]])
def test_a_licence_text_stays_when_no_source_can_name_it(others, no_cache):
    pypi = _Source("pypi.org", 10, FULL_TEXT)
    depsdev = _Source("deps.dev", 40, NormalizedMetadata(licenses=others, homepage="https://a.test", source="deps.dev"))

    result = _registry(pypi, depsdev).fetch_metadata(PURL, requests.Session())

    assert result.licenses == FULL_TEXT.licenses
    assert result.license_texts == FULL_TEXT.license_texts
    assert result.homepage == "https://a.test"
