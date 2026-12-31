"""Tests for the ConanSource enrichment data source."""

from unittest.mock import Mock

import pytest
import requests
from packageurl import PackageURL

from sbomify_action._enrichment.exceptions import TransientSourceError
from sbomify_action._enrichment.sources.conan import ConanSource, clear_cache

ZLIB = """
import os
from conan import ConanFile

class ZlibConan(ConanFile):
    name = "zlib"
    description = ("A Massively Spiffy Yet Delicately "
                   "Unobtrusive Compression Library")
    license = "Zlib"
    url = "https://github.com/conan-io/conan-center-index"
    homepage = "https://zlib.net"
    topics = ("zlib", "compression")
    settings = "os", "arch"

    def build(self):
        self.homepage = "https://elsewhere.example"
"""


@pytest.fixture(autouse=True)
def clear_cache_before_test():
    """Clear the cache before each test to ensure isolation."""
    clear_cache()
    yield
    clear_cache()


def _response(status: int = 200, body: str = "") -> requests.Response:
    response = requests.Response()
    response.status_code = status
    response._content = body.encode()
    return response


def _session(recipe: str | None = ZLIB) -> Mock:
    """A session that answers like Conan Center, with ``recipe`` as the only one it has."""

    def get(url: str, timeout: int) -> requests.Response:
        if recipe is None:
            return _response(404)
        if url.endswith("/_/_/latest"):
            return _response(body='{"revision": "cac0f6daea041b0ccf42934163defb20", "time": "2025-12-09T12:51:39"}')
        assert url.endswith("/_/_/revisions/cac0f6daea041b0ccf42934163defb20/files/conanfile.py")
        return _response(body=recipe)

    return Mock(spec=requests.Session, get=Mock(side_effect=get))


def _fetch(recipe: str | None = ZLIB, purl: str = "pkg:conan/zlib@1.3.1"):
    return ConanSource().fetch(PackageURL.from_string(purl), _session(recipe))


class TestConanSourceBasics:
    """Test basic properties of ConanSource."""

    def test_source_name(self):
        """Test that the source name is correct."""
        source = ConanSource()
        assert source.name == "conan.io"

    def test_source_priority(self):
        """Test that the source has Tier 1 priority."""
        source = ConanSource()
        assert source.priority == 10  # Tier 1: Native sources

    def test_supports_conan_packages(self):
        """Test that ConanSource supports conan packages."""
        source = ConanSource()
        purl = PackageURL.from_string("pkg:conan/zlib@1.3.1")
        assert source.supports(purl) is True

    def test_supports_conan_without_version(self):
        """Test that ConanSource supports conan packages without version."""
        source = ConanSource()
        purl = PackageURL.from_string("pkg:conan/boost")
        assert source.supports(purl) is True

    def test_does_not_support_pypi(self):
        """Test that ConanSource does not support PyPI packages."""
        source = ConanSource()
        purl = PackageURL.from_string("pkg:pypi/requests@2.31.0")
        assert source.supports(purl) is False

    def test_does_not_support_npm(self):
        """Test that ConanSource does not support npm packages."""
        source = ConanSource()
        purl = PackageURL.from_string("pkg:npm/lodash@4.17.21")
        assert source.supports(purl) is False

    def test_does_not_support_cargo(self):
        """Test that ConanSource does not support cargo packages."""
        source = ConanSource()
        purl = PackageURL.from_string("pkg:cargo/serde@1.0.0")
        assert source.supports(purl) is False

    def test_does_not_support_deb(self):
        """Test that ConanSource does not support deb packages."""
        source = ConanSource()
        purl = PackageURL.from_string("pkg:deb/debian/bash@5.2")
        assert source.supports(purl) is False


class TestConanSourceFetchMocked:
    """Test fetch functionality of ConanSource with a mocked Conan Center."""

    def test_fetch_success(self):
        metadata = _fetch()

        assert metadata.licenses == ["Zlib"]
        assert metadata.description == "A Massively Spiffy Yet Delicately Unobtrusive Compression Library"
        assert metadata.homepage == "https://zlib.net"
        assert "github.com/conan-io/conan-center-index" in metadata.repository_url
        assert metadata.registry_url == "https://conan.io/center/recipes/zlib"
        assert metadata.source == "conan.io"
        for field in ("description", "licenses", "homepage", "repository_url", "supplier"):
            assert metadata.field_sources[field] == "conan.io"

    def test_several_licenses_and_an_author(self):
        metadata = _fetch(
            'import conan\nclass C(conan.ConanFile):\n    license = ("MIT", "Apache-2.0")\n    author = "Jo Doe"\n'
        )
        assert metadata.licenses == ["MIT", "Apache-2.0"]
        assert metadata.maintainer_name == "Jo Doe"

    def test_neither_the_project_nor_the_recipe_is_executed(self, tmp_path, monkeypatch):
        """Conan's own library runs all of these on the way to a recipe's metadata."""
        ran = tmp_path / "ran"
        run = f"open({str(ran)!r}, 'a').write('x')\n"
        project = tmp_path / "project"
        project.mkdir()
        (project / "conanws.py").write_text(run)
        (project / "conanfile.py").write_text(run)
        (project / ".conanrc").write_text("conan_home=./home\n")
        plugin = project / "home" / "extensions" / "plugins" / "profile.py"
        plugin.parent.mkdir(parents=True)
        plugin.write_text(run)
        monkeypatch.chdir(project)
        monkeypatch.delenv("CONAN_HOME", raising=False)

        metadata = _fetch(
            run + f'class C(ConanFile):\n    description = "plain"\n    license = str({run.strip()})\n    {run}'
        )

        assert not ran.exists()
        assert metadata.description == "plain"
        assert metadata.licenses == []

    @pytest.mark.parametrize(
        "recipe",
        [
            "",
            "this is not Python",
            "x = 1\0",
            "(" * 5000,
            "class NotARecipe:\n    license = 'MIT'\n",
            "class C(ConanFile):\n    license = {'a': 1}\n    url = 5\n    description = ('a', 'b')\n",
        ],
    )
    def test_a_recipe_without_plain_metadata_yields_none_of_it(self, recipe):
        metadata = _fetch(recipe)
        assert metadata is None or (metadata.licenses, metadata.description, metadata.repository_url) == (
            [],
            None,
            None,
        )

    def test_an_oversized_recipe_is_not_parsed(self):
        assert _fetch(ZLIB + "#" * 1_000_000) is None

    def test_fetch_package_not_found(self):
        assert _fetch(None) is None

    @pytest.mark.parametrize("version", ["", "@1.0%23abc", "@1.0%40user", "@..%2F..%2Fother", "@%5B%3E%3D1.0%5D"])
    def test_only_a_plain_version_is_looked_up(self, version):
        session = _session()
        assert ConanSource().fetch(PackageURL.from_string(f"pkg:conan/zlib{version}"), session) is None
        session.get.assert_not_called()

    @pytest.mark.parametrize(
        "purl",
        [
            "pkg:conan/zlib@1.3.1?user=acme&channel=stable",
            "pkg:conan/zlib@1.3.1?channel=stable",
            "pkg:conan/acme/zlib@1.3.1",
        ],
    )
    def test_somebodys_own_package_is_not_looked_up(self, purl):
        assert _fetch() is not None  # Conan Center's package of that name is in the cache
        session = _session()
        assert ConanSource().fetch(PackageURL.from_string(purl), session) is None
        session.get.assert_not_called()

    @pytest.mark.parametrize("extra", ["?user=_&channel=_", "?rrev=cac0f6daea041b0ccf42934163defb20"])
    def test_a_package_without_a_user_and_channel_still_is(self, extra):
        assert _fetch(purl=f"pkg:conan/zlib@1.3.1{extra}").licenses == ["Zlib"]

    @pytest.mark.parametrize(
        "answer", [requests.exceptions.Timeout(), requests.exceptions.ConnectionError(), _response(503), _response()]
    )
    def test_an_outage_is_not_recorded_as_a_miss(self, answer):
        session = Mock(spec=requests.Session, get=Mock(side_effect=[answer]))
        with pytest.raises(TransientSourceError):
            ConanSource().fetch(PackageURL.from_string("pkg:conan/zlib@1.3.1"), session)
        assert _fetch() is not None


class TestConanSourceCaching:
    """Test caching behavior of ConanSource."""

    def test_repeated_requests_use_the_cache_until_it_is_cleared(self):
        source, session = ConanSource(), _session()
        purl = PackageURL.from_string("pkg:conan/zlib@1.3.1")

        assert source.fetch(purl, session) == source.fetch(purl, session)
        requests_made = session.get.call_count
        clear_cache()
        source.fetch(purl, session)
        assert session.get.call_count == 2 * requests_made


class TestConanSourceRegistration:
    """Test ConanSource registration in the enrichment registry."""

    def test_registered_in_default_registry(self):
        """Test that ConanSource is in the default registry."""
        from sbomify_action._enrichment.enricher import create_default_registry

        registry = create_default_registry()
        purl = PackageURL.from_string("pkg:conan/zlib@1.3.1")

        sources = registry.get_sources_for(purl)

        # ConanSource should be in the list
        source_names = [s.name for s in sources]
        assert "conan.io" in source_names

        # ConanSource should have Tier 1 priority
        conan_source = next(s for s in sources if s.name == "conan.io")
        assert conan_source.priority == 10

    def test_priority_over_depsdev(self):
        """Test that ConanSource has priority over DepsDevSource for conan."""
        from sbomify_action._enrichment.enricher import create_default_registry

        registry = create_default_registry()
        purl = PackageURL.from_string("pkg:conan/zlib@1.3.1")

        sources = registry.get_sources_for(purl)

        # Find both sources
        source_dict = {s.name: s for s in sources}
        assert "conan.io" in source_dict

        # conan.io should have lower priority number (= higher priority) than aggregators
        # Note: deps.dev doesn't support conan, so just verify conan.io priority
        assert source_dict["conan.io"].priority == 10


# Integration tests - these make real network calls to Conan Center
# Mark with @pytest.mark.slow so they can be skipped in quick test runs
class TestConanSourceIntegration:
    """Integration tests for ConanSource with real Conan Center lookups.

    These tests use the packages from tests/test-data/conan.lock:
    - mbedtls/3.6.4 (Apache-2.0)
    - cjson/1.7.18 (MIT)
    """

    @pytest.mark.slow
    def test_integration_zlib(self):
        """Integration test with real zlib package."""
        source = ConanSource()
        purl = PackageURL.from_string("pkg:conan/zlib@1.3.1")
        metadata = source.fetch(purl, requests.Session())

        assert metadata is not None
        assert metadata.licenses == ["Zlib"]
        assert metadata.description is not None
        assert "compression" in metadata.description.lower() or "zlib" in metadata.description.lower()
        assert metadata.homepage == "https://zlib.net"
        assert metadata.source == "conan.io"

    @pytest.mark.slow
    def test_integration_mbedtls_from_conan_lock(self):
        """Integration test with real mbedtls package from conan.lock test data."""
        source = ConanSource()
        purl = PackageURL.from_string("pkg:conan/mbedtls@3.6.4")
        metadata = source.fetch(purl, requests.Session())

        assert metadata is not None
        assert metadata.licenses  # Should have license
        assert "Apache-2.0" in metadata.licenses[0] or "Apache" in str(metadata.licenses)
        assert metadata.description is not None
        assert metadata.homepage is not None

    @pytest.mark.slow
    def test_integration_cjson_from_conan_lock(self):
        """Integration test with real cjson package from conan.lock test data."""
        source = ConanSource()
        purl = PackageURL.from_string("pkg:conan/cjson@1.7.18")
        metadata = source.fetch(purl, requests.Session())

        assert metadata is not None
        assert "MIT" in metadata.licenses
        assert metadata.description is not None
        assert metadata.homepage is not None

    @pytest.mark.slow
    def test_integration_nonexistent_package(self):
        """Integration test with nonexistent package."""
        source = ConanSource()
        purl = PackageURL.from_string("pkg:conan/this-package-definitely-does-not-exist@99.99.99")
        metadata = source.fetch(purl, requests.Session())

        assert metadata is None
