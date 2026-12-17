"""Cryptography lookup at opencbom.com: opt-in, public packages only, never fatal."""

import json
from typing import Any
from unittest.mock import Mock

import pytest
import requests

from sbomify_action._enrichment import cryptography
from sbomify_action._enrichment.cryptography import CryptographyEvidence, is_enabled, is_public, lookup
from sbomify_action._enrichment.enricher import Enricher
from sbomify_action._enrichment.metadata import NormalizedMetadata
from sbomify_action._enrichment.registry import SourceRegistry
from sbomify_action.enrichment import enrich_sbom

PUBLIC = "pkg:pypi/cryptography@46.0.3"
OTHER_VERSION = "pkg:npm/lodash@1.0.0"
INTERNAL = "pkg:npm/%40acme/secret-project@1.0.0"


def _result(purl: str, **changes: Any) -> dict[str, Any]:
    return {
        "purl": purl,
        "found": True,
        "scannedVersion": "46.0.3",
        "exactVersion": True,
        "quantumVulnerable": ["RSA", "ECDSA"],
        "postQuantum": [],
        "analysis": "evidence-found",
        "scannedAt": "2026-12-17",
        "cbom": "https://opencbom.com/api/v1/pypi/cryptography/46.0.3.json",
    } | changes


class _Session:
    """Answers every purl it is sent, and remembers the requests."""

    def __init__(self, **changes: Any) -> None:
        self.headers: dict[str, str] = {}
        self.sent: list[list[str]] = []
        self.timeouts: list[Any] = []
        self._changes = changes

    def post(self, url: str, json: dict[str, list[str]], timeout: Any) -> Mock:
        assert url == "https://opencbom.com/api/v1/lookup"
        self.sent.append(json["purls"])
        self.timeouts.append(timeout)
        return _response({"results": [_result(p, **self._changes) for p in json["purls"]]})

    def close(self) -> None:
        pass


def _response(body: Any) -> Mock:
    response = Mock()
    response.json.return_value = body
    return response


@pytest.fixture
def enabled(monkeypatch):
    monkeypatch.setenv(cryptography.ENABLE_ENV, "true")


class TestOptIn:
    @pytest.mark.parametrize("value", [None, "", "false", "0", "no", "off", "ture"])
    def test_off_unless_switched_on(self, monkeypatch, value):
        monkeypatch.delenv(cryptography.ENABLE_ENV, raising=False)
        if value is not None:
            monkeypatch.setenv(cryptography.ENABLE_ENV, value)
        assert is_enabled() is False

    @pytest.mark.parametrize("value", ["true", "1", "YES", " on\n"])
    def test_on(self, monkeypatch, value):
        monkeypatch.setenv(cryptography.ENABLE_ENV, value)
        assert is_enabled() is True


class TestIsPublic:
    @pytest.mark.parametrize("source", ["pypi.org", "crates.io", "deps.dev", "ecosyste.ms"])
    def test_known_to_a_public_registry(self, source):
        assert is_public(NormalizedMetadata(description="x", source=source))

    def test_registry_that_only_filled_in_a_field(self):
        metadata = NormalizedMetadata(description="x", source="sbomify-lifecycle-db")
        assert is_public(metadata.merge(NormalizedMetadata(supplier="y", source="deps.dev")))

    @pytest.mark.parametrize(
        "metadata",
        [
            None,
            NormalizedMetadata(source="deps.dev"),
            NormalizedMetadata(supplier="x", source="purl"),
            NormalizedMetadata(cle_eol="2030-01-01", source="sbomify-lifecycle-db"),
        ],
    )
    def test_not_known_to_one(self, metadata):
        assert not is_public(metadata)


class TestLookup:
    def test_sends_type_name_and_version_only(self):
        session = _Session()
        purl = "pkg:maven/org.example/thing@1.0?type=jar&classifier=linux#sub/path"
        assert purl in lookup([purl], session)
        assert session.sent == [["pkg:maven/org.example/thing@1.0"]]

    @pytest.mark.parametrize(
        "purl",
        [
            "pkg:deb/debian/openssl@3.0",
            "pkg:npm/lodash",
            "pkg:maven/com.acme/core@1.0?repository_url=https://nexus.acme.example",
            "pkg:pypi/acme-core@1.0?vcs_url=git%2Bhttps://git.acme.example/core",
            "not a purl",
        ],
    )
    def test_never_sends(self, purl):
        session = _Session()
        assert lookup([purl], session) == {}
        assert session.sent == []

    def test_one_request_for_many_packages(self):
        session = _Session()
        purls = [f"pkg:npm/p{i}@1.0.0" for i in range(cryptography.BATCH_SIZE + 1)]
        assert len(lookup(purls, session)) == len(purls)
        assert [len(batch) for batch in session.sent] == [cryptography.BATCH_SIZE, 1]
        assert all(timeout == (5, 30) for timeout in session.timeouts)

    def test_variants_of_one_package_are_asked_for_once(self):
        session = _Session()
        purls = ["pkg:maven/a/b@1?type=jar", "pkg:maven/a/b@1?type=pom"]
        assert set(lookup(purls, session)) == set(purls)
        assert session.sent == [["pkg:maven/a/b@1"]]

    @pytest.mark.parametrize("exact", [False, None, "true"])
    def test_another_version_is_marked(self, exact):
        evidence = lookup([OTHER_VERSION], _Session(exactVersion=exact, scannedVersion="4.18.1"))[OTHER_VERSION]
        properties = dict(evidence.properties())
        assert properties["opencbom:assessedVersion"] == "4.18.1"
        assert properties["opencbom:versionMatch"] == "nearest"

    def test_exact_version_properties(self):
        assert lookup([PUBLIC], _Session())[PUBLIC].properties() == [
            ("opencbom:analysis", "evidence-found"),
            ("opencbom:assessedVersion", "46.0.3"),
            ("opencbom:assessedAt", "2026-12-17"),
            ("opencbom:quantumVulnerable", "ECDSA, RSA"),
            ("opencbom:cbom", "https://opencbom.com/api/v1/pypi/cryptography/46.0.3.json"),
        ]

    def test_source_that_could_not_be_read_is_not_a_clean_result(self):
        evidence = lookup([PUBLIC], _Session(analysis="not-analysed", quantumVulnerable=[]))[PUBLIC]
        assert evidence.analysis == "not-analysed"
        assert evidence.cbom_url is None

    @pytest.mark.parametrize(
        "changes",
        [
            {"found": False, "analysis": "not-scanned"},
            {"analysis": "scan-failed"},
            {"analysis": "lookup-failed"},
            {"analysis": "something-new"},
            {"scannedVersion": None},
        ],
    )
    def test_no_answer_adds_nothing(self, changes):
        assert lookup([PUBLIC], _Session(**changes)) == {}

    def test_unexpected_field_types_are_ignored(self):
        session = _Session(quantumVulnerable="RSA", postQuantum=[None, 3, "ML-KEM"], scannedAt=5, cbom="javascript:x")
        assert lookup([PUBLIC], session)[PUBLIC] == CryptographyEvidence(
            analysis="evidence-found", assessed_version="46.0.3", exact_version=True, post_quantum=("ML-KEM",)
        )

    @pytest.mark.parametrize(
        "post",
        [
            Mock(side_effect=requests.Timeout("slow")),
            Mock(side_effect=requests.ConnectionError("down")),
            Mock(return_value=Mock(raise_for_status=Mock(side_effect=requests.HTTPError("503")))),
            Mock(return_value=Mock(json=Mock(side_effect=ValueError("not JSON")))),
            Mock(return_value=_response([])),
            Mock(return_value=_response({"results": None})),
        ],
    )
    def test_failure_is_quiet_and_not_repeated(self, post):
        purls = [f"pkg:npm/p{i}@1.0.0" for i in range(cryptography.BATCH_SIZE + 1)]
        assert lookup(purls, Mock(post=post)) == {}
        assert post.call_count == 1

    def test_malformed_entries_are_skipped(self):
        session = Mock(post=Mock(return_value=_response({"results": [None, {}, _result(PUBLIC)]})))
        assert set(lookup([PUBLIC], session)) == {PUBLIC}


class _Registry(SourceRegistry):
    """Knows every package except the internal one."""

    def fetch_metadata(self, purl, session, merge_results=True):
        if purl.namespace == "@acme":
            return NormalizedMetadata(supplier="Acme", source="purl")
        return NormalizedMetadata(description="A package", source="deps.dev")


CYCLONEDX = {
    "bomFormat": "CycloneDX",
    "specVersion": "1.6",
    "version": 1,
    "metadata": {"component": {"type": "application", "name": "app", "bom-ref": "app"}},
    "components": [
        {"type": "library", "name": purl, "version": "1", "bom-ref": purl, "purl": purl}
        for purl in (PUBLIC, OTHER_VERSION, INTERNAL)
    ],
}

SPDX = {
    "spdxVersion": "SPDX-2.3",
    "dataLicense": "CC0-1.0",
    "SPDXID": "SPDXRef-DOCUMENT",
    "name": "app",
    "documentNamespace": "https://example.com/app",
    "creationInfo": {"created": "2026-01-01T00:00:00Z", "creators": ["Tool: test"]},
    "packages": [
        {
            "SPDXID": f"SPDXRef-{i}",
            "name": f"p{i}",
            "versionInfo": "1",
            "downloadLocation": "NOASSERTION",
            "externalRefs": [
                {"referenceCategory": "PACKAGE-MANAGER", "referenceType": "purl", "referenceLocator": purl}
            ],
        }
        for i, purl in enumerate((PUBLIC, INTERNAL))
    ],
}

SPDX3 = {
    "@context": "https://spdx.org/rdf/3.0.1/spdx-context.jsonld",
    "@graph": [
        {
            "type": "CreationInfo",
            "@id": "_:creationinfo",
            "specVersion": "3.0.1",
            "created": "2026-01-01T00:00:00Z",
            "createdBy": ["https://example.com/org"],
        },
        {
            "type": "Organization",
            "spdxId": "https://example.com/org",
            "name": "Org",
            "creationInfo": "_:creationinfo",
        },
        {
            "type": "SpdxDocument",
            "spdxId": "https://example.com/doc",
            "name": "app",
            "creationInfo": "_:creationinfo",
            "rootElement": ["https://example.com/p"],
            "element": ["https://example.com/p", "https://example.com/org"],
        },
        {
            "type": "software_Package",
            "spdxId": "https://example.com/p",
            "name": "cryptography",
            "creationInfo": "_:creationinfo",
            "software_packageVersion": "46.0.3",
            "software_packageUrl": PUBLIC,
        },
    ],
}


class TestPipeline:
    @pytest.fixture
    def run(self, tmp_path, monkeypatch):
        """Enrich a document with the registries and the network replaced."""

        def _run(document: dict[str, Any], session: Any) -> dict[str, Any]:
            monkeypatch.setattr("sbomify_action._enrichment.enricher.create_default_registry", _Registry)
            monkeypatch.setattr(Enricher, "_get_session", lambda self: session)
            source, target = tmp_path / "in.json", tmp_path / "out.json"
            source.write_text(json.dumps(document), encoding="utf-8")
            enrich_sbom(str(source), str(target))
            return json.loads(target.read_text(encoding="utf-8"))

        return _run

    @staticmethod
    def _properties(document: dict[str, Any]) -> dict[str, dict[str, str]]:
        return {
            c["purl"]: {p["name"]: p["value"] for p in c.get("properties", []) if p["name"].startswith("opencbom:")}
            for c in document["components"]
        }

    @pytest.mark.parametrize("document", [CYCLONEDX, SPDX, SPDX3], ids=["cyclonedx", "spdx2", "spdx3"])
    def test_default_run_asks_nothing_and_adds_nothing(self, run, monkeypatch, document):
        monkeypatch.delenv(cryptography.ENABLE_ENV, raising=False)
        session = _Session()
        assert "opencbom" not in json.dumps(run(document, session))
        assert session.sent == []

    def test_cyclonedx(self, run, enabled):
        session = _Session()
        properties = self._properties(run(CYCLONEDX, session))
        assert properties[PUBLIC]["opencbom:quantumVulnerable"] == "ECDSA, RSA"
        assert properties[INTERNAL] == {}

    def test_internal_package_is_never_sent(self, run, enabled):
        session = _Session()
        run(CYCLONEDX, session)
        assert session.sent == [[PUBLIC, OTHER_VERSION]] or session.sent == [[OTHER_VERSION, PUBLIC]]

    def test_existing_assessment_is_kept(self, run, enabled):
        document = json.loads(json.dumps(CYCLONEDX))
        document["components"][0]["properties"] = [{"name": "opencbom:analysis", "value": "none-found"}]
        assert self._properties(run(document, _Session()))[PUBLIC] == {"opencbom:analysis": "none-found"}

    def test_service_down_leaves_a_valid_sbom(self, run, enabled):
        session = Mock(post=Mock(side_effect=requests.ConnectionError("down")))
        document = run(CYCLONEDX, session)
        assert all(not p for p in self._properties(document).values())
        assert any(c.get("description") == "A package" for c in document["components"])

    def test_spdx2_comment(self, run, enabled):
        session = _Session(exactVersion=False)
        public, internal = run(SPDX, session)["packages"]
        assert "opencbom:quantumVulnerable=ECDSA, RSA" in public["comment"]
        assert "opencbom:versionMatch=nearest" in public["comment"]
        assert "Enriched by sbomify from deps.dev" in public["comment"]
        assert "opencbom" not in internal.get("comment", "")
        assert session.sent == [[PUBLIC]]

    def test_spdx2_comment_is_not_repeated(self, run, enabled):
        once = run(SPDX, _Session())
        assert run(once, _Session())["packages"][0]["comment"].count("opencbom:analysis") == 1

    def test_spdx3_comment(self, run, enabled):
        document = run(SPDX3, _Session())
        package = next(e for e in document["@graph"] if e["type"] == "software_Package")
        assert "opencbom:quantumVulnerable=ECDSA, RSA" in package["comment"]
