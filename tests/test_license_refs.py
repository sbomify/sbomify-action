"""A licence without an SPDX id is written as a LicenseRef, in every format.

A LicenseRef is a pointer. It says nothing by itself, so whatever the document
called the licence has to be written next to it, and two licences must never
end up behind the same one.
"""

import copy
import json
from pathlib import Path

import pytest

from sbomify_action.serialization import load_cyclonedx_bom, sanitize_cyclonedx_licenses, sanitize_spdx_licenses
from sbomify_action.spdx3 import parse_spdx3_file, write_spdx3_file
from sbomify_action.validation import validate_sbom_data

TEST_DATA = Path(__file__).parent / "test-data"

#: Each of these is a different licence, and all of them used to share a name with another.
CLASHING = [
    "GPLv2",
    "GPLv2+",
    "Foo/Bar",
    "Foo Bar",
    "Foo_Bar",
    "自由",
    "許可",
    "x" * 200,
    "x" * 201,
    "(broken",
    "broken",
]


def _spdx2(*licences: str, version: str = "2.3", **fields) -> dict:
    return {
        "spdxVersion": f"SPDX-{version}",
        "SPDXID": "SPDXRef-DOCUMENT",
        "name": "app",
        "dataLicense": "CC0-1.0",
        "documentNamespace": "https://acme.test/app",
        "creationInfo": {"created": "2024-01-01T00:00:00Z", "creators": ["Tool: acme"]},
        "packages": [
            {
                "SPDXID": f"SPDXRef-{index}",
                "name": f"p{index}",
                "downloadLocation": "NOASSERTION",
                "licenseConcluded": "NOASSERTION",
                "copyrightText": "NOASSERTION",
                "licenseDeclared": licence,
            }
            for index, licence in enumerate(licences)
        ],
        **fields,
    }


def _spdx3(*licences: str) -> dict:
    document = json.loads((TEST_DATA / "spdx3_conformant.json").read_text(encoding="utf-8"))
    for index, licence in enumerate(licences):
        document["@graph"].append(
            {
                "type": "simplelicensing_LicenseExpression",
                "spdxId": f"urn:test:{index}",
                "creationInfo": "_:creationinfo",
                "simplelicensing_licenseExpression": licence,
            }
        )
    return document


def _stated_in_spdx2(document: dict) -> tuple[list[str], dict[str, str]]:
    return [p["licenseDeclared"] for p in document["packages"]], {
        info["licenseId"]: info["extractedText"] for info in document.get("hasExtractedLicensingInfos", [])
    }


def _stated_in_spdx3(document: dict) -> tuple[list[str], dict[str, str]]:
    elements = {e.get("spdxId"): e for e in document["@graph"]}
    stated = [e for i, e in elements.items() if i and i.startswith("urn:test:")]
    return [e["simplelicensing_licenseExpression"] for e in stated], {
        entry["key"]: elements[entry["value"]]["simplelicensing_licenseText"]
        for e in stated
        for entry in e.get("simplelicensing_customIdToUri", [])
    }


SPDX = pytest.mark.parametrize(
    ("make", "stated_in", "version"), [(_spdx2, _stated_in_spdx2, "2.3"), (_spdx3, _stated_in_spdx3, "3.0.1")]
)


@SPDX
def test_two_licences_never_share_a_reference_and_every_reference_has_its_text(make, stated_in, version):
    document = make(*CLASHING)

    sanitize_spdx_licenses(document)

    references, texts = stated_in(document)
    assert len(set(references)) == len(CLASHING)
    assert [texts[reference] for reference in references] == CLASHING
    assert validate_sbom_data(document, "spdx", version).valid


@SPDX
def test_operators_and_spdx_licences_stay(make, stated_in, version):
    document = make(
        "GPLv2+ and MIT", "MIT AND (Acme OR Zlib)", "Acme WITH Classpath-exception-2.0", "MIT WITH acme-note"
    )

    sanitize_spdx_licenses(document)

    references, texts = stated_in(document)
    assert references == [
        "LicenseRef-GPLv2-plus AND MIT",
        "MIT AND (LicenseRef-Acme OR Zlib)",
        "LicenseRef-Acme WITH Classpath-exception-2.0",
        # Only a licence can be referred to, never an exception.
        "LicenseRef-MIT-WITH-acme-note",
    ]
    assert texts == {
        "LicenseRef-GPLv2-plus": "GPLv2+",
        "LicenseRef-Acme": "Acme",
        "LicenseRef-MIT-WITH-acme-note": "MIT WITH acme-note",
    }


@SPDX
def test_a_document_that_needs_nothing_gains_nothing(make, stated_in, version):
    document = make("MIT", "LicenseRef-theirs AND Zlib")
    before = copy.deepcopy(document)

    assert sanitize_spdx_licenses(document) == 0
    assert document == before


def test_a_reference_of_the_document_is_not_taken_over():
    theirs = {"licenseId": "LicenseRef-Acme", "extractedText": "The Acme licence, in full"}
    document = _spdx2("LicenseRef-Acme", "Acme", hasExtractedLicensingInfos=[theirs])

    sanitize_spdx_licenses(document)

    (first, second), texts = _stated_in_spdx2(document)
    assert first == "LicenseRef-Acme" != second
    assert texts == {first: theirs["extractedText"], second: "Acme"}


def test_the_text_survives_the_steps_that_follow(tmp_path):
    document = _spdx3("GPLv2+")
    [spdx_document] = [e for e in document["@graph"] if e["type"] == "SpdxDocument"]
    spdx_document["element"] = ["urn:acme:pkg1", "urn:test:0"]
    sanitize_spdx_licenses(document)
    path = tmp_path / "sbom.json"
    path.write_text(json.dumps(document), encoding="utf-8")

    write_spdx3_file(parse_spdx3_file(str(path)), str(path))

    assert json.loads(path.read_text(encoding="utf-8")) == document
    [text] = [e for e in document["@graph"] if e["type"] == "simplelicensing_SimpleLicensingText"]
    assert spdx_document["element"] == ["urn:acme:pkg1", "urn:test:0", text["spdxId"]]


def _cyclonedx(licence: dict, version: str = "1.6") -> dict:
    component = {"type": "library", "name": "lib", "version": "1", "licenses": [licence]}
    return {"bomFormat": "CycloneDX", "specVersion": version, "version": 1, "components": [component]}


@pytest.mark.parametrize("version", ["1.3", "1.4", "1.5", "1.6", "1.7"])
def test_a_cyclonedx_expression_says_what_it_refers_to(version):
    document = _cyclonedx({"expression": "GPLv2+ AND (MIT OR GPLv2)"}, version)

    load_cyclonedx_bom(document)

    [component] = document["components"]
    assert component["licenses"] == [{"expression": "LicenseRef-GPLv2-plus AND (MIT OR LicenseRef-GPLv2)"}]
    assert component["properties"] == [
        {"name": "sbomify:license:LicenseRef-GPLv2-plus:text", "value": "GPLv2+"},
        {"name": "sbomify:license:LicenseRef-GPLv2:text", "value": "GPLv2"},
    ]
    assert validate_sbom_data(document, "cyclonedx", version).valid


@pytest.mark.parametrize("name", ["GPLv2+", "Acme License 1.0", "see (the website"])
def test_a_cyclonedx_expression_without_an_spdx_licence_is_a_name(name):
    document = _cyclonedx({"expression": name, "acknowledgement": "declared", "bom-ref": "lic"})

    assert sanitize_cyclonedx_licenses(document) == 1

    [component] = document["components"]
    assert component["licenses"] == [{"license": {"name": name, "acknowledgement": "declared", "bom-ref": "lic"}}]
    assert "properties" not in component
    assert validate_sbom_data(document, "cyclonedx", "1.6").valid


def test_a_reference_already_in_a_cyclonedx_expression_stays():
    document = _cyclonedx({"expression": "LicenseRef-Acme"})
    document["components"].insert(0, {"type": "library", "name": "a", "licenses": [{"expression": "Acme"}]})

    sanitize_cyclonedx_licenses(document)

    assert document["components"][1]["licenses"] == [{"expression": "LicenseRef-Acme"}]
