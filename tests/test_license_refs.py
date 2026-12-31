"""A licence without an SPDX id is written as a LicenseRef, in every format.

A LicenseRef is a pointer. It says nothing by itself, so whatever the document
called the licence has to be written next to it, and two licences must never
end up behind the same one.
"""

import copy
import json
from pathlib import Path
from unittest.mock import patch

import pytest
from license_expression import get_spdx_licensing

from sbomify_action.augmentation import augment_sbom_from_file
from sbomify_action.serialization import (
    _is_valid_spdx_license_id,
    load_cyclonedx_bom,
    sanitize_cyclonedx_licenses,
    sanitize_spdx_licenses,
)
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


@SPDX
def test_a_reference_nobody_explains_is_not_explained_by_a_licence_of_that_name(make, stated_in, version):
    document = make("LicenseRef-Acme", "Acme", "LicenseRef-Acme AND Acme")

    sanitize_spdx_licenses(document)

    (theirs, ours, both), texts = stated_in(document)
    assert theirs == "LicenseRef-Acme"
    assert texts == {ours: "Acme"}
    assert both == f"LicenseRef-Acme AND {ours}"


#: What the parser that comes with the library takes for another name of a licence it knows.
ALIASES = sorted({alias for symbol in get_spdx_licensing().known_symbols.values() for alias in symbol.aliases})
ALIASED_REFERENCES = [alias for alias in ALIASES if alias.startswith("LicenseRef-")]


@SPDX
def test_a_licence_is_not_taken_for_another_one_of_a_similar_name(make, stated_in, version):
    assert {"LicenseRef-Apache", "LicenseRef-Commercial", "LicenseRef-LICENSE"} <= set(ALIASED_REFERENCES)
    names = [reference.removeprefix("LicenseRef-") for reference in ALIASED_REFERENCES] + ["GPL", "BSD-2"]
    names = [name for name in names if not _is_valid_spdx_license_id(name)]
    document = make(*names, *(f"{name} AND MIT" for name in names))

    sanitize_spdx_licenses(document)

    references, texts = stated_in(document)
    alone, combined = references[: len(names)], references[len(names) :]
    assert [texts[reference] for reference in alone] == names
    assert combined == [f"{reference} AND MIT" for reference in alone]


@SPDX
def test_a_reference_keeps_its_name_next_to_a_repaired_licence(make, stated_in, version):
    document = make(*(f"{reference} AND Acme" for reference in ALIASED_REFERENCES))

    sanitize_spdx_licenses(document)

    assert stated_in(document) == (
        [f"{reference} AND LicenseRef-Acme" for reference in ALIASED_REFERENCES],
        {"LicenseRef-Acme": "Acme"},
    )


@SPDX
@pytest.mark.parametrize("expression", ["Apache-2.0+ OR MIT", "GPL-2.0+", "AGPL-3.0+", "Net-SNMP", "Buddy AND MIT"])
def test_what_spdx_knows_is_no_reference(expression, make, stated_in, version):
    """Licences that are newer than the list of the library, and "or later", which it does not read."""
    document = make(expression)

    assert sanitize_spdx_licenses(document) == 0
    assert stated_in(document) == ([expression], {})


@SPDX
@pytest.mark.parametrize(
    "expression",
    ["DocumentRef-other:LicenseRef-Acme", "MIT AND DocumentRef-a.b:LicenseRef-1", "MIT WITH AdditionRef-x"],
)
def test_a_reference_to_another_document_or_an_addition_stays(expression, make, stated_in, version):
    document = make(expression)

    assert sanitize_spdx_licenses(document) == 0
    assert stated_in(document) == ([expression], {})


def test_a_configured_licence_does_not_explain_a_reference_of_the_document_in_spdx3(tmp_path):
    document = json.loads((TEST_DATA / "spdx3_minimal.json").read_text(encoding="utf-8"))
    theirs = {
        "type": "simplelicensing_LicenseExpression",
        "spdxId": "urn:test:0",
        "creationInfo": document["@graph"][0].get("creationInfo", "_:creationinfo"),
        "simplelicensing_licenseExpression": "LicenseRef-Acme-License-1.0",
    }
    document["@graph"].append(theirs)

    result = _augment(tmp_path / "sbom.json", document, [ACME], override=True)

    assert theirs in result["@graph"]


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


@pytest.mark.parametrize("name", ["GPLv2+", "Acme License 1.0", "see (the website", "Commercial", "Apache", "GPL"])
def test_a_cyclonedx_expression_without_an_spdx_licence_is_a_name(name):
    document = _cyclonedx({"expression": name, "acknowledgement": "declared", "bom-ref": "lic"})

    assert sanitize_cyclonedx_licenses(document) == 1

    [component] = document["components"]
    assert component["licenses"] == [{"license": {"name": name, "acknowledgement": "declared", "bom-ref": "lic"}}]
    assert "properties" not in component
    assert validate_sbom_data(document, "cyclonedx", "1.6").valid


EULA = {"licenseIdentifier": "Acme-EULA", "text": {"content": "All rights reserved."}, "url": "https://acme.test/eula"}
ACME_EULA = EULA | {"licenseIdentifier": "LicenseRef-Acme-EULA"}
NAMED = {"name": "sbomify:license:LicenseRef-Acme-EULA:name", "value": "Acme-EULA"}
TEXTED = {"name": "sbomify:license:LicenseRef-Acme-EULA:text", "value": "Acme-EULA"}


@pytest.mark.parametrize(
    ("licence", "expected", "properties"),
    [
        (
            {"expression": "Acme-EULA", "expressionDetails": [EULA]},
            {"expression": "LicenseRef-Acme-EULA", "expressionDetails": [ACME_EULA]},
            [NAMED],
        ),
        (
            {"expression": "MIT AND Acme-EULA", "expressionDetails": [{"licenseIdentifier": "MIT"}, EULA]},
            {
                "expression": "MIT AND LicenseRef-Acme-EULA",
                "expressionDetails": [{"licenseIdentifier": "MIT"}, ACME_EULA],
            },
            [NAMED],
        ),
        (
            {"expression": "Acme-EULA", "expressionDetails": [{"licenseIdentifier": "Acme-EULA", "bom-ref": "e"}]},
            {
                "expression": "LicenseRef-Acme-EULA",
                "expressionDetails": [{"licenseIdentifier": "LicenseRef-Acme-EULA", "bom-ref": "e"}],
            },
            [TEXTED],
        ),
        (
            {
                "expression": "Acme-EULA",
                "licensing": {"purchaseOrder": "1"},
                "properties": [{"name": "a", "value": "b"}],
            },
            {
                "license": {
                    "name": "Acme-EULA",
                    "licensing": {"purchaseOrder": "1"},
                    "properties": [{"name": "a", "value": "b"}],
                }
            },
            None,
        ),
    ],
)
def test_what_a_1_7_document_says_about_an_expression_stays_with_it(licence, expected, properties, tmp_path):
    document = _cyclonedx(copy.deepcopy(licence), "1.7")
    assert validate_sbom_data(document, "cyclonedx", "1.7").valid

    # Which validates what it writes.
    [component] = _augment(tmp_path / "sbom.json", document, [])["components"]

    assert component["licenses"] == [expected]
    assert component.get("properties") == properties


def test_a_cyclonedx_expression_keeps_a_reference_apart_from_a_licence_of_that_name():
    document = _cyclonedx({"expression": "LicenseRef-Acme AND Acme"})

    sanitize_cyclonedx_licenses(document)

    [component] = document["components"]
    [stated] = component["properties"]
    ours = stated["name"].removeprefix("sbomify:license:").removesuffix(":text")
    assert stated["value"] == "Acme"
    assert ours != "LicenseRef-Acme"
    assert component["licenses"] == [{"expression": f"LicenseRef-Acme AND {ours}"}]


def test_a_reference_already_in_a_cyclonedx_expression_stays():
    document = _cyclonedx({"expression": "LicenseRef-Acme"})
    document["components"].insert(0, {"type": "library", "name": "a", "licenses": [{"expression": "Acme"}]})

    sanitize_cyclonedx_licenses(document)

    assert document["components"][1]["licenses"] == [{"expression": "LicenseRef-Acme"}]


# --- the licences somebody configured for the component --------------------

ACME = {"name": "Acme License 1.0", "url": "https://acme.test/license", "text": "All rights reserved."}


def _augment(path: Path, document: dict, licenses: list, override: bool = False) -> dict:
    path.write_text(json.dumps(document), encoding="utf-8")
    with patch("sbomify_action.augmentation.fetch_augmentation_metadata", return_value={"licenses": licenses}):
        augment_sbom_from_file(str(path), str(path), override_sbom_metadata=override)
    return json.loads(path.read_text(encoding="utf-8"))


def _app(version: str = "1.6", **metadata) -> dict:
    component = {"type": "application", "name": "app", "version": "1", "bom-ref": "app"}
    return {
        "bomFormat": "CycloneDX",
        "specVersion": version,
        "version": 1,
        "metadata": {"component": component, **metadata},
    }


@pytest.mark.parametrize("version", ["1.3", "1.4", "1.5", "1.6", "1.7"])
def test_a_configured_custom_licence_is_listed_with_its_text_and_url(version, tmp_path):
    metadata = _augment(tmp_path / "sbom.json", _app(version), ["Apache-2.0", ACME, "Some Other License"])["metadata"]

    assert sorted(metadata["licenses"], key=json.dumps) == [
        {"license": {"id": "Apache-2.0"}},
        {
            "license": {
                "name": ACME["name"],
                "text": {"content": ACME["text"], "contentType": "text/plain"},
                "url": ACME["url"],
            }
        },
        {"license": {"name": "Some Other License"}},
    ]


def test_a_configured_licence_without_a_name_removes_nothing(tmp_path):
    theirs = [{"license": {"id": "Zlib"}}]

    assert (
        _augment(tmp_path / "sbom.json", _app(licenses=theirs), [{"name": ""}], True)["metadata"]["licenses"] == theirs
    )


def test_configured_spdx_licences_are_alternatives(tmp_path):
    metadata = _augment(tmp_path / "sbom.json", _app(), ["Apache-2.0", "MIT"])["metadata"]

    assert metadata["licenses"] == [{"expression": "Apache-2.0 OR MIT"}]


@pytest.mark.parametrize("override", [False, True])
def test_configured_licences_do_not_push_out_the_ones_the_document_lists(override, tmp_path):
    path = tmp_path / "sbom.json"
    theirs = [{"license": {"id": "Zlib", "url": "https://zlib.test"}}]

    first = _augment(path, _app(licenses=theirs), ["Apache-2.0", "MIT"], override)["metadata"]["licenses"]
    again = _augment(path, _app(licenses=first), ["Apache-2.0", "MIT"], override)["metadata"]["licenses"]

    if override:
        assert first == [{"expression": "Apache-2.0 OR MIT"}]
    else:
        assert first == [*theirs, {"license": {"name": "Apache-2.0 OR MIT"}}]
    assert again == first


@pytest.mark.parametrize("version", ["1.4", "1.6", "1.7"])
@pytest.mark.parametrize("configured", [["BSD-3-Clause"], ["BSD-3-Clause", "ISC"], ["GPLv2+ AND MIT"], [ACME]])
@pytest.mark.parametrize("expression", ["MIT OR Apache-2.0", "Apache-2.0"])
def test_an_expression_of_the_document_stays_unless_it_is_to_be_replaced(
    expression, configured, version, tmp_path, caplog
):
    path = tmp_path / "sbom.json"
    theirs = [{"expression": expression}]

    kept = _augment(path, _app(version, licenses=theirs), configured)["metadata"]
    assert kept["licenses"] == theirs
    assert "properties" not in kept
    assert "OVERRIDE_SBOM_METADATA" in caplog.text

    replaced = _augment(path, _app(version, licenses=theirs), configured, override=True)["metadata"]
    assert theirs[0] not in replaced["licenses"]


@pytest.mark.parametrize("version", ["2.2", "2.3"])
def test_a_configured_custom_licence_is_defined_once_in_spdx2(version, tmp_path):
    describes = {
        "spdxElementId": "SPDXRef-DOCUMENT",
        "relationshipType": "DESCRIBES",
        "relatedSpdxElement": "SPDXRef-0",
    }
    document = _spdx2("NOASSERTION", version=version, relationships=[describes])

    once = _augment(tmp_path / "sbom.json", document, ["GPLv2+ AND MIT", ACME])
    twice = _augment(tmp_path / "sbom.json", once, ["GPLv2+ AND MIT", ACME], override=True)

    for result in (once, twice):
        [declared], texts = _stated_in_spdx2(result)
        assert declared == "(LicenseRef-GPLv2-plus AND MIT) OR LicenseRef-Acme-License-1.0"
        assert texts == {"LicenseRef-GPLv2-plus": "GPLv2+", "LicenseRef-Acme-License-1.0": ACME["text"]}
        assert len(result["hasExtractedLicensingInfos"]) == 2


@pytest.mark.parametrize("name", ["Commercial", "LICENSE", "Apache", "LGPL", "AGPL", "PublicDomain", "GPL"])
def test_a_configured_custom_licence_is_not_taken_for_another_one(name, tmp_path):
    describes = {
        "spdxElementId": "SPDXRef-DOCUMENT",
        "relationshipType": "DESCRIBES",
        "relatedSpdxElement": "SPDXRef-0",
    }
    document = _spdx2("NOASSERTION", relationships=[describes])

    result = _augment(tmp_path / "sbom.json", document, [{"name": name, "text": "Pay us."}])

    assert _stated_in_spdx2(result) == ([f"LicenseRef-{name}"], {f"LicenseRef-{name}": "Pay us."})


def test_a_configured_licence_without_a_name_replaces_nothing_in_spdx2(tmp_path):
    describes = {
        "spdxElementId": "SPDXRef-DOCUMENT",
        "relationshipType": "DESCRIBES",
        "relatedSpdxElement": "SPDXRef-0",
    }

    result = _augment(tmp_path / "sbom.json", _spdx2("MIT", relationships=[describes]), [{"name": ""}], override=True)

    assert _stated_in_spdx2(result) == (["MIT"], {})
    assert "licenseComments" not in result["packages"][0]


def test_a_reference_the_document_defines_otherwise_is_not_taken_by_a_configured_one(tmp_path):
    theirs = {"licenseId": "LicenseRef-Acme-License-1.0", "extractedText": "Another licence"}
    describes = {
        "spdxElementId": "SPDXRef-DOCUMENT",
        "relationshipType": "DESCRIBES",
        "relatedSpdxElement": "SPDXRef-0",
    }
    document = _spdx2("NOASSERTION", relationships=[describes], hasExtractedLicensingInfos=[theirs])

    [declared], texts = _stated_in_spdx2(_augment(tmp_path / "sbom.json", document, [ACME]))

    assert declared == "LicenseRef-Acme-License-1.0-2"
    assert texts == {theirs["licenseId"]: theirs["extractedText"], declared: ACME["text"]}


def test_a_configured_custom_licence_has_its_text_in_spdx3(tmp_path):
    document = json.loads((TEST_DATA / "spdx3_minimal.json").read_text(encoding="utf-8"))

    result = _augment(tmp_path / "sbom.json", document, ["Apache-2.0", ACME], override=True)

    elements = {e.get("spdxId"): e for e in result["@graph"]}
    [declared] = [e for e in result["@graph"] if e.get("relationshipType") == "hasDeclaredLicense"]
    expression = elements[declared["to"][0]]
    assert expression["simplelicensing_licenseExpression"] == "Apache-2.0 OR LicenseRef-Acme-License-1.0"
    [entry] = expression["simplelicensing_customIdToUri"]
    assert entry["key"] == "LicenseRef-Acme-License-1.0"
    text = elements[entry["value"]]
    assert (text["name"], text["simplelicensing_licenseText"]) == (ACME["name"], ACME["text"])
    assert text["externalRef"] == [{"type": "ExternalRef", "externalRefType": "license", "locator": [ACME["url"]]}]
