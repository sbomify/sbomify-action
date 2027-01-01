"""What a registry says about a licence is what ends up in the document.

Each format has its own place for it, and every one of them has to say the same.
"""

import json
from pathlib import Path
from unittest.mock import patch

import pytest
from license_expression import Licensing

from sbomify_action._enrichment.license_utils import normalize_license_list
from sbomify_action._enrichment.metadata import NormalizedMetadata
from sbomify_action._enrichment.sources.ecosystems import EcosystemsSource
from sbomify_action._enrichment.sources.pypi import PyPISource
from sbomify_action.enrichment import enrich_sbom
from sbomify_action.validation import validate_sbom_data

TEST_DATA = Path(__file__).parent / "test-data"
PURL = "pkg:pypi/lib@1"


def _enrich(document: dict, metadata: NormalizedMetadata, tmp_path: Path) -> dict:
    path = tmp_path / "sbom.json"
    path.write_text(json.dumps(document), encoding="utf-8")
    with patch("sbomify_action.enrichment.Enricher.fetch_all_metadata", return_value={PURL: metadata}):
        enrich_sbom(str(path), str(path))
    return json.loads(path.read_text(encoding="utf-8"))


def _cyclonedx(metadata: NormalizedMetadata, tmp_path: Path, version: str = "1.6") -> dict:
    component = {"type": "library", "name": "lib", "version": "1", "purl": PURL, "bom-ref": "lib"}
    document = {"bomFormat": "CycloneDX", "specVersion": version, "version": 1, "components": [component]}
    result = _enrich(document, metadata, tmp_path)
    assert validate_sbom_data(result, "cyclonedx", version).valid
    return result["components"][0]


def _spdx2(metadata: NormalizedMetadata, tmp_path: Path) -> tuple[str, dict[str, str]]:
    reference = {"referenceCategory": "PACKAGE-MANAGER", "referenceType": "purl", "referenceLocator": PURL}
    package = {"SPDXID": "SPDXRef-lib", "name": "lib", "versionInfo": "1", "downloadLocation": "NOASSERTION"}
    describes = {
        "spdxElementId": "SPDXRef-DOCUMENT",
        "relationshipType": "DESCRIBES",
        "relatedSpdxElement": "SPDXRef-lib",
    }
    document = {
        "spdxVersion": "SPDX-2.3",
        "SPDXID": "SPDXRef-DOCUMENT",
        "name": "app",
        "dataLicense": "CC0-1.0",
        "documentNamespace": "https://acme.test/app",
        "creationInfo": {"created": "2024-01-01T00:00:00Z", "creators": ["Tool: acme"]},
        "packages": [{**package, "externalRefs": [reference]}],
        "relationships": [describes],
    }
    result = _enrich(document, metadata, tmp_path)
    assert validate_sbom_data(result, "spdx", "2.3").valid
    infos = {info["licenseId"]: info["extractedText"] for info in result.get("hasExtractedLicensingInfos", [])}
    return result["packages"][0]["licenseDeclared"], infos


def _spdx3(metadata: NormalizedMetadata, tmp_path: Path) -> tuple[str, dict[str, str]]:
    document = json.loads((TEST_DATA / "spdx3_minimal.json").read_text(encoding="utf-8"))
    for element in document["@graph"]:
        element.pop("declaredLicense", None)
        element.pop("concludedLicense", None)
    [package] = [e for e in document["@graph"] if e.get("type") == "software_Package"][:1]
    package["software_packageUrl"] = PURL
    result = _enrich(document, metadata, tmp_path)
    elements = {e.get("spdxId"): e for e in result["@graph"]}
    [declared] = [
        e
        for e in result["@graph"]
        if e.get("relationshipType") == "hasDeclaredLicense" and e["from"] == package["spdxId"]
    ]
    expression = elements[declared["to"][0]]
    return expression["simplelicensing_licenseExpression"], {
        entry["key"]: elements[entry["value"]]["simplelicensing_licenseText"]
        for entry in expression.get("simplelicensing_customIdToUri", [])
    }


SPDX = pytest.mark.parametrize("spdx", [_spdx2, _spdx3])


@pytest.mark.parametrize(
    ("licenses", "expected"),
    [
        (["MIT"], [{"expression": "MIT", "acknowledgement": "declared"}]),
        (["GPL-2.0-only AND MIT"], [{"expression": "GPL-2.0-only AND MIT", "acknowledgement": "declared"}]),
        (
            ["MIT", "Some License or later"],
            [
                {"license": {"id": "MIT", "acknowledgement": "declared"}},
                {"license": {"name": "Some License or later", "acknowledgement": "declared"}},
            ],
        ),
        (["Some License or later"], [{"license": {"name": "Some License or later", "acknowledgement": "declared"}}]),
        (["MIT OR ISC", "Zlib"], [{"expression": "(MIT OR ISC) AND Zlib", "acknowledgement": "declared"}]),
        (
            ["LicenseRef-scancode-x AND MIT"],
            [{"expression": "LicenseRef-scancode-x AND MIT", "acknowledgement": "declared"}],
        ),
        (["NOASSERTION"], None),
    ],
)
def test_cyclonedx_states_no_choice_the_source_did_not_give(licenses, expected, tmp_path):
    component = _cyclonedx(NormalizedMetadata(licenses=licenses, supplier="PyPI", source="test"), tmp_path)

    assert component.get("licenses") == expected
    assert not [p for p in component.get("properties", []) if p["name"].startswith("sbomify:license:")]


def test_cyclonedx_says_what_a_reference_in_an_expression_is(tmp_path):
    component = _cyclonedx(NormalizedMetadata(licenses=["MIT OR ISC", "Some License"], source="test"), tmp_path)

    assert component["licenses"] == [
        {"expression": "(MIT OR ISC) AND LicenseRef-Some-License", "acknowledgement": "declared"}
    ]
    assert {"name": "sbomify:license:LicenseRef-Some-License:text", "value": "Some License"} in component["properties"]


@SPDX
@pytest.mark.parametrize(
    ("licenses", "expression", "texts"),
    [
        (["GPL-2.0-only AND MIT"], "GPL-2.0-only AND MIT", {}),
        (["GPL-2.0-only", "MIT"], "GPL-2.0-only AND MIT", {}),
        (["MIT OR ISC", "Zlib"], "(MIT OR ISC) AND Zlib", {}),
        (
            ["MIT", "Some License or later"],
            "MIT AND LicenseRef-Some-License-or-later",
            {"LicenseRef-Some-License-or-later": "Some License or later"},
        ),
        (["Commercial"], "LicenseRef-Commercial", {"LicenseRef-Commercial": "Commercial"}),
        (["LGPL", "MIT"], "LicenseRef-LGPL AND MIT", {"LicenseRef-LGPL": "LGPL"}),
        (["MIT OR GPL"], "MIT OR LicenseRef-GPL", {"LicenseRef-GPL": "GPL"}),
        (["Apache-2.0+"], "Apache-2.0+", {}),
        # A reference from a source that does not say what it stands for
        (["LicenseRef-scancode-x"], "LicenseRef-scancode-x", {"LicenseRef-scancode-x": "License text not provided"}),
    ],
)
def test_spdx_states_every_licence_and_explains_every_reference(spdx, licenses, expression, texts, tmp_path):
    assert spdx(NormalizedMetadata(licenses=licenses, source="test"), tmp_path) == (expression, texts)


# --- ecosyste.ms, whose list of ids leaves out what stands between them ----


@SPDX
@pytest.mark.parametrize(
    ("purl_type", "licenses", "ids", "expression"),
    [
        ("cargo", "MIT OR Apache-2.0", ["MIT", "Apache-2.0"], "MIT OR Apache-2.0"),
        ("cargo", "MIT/Apache-2.0", ["MIT", "Apache-2.0"], "MIT OR Apache-2.0"),
        ("npm", "(MIT OR GPL-3.0-or-later)", ["MIT", "GPL-3.0-or-later"], "MIT OR GPL-3.0-or-later"),
        ("npm", "MIT AND Zlib", ["MIT", "Zlib"], "MIT AND Zlib"),
        ("pypi", "MIT or Apache License 2.0", ["MIT", "Apache-2.0"], "MIT OR Apache-2.0"),
        (
            "composer",
            "BSD-3-Clause,GPL-2.0-only,GPL-3.0-only",
            ["BSD-3-Clause", "GPL-2.0-only", "GPL-3.0-only"],
            "BSD-3-Clause OR GPL-2.0-only OR GPL-3.0-only",
        ),
        ("composer", "MIT AND ISC, Zlib", ["MIT", "ISC", "Zlib"], "(MIT AND ISC) OR Zlib"),
        # The ids say less than the registry does.
        ("composer", "MIT,proprietary", ["MIT"], "MIT OR LicenseRef-proprietary"),
        ("npm", "MIT AND Acme", ["MIT"], "MIT AND LicenseRef-Acme"),
        (
            "maven",
            "GPL-2.0-only WITH Classpath-exception-2.0",
            ["GPL-2.0-only"],
            "GPL-2.0-only WITH Classpath-exception-2.0",
        ),
        # A list says nothing about a choice anywhere else.
        ("rubygems", "MIT,Ruby", ["MIT", "Ruby"], "MIT AND Ruby"),
        # The registry has a name, and ecosyste.ms knows what it means.
        ("pypi", "GNU General Public License v2 or later", ["GPL-2.0-or-later"], "GPL-2.0-or-later"),
        ("pypi", "Apache License and nothing else", ["Apache-2.0"], "Apache-2.0"),
        ("pypi", None, ["MIT"], "MIT"),
        ("pypi", "MIT", None, "MIT"),
    ],
)
def test_an_operator_the_registry_states_is_passed_on(spdx, purl_type, licenses, ids, expression, tmp_path):
    answer = {"licenses": licenses, "normalized_licenses": ids}

    written, _ = spdx(EcosystemsSource()._normalize_response(purl_type, answer), tmp_path)
    assert str(Licensing().parse(written)) == expression


@pytest.mark.parametrize(
    "info, licenses",
    [
        ({"license_expression": "MIT OR Apache-2.0", "license": None}, ["MIT OR Apache-2.0"]),
        ({"license_expression": "MIT", "license": "see the LICENSE file"}, ["MIT"]),
        ({"license_expression": None, "license": "BSD-3-Clause"}, ["BSD-3-Clause"]),
        ({"license": "BSD-3-Clause"}, ["BSD-3-Clause"]),
        ({"license_expression": None, "license": None}, []),
    ],
)
def test_pypi_states_the_licence_in_one_of_two_fields(info, licenses):
    assert PyPISource()._normalize_response("lib", {"info": info}).licenses == licenses


def test_an_operator_nobody_can_place_does_not_become_another_one(tmp_path):
    answer = {"licenses": "MIT and ISC or Zlib", "normalized_licenses": ["MIT", "ISC", "Zlib"]}

    _, texts = _spdx2(EcosystemsSource()._normalize_response("npm", answer), tmp_path)

    assert list(texts.values()) == ["MIT and ISC or Zlib"]


# --- a package that states its licence as the full text --------------------

TEXT = "Copyright (c) Acme, and others.\n\nPermission is granted to any person who asks for it nicely.\n\n" + "x " * 400
[REF] = normalize_license_list([TEXT])[0]


def _text_only(*others: str) -> NormalizedMetadata:
    licenses, texts = normalize_license_list([TEXT, *others])
    return NormalizedMetadata(licenses=licenses, license_texts=texts, source="pypi.org")


@pytest.mark.parametrize("version", ["1.3", "1.4", "1.5", "1.6", "1.7"])
def test_cyclonedx_has_the_full_text(version, tmp_path):
    [licence] = _cyclonedx(_text_only(), tmp_path, version)["licenses"]

    assert licence["license"]["name"] == REF
    assert licence["license"]["text"]["content"] == TEXT.strip()


def test_cyclonedx_has_the_full_text_next_to_an_expression(tmp_path):
    component = _cyclonedx(_text_only("MIT OR ISC"), tmp_path)

    assert component["licenses"] == [{"expression": f"{REF} AND (MIT OR ISC)", "acknowledgement": "declared"}]
    assert {p["name"]: p["value"] for p in component["properties"]}[f"sbomify:license:{REF}:text"] == TEXT.strip()


@SPDX
def test_spdx_has_the_full_text(spdx, tmp_path):
    assert spdx(_text_only(), tmp_path) == (REF, {REF: TEXT.strip()})
