"""What goes into a step comes out of it.

Every step reads the document into typed objects and writes those out again, and
the types do not hold everything a document can say. These tests give a step
nothing to do and compare what it wrote with what it read, as data: all of the
input has to be there, and the only additions are the ones listed here.
"""

import copy
import json
from collections import defaultdict
from collections.abc import Callable
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock, patch

import pytest
from cyclonedx.model.bom import Bom
from spdx_tools.spdx3.model.software import SoftwarePurpose

from sbomify_action._enrichment.registry import SourceRegistry
from sbomify_action._hash_enrichment.enricher import enrich_sbom_with_hashes
from sbomify_action.additional_packages import inject_additional_packages
from sbomify_action.augmentation import augment_sbom_from_file
from sbomify_action.carry_over import carry_over
from sbomify_action.cli.main import (
    _apply_sbom_name_override,
    _apply_sbom_purl_override,
    _apply_sbom_version_override,
    _write_final_output,
)
from sbomify_action.enrichment import enrich_sbom
from sbomify_action.serialization import (
    get_spdx_json_root_package,
    load_cyclonedx_bom,
    load_spdx_document,
    serialize_cyclonedx_bom,
    write_spdx_document,
)
from sbomify_action.spdx3 import get_spdx3_root_package, parse_spdx3_data, parse_spdx3_file, write_spdx3_file
from sbomify_action.validation import validate_sbom_data

TEST_DATA = Path(__file__).parent / "test-data"

IDENTIFIERS = ("bom-ref", "ref", "SPDXID", "spdxId", "@id", "licenseId")


def _real_files(pattern: str) -> list[Path]:
    """The three smallest documents of every generator. The others are of more images, and take minutes."""
    by_generator = defaultdict(list)
    for path in sorted(TEST_DATA.glob(pattern), key=lambda path: (path.stat().st_size, path.name)):
        by_generator[path.name.rsplit("_", 1)[-1]].append(path)
    return [path for paths in by_generator.values() for path in paths[:3]]


def _read(path: Path) -> dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))


def _name(item: Any) -> str:
    """What identifies an item of a list, or all of it if nothing does."""
    if isinstance(item, dict):
        for name in IDENTIFIERS:
            if name in item:
                return f"{name}={item[name]}"
    return json.dumps(item, sort_keys=True)


def differences(before: Any, after: Any, path: str = "") -> tuple[list[str], list[str]]:
    """Where *after* lost or changed something, and where it gained something."""
    if before == after and type(before) is type(after):
        return [], []
    damaged: list[str] = []
    added: list[str] = []
    if isinstance(before, dict) and isinstance(after, dict):
        damaged += [f"{path}.{key} is gone" for key in before if key not in after]
        added += [f"{path}.{key}" for key in after if key not in before]
        pairs = [(before[key], after[key], f"{path}.{key}") for key in before if key in after]
    elif isinstance(before, list) and isinstance(after, list):
        pairs = []
        rest = defaultdict(list)
        for item in after:
            rest[_name(item)].append(item)
        for item in before:
            if same := rest[_name(item)]:
                pairs.append((item, same.pop(0), f"{path}[]"))
            else:
                damaged.append(f"{path}[] is gone: {item}")
        added += [f"{path}[]" for same in rest.values() for _ in same]
    else:
        return [f"{path} was {before!r} and is {after!r}"], []
    for one, other, where in pairs:
        more_damaged, more_added = differences(one, other, where)
        damaged += more_damaged
        added += more_added
    return damaged, added


# --- the steps, each with nothing to do ------------------------------------


def _parse_and_write(path: Path) -> None:
    document = _read(path)
    path.write_text(serialize_cyclonedx_bom(load_cyclonedx_bom(document), document["specVersion"]), encoding="utf-8")


def _augment(path: Path) -> None:
    with patch("sbomify_action.augmentation.fetch_augmentation_metadata", return_value={}):
        augment_sbom_from_file(str(path), str(path), validate=False)


def _enrich(path: Path) -> None:
    with patch("sbomify_action._enrichment.enricher.create_default_registry", return_value=SourceRegistry()):
        enrich_sbom(str(path), str(path), validate=False)


def _add_hashes(path: Path) -> None:
    lock_file = path.with_name("uv.lock")
    lock_file.write_text("version = 1\n", encoding="utf-8")
    enrich_sbom_with_hashes(str(path), str(lock_file))


def _override_with_the_same(path: Path) -> None:
    document = _read(path)
    if "@graph" in document:
        name = next(e.get("name") for e in document["@graph"] if e["type"] == "SpdxDocument")
        root = get_spdx3_root_package(parse_spdx3_data(document))
        version = root.package_version if root else None
    elif "spdxVersion" in document:
        root = get_spdx_json_root_package(document)
        name, version = document["name"], root.get("versionInfo") if root else None
    else:
        component = document.get("metadata", {}).get("component", {})
        name, version = component.get("name"), component.get("version")
    _apply_sbom_version_override(str(path), MagicMock(component_version=version))
    _apply_sbom_name_override(str(path), MagicMock(component_name=name))


def _finalize(path: Path) -> None:
    _write_final_output(str(path), str(path), "sbom")


Step = Callable[[Path], None]

#: What a step adds to a document it had nothing to say about. Everything else
#: it adds is an invention.
CYCLONEDX_STEPS: dict[Step, set[str]] = {
    _parse_and_write: set(),
    _add_hashes: set(),
    _override_with_the_same: set(),
    # The action names itself as a tool, and gives the root the PURL that NTIA asks for.
    _augment: {
        ".metadata.tools",
        ".metadata.tools[]",
        ".metadata.tools.services",
        ".metadata.tools.services[]",
        ".metadata.component.purl",
        ".metadata.timestamp",
    },
    # What the name of an operating system or a lockfile says about itself.
    _enrich: {
        ".components[].publisher",
        ".components[].properties[]",
        ".components[].description",
        ".components[].version",
    },
    # Says that the document does not claim to be complete, if it said nothing.
    _finalize: {".compositions"},
}
#: A root without dependencies is linked to the components nothing else depends on.
ROOT_LINKS = {".dependencies", ".dependencies[]", ".dependencies[].dependsOn", ".dependencies[].dependsOn[]"}


def _id(value: Any) -> str | None:
    return getattr(value, "__name__", None) or (value.name if isinstance(value, Path) else None)


def _unchanged(document: dict[str, Any], step: Step, allowed: set[str], tmp_path: Path) -> dict[str, Any]:
    path = tmp_path / "sbom.json"
    path.write_text(json.dumps(document), encoding="utf-8")
    step(path)
    result = _read(path)
    if step is _augment and "@graph" in document:
        # The document gets a CreationInfo of its own, because it alone names
        # the action. Whether one is pointed at or spelled out says nothing.
        document, compared = _with_creation_info_inline(document), _with_creation_info_inline(result)
    else:
        compared = result
    damaged, added = differences(document, compared)
    assert damaged == []
    assert set(added) <= allowed
    return result


# --- CycloneDX -------------------------------------------------------------


@pytest.mark.parametrize("step", CYCLONEDX_STEPS, ids=_id)
@pytest.mark.parametrize("sbom", _real_files("*.cdx.json"), ids=_id)
def test_a_real_cyclonedx_file_survives_every_step(sbom, step, tmp_path):
    allowed = CYCLONEDX_STEPS[step]
    if step in (_augment, _enrich):
        allowed = allowed | ROOT_LINKS
    _unchanged(_read(sbom), step, allowed, tmp_path)


SIGNATURE = {"algorithm": "ES256", "value": "c2lnbmF0dXJl"}


def _with_everything(version: str) -> dict[str, Any]:
    """A document that uses what cyclonedx-python-lib 11 has no field for."""
    minor = int(version.split(".")[1])
    component: dict[str, Any] = {
        "type": "library",
        "bom-ref": "lib",
        "name": "lib",
        "version": "1",
        # Not the way packageurl-python spells it, and not wrong either.
        "purl": "pkg:docker/lib@sha256%3Aabc",
        "components": [{"type": "file", "bom-ref": "nested", "name": "nested", "version": "1"}],
    }
    document: dict[str, Any] = {
        "bomFormat": "CycloneDX",
        "specVersion": version,
        "serialNumber": "urn:uuid:3e671687-395b-41f5-a30f-a58921a69b79",
        "version": 1,
        "metadata": {
            "timestamp": "2024-01-01T00:00:00Z",
            "component": {"type": "application", "bom-ref": "root", "name": "app", "version": "1"},
            # The older of the two forms, which the newer versions still allow.
            "tools": [
                {"vendor": "Acme", "name": "scan", "version": "1", "hashes": [{"alg": "MD5", "content": "a" * 32}]}
            ],
        },
        "components": [component],
        "dependencies": [
            {"ref": "root", "dependsOn": ["lib"]},
            {"ref": "lib", "dependsOn": []},
        ],
        "compositions": [{"aggregate": "complete", "assemblies": ["lib"]}],
    }
    if minor >= 5:
        component["data"] = [{"type": "configuration", "name": "settings"}]
        document["components"].append(
            {
                "type": "machine-learning-model",
                "bom-ref": "model",
                "name": "model",
                "version": "1",
                "modelCard": {"modelParameters": {"task": "classification"}},
            }
        )
        document["annotations"] = [
            {
                "subjects": ["lib"],
                "annotator": {"individual": {"name": "Jo"}},
                "timestamp": "2024-01-01T00:00:00Z",
                "text": "Reviewed.",
            }
        ]
        document["formulation"] = [{"workflows": [{"bom-ref": "flow", "uid": "1", "taskTypes": ["build"]}]}]
    if minor >= 6:
        document["declarations"] = {"assessors": [{"bom-ref": "assessor", "thirdParty": True}]}
        document["dependencies"][1]["provides"] = ["nested"]
    if minor >= 7:
        document["components"].append(
            {
                "type": "cryptographic-asset",
                "bom-ref": "key",
                "name": "key",
                "cryptoProperties": {
                    "assetType": "algorithm",
                    "algorithmProperties": {"primitive": "signature", "algorithmFamily": "ECDSA"},
                },
            }
        )
    return document


VERSIONS = ("1.3", "1.4", "1.5", "1.6", "1.7")


@pytest.mark.parametrize("step", CYCLONEDX_STEPS, ids=_id)
@pytest.mark.parametrize("version", VERSIONS)
def test_what_the_model_has_no_field_for_survives_every_step(version, step, tmp_path):
    document = _with_everything(version)
    assert validate_sbom_data(document, "cyclonedx", version).valid

    result = _unchanged(document, step, CYCLONEDX_STEPS[step], tmp_path)

    assert validate_sbom_data(result, "cyclonedx", version).valid


@pytest.mark.parametrize("version", VERSIONS)
def test_an_edit_leaves_the_rest_alone(version):
    """What the action changed is changed, and nothing it did not touch is."""
    document = _with_everything(version)
    bom = load_cyclonedx_bom(copy.deepcopy(document))
    lib = next(c for c in bom.components if c.name == "lib")
    lib.description = "A library"
    lib.purl = None
    root = next(d for d in bom.dependencies if d.ref.value == "root")
    root.dependencies.clear()

    result = json.loads(serialize_cyclonedx_bom(bom, version))

    expected = copy.deepcopy(document)
    expected["components"][0]["description"] = "A library"
    del expected["components"][0]["purl"]
    del expected["dependencies"][0]["dependsOn"]
    assert result == expected


def test_the_supplier_of_the_document_keeps_what_the_configured_one_does_not_have(tmp_path):
    document = _with_everything("1.6")
    supplier = {
        "bom-ref": "acme",
        "name": "Acme",
        "address": {"bom-ref": "hq", "country": "DE", "locality": "Berlin"},
        "url": ["https://acme.test"],
        "contact": [{"bom-ref": "jo", "name": "Jo", "email": "jo@acme.test"}],
    }
    document["metadata"]["supplier"] = supplier
    document["components"].append({"type": "application", "bom-ref": "lock", "name": "uv.lock"})
    path = tmp_path / "sbom.json"
    path.write_text(json.dumps(document), encoding="utf-8")
    al = {"name": "Al", "email": "al@acme.test"}
    configured = {"supplier": {"name": "Other", "url": ["https://b.test"], "contacts": [al, supplier["contact"][0]]}}

    with patch("sbomify_action.augmentation.fetch_augmentation_metadata", return_value=configured):
        for _ in range(2):
            augment_sbom_from_file(str(path), str(path))

    result = _read(path)
    supplier["url"].append("https://b.test")
    supplier["contact"].append(al)
    assert result["metadata"]["supplier"] == supplier
    # Everything that inherits it says the same, without a second bom-ref of that name.
    copies = [result["metadata"]["component"], next(c for c in result["components"] if c["name"] == "uv.lock")]
    for component in copies:
        assert component["supplier"] == {
            "name": "Acme",
            "address": {"country": "DE", "locality": "Berlin"},
            "url": supplier["url"],
            "contact": [al, {"name": "Jo", "email": "jo@acme.test"}],
        }


# --- SPDX 3 ----------------------------------------------------------------


def _parse_and_write_spdx3(path: Path) -> None:
    write_spdx3_file(parse_spdx3_file(str(path)), str(path))


SPDX3_STEPS: dict[Step, set[str]] = {
    _parse_and_write_spdx3: set(),
    _override_with_the_same: set(),
    # The action names itself as a tool the document was made with.
    _augment: {
        ".@graph[]",
        ".@graph[].element[]",
        ".@graph[].creationInfo.createdUsing[]",
        ".@graph[].software_packageUrl",
    },
    _enrich: set(),
    _finalize: set(),
}


def _with_creation_info_inline(document: dict[str, Any]) -> dict[str, Any]:
    document = copy.deepcopy(document)
    by_id = {e["@id"]: {k: v for k, v in e.items() if k != "@id"} for e in document["@graph"] if "@id" in e}
    for element in document["@graph"]:
        if isinstance(element.get("creationInfo"), str):
            element["creationInfo"] = copy.deepcopy(by_id[element["creationInfo"]])
    return document


def _spdx3_with_everything() -> dict[str, Any]:
    """A valid 3.0.1 document that uses what spdx-tools 0.8.5 has no field for."""
    document = _read(TEST_DATA / "spdx3_conformant.json")
    graph = document["@graph"]
    by_type = {element["type"]: element for element in graph}

    by_type["SpdxDocument"]["import"] = [
        {"type": "ExternalMap", "externalSpdxId": "urn:other:pkg", "locationHint": "https://other.test/sbom.json"}
    ]
    by_type["SpdxDocument"]["namespaceMap"] = [
        {"type": "NamespaceMap", "prefix": "acme", "namespace": "https://acme.test/"}
    ]
    package = by_type["software_Package"]
    package["externalIdentifier"] = [
        {
            "type": "ExternalIdentifier",
            "externalIdentifierType": "packageUrl",
            "identifier": "pkg:pypi/my-app@1.2.3",
            "identifierLocator": ["https://pypi.org/project/my-app/"],
            "issuingAuthority": "PyPI",
        }
    ]
    package["externalRef"].append({"type": "ExternalRef", "externalRefType": "privacyAssessment", "locator": ["x"]})
    package["verifiedUsing"] = [
        {"type": "Hash", "algorithm": algorithm, "hashValue": "a" * 64, "comment": "from the release page"}
        for algorithm in ("sha3_256", "sha3_512", "blake2b256", "crystalsKyber", "adler32")
    ]
    graph.append(
        {
            "type": "software_File",
            "spdxId": "urn:acme:dir",
            "creationInfo": "_:creationinfo",
            "name": "src",
            "software_fileKind": "directory",
            "contentType": "text/plain",
        }
    )
    graph.append(
        {
            "type": "Relationship",
            "spdxId": "urn:acme:rel3",
            "creationInfo": "_:creationinfo",
            "relationshipType": "contains",
            "from": "urn:acme:pkg1",
            "to": ["urn:acme:dir"],
            "completeness": "incomplete",
            "startTime": "2024-01-01T00:00:00Z",
            "endTime": "2025-01-01T00:00:00Z",
        }
    )
    return document


@pytest.mark.parametrize("step", SPDX3_STEPS, ids=_id)
@pytest.mark.parametrize("name", ["spdx3_conformant", "spdx3_minimal", "spdx3_multi_type"])
def test_a_real_spdx3_file_survives_every_step(name, step, tmp_path):
    _unchanged(_read(TEST_DATA / f"{name}.json"), step, SPDX3_STEPS[step], tmp_path)


@pytest.mark.parametrize("step", SPDX3_STEPS, ids=_id)
def test_what_the_spdx3_model_has_no_field_for_survives_every_step(step, tmp_path):
    document = _spdx3_with_everything()
    assert validate_sbom_data(document, "spdx", "3.0.1").valid

    result = _unchanged(document, step, SPDX3_STEPS[step], tmp_path)

    assert validate_sbom_data(result, "spdx", "3.0.1").valid


def test_augmenting_does_not_claim_to_have_made_the_elements(tmp_path):
    document = _spdx3_with_everything()

    result = _unchanged(document, _augment, SPDX3_STEPS[_augment], tmp_path)

    before = {e.get("spdxId"): e for e in document["@graph"]}
    changed = [e["type"] for e in result["@graph"] if e != before.get(e.get("spdxId"), e)]
    assert changed == ["SpdxDocument"]


def test_an_edit_to_an_spdx3_document_leaves_the_rest_alone(tmp_path):
    document = _spdx3_with_everything()
    payload = parse_spdx3_data(copy.deepcopy(document))
    package = get_spdx3_root_package(payload)
    package.summary = "An app"
    package.download_location = None
    package.verified_using = package.verified_using[1:]
    package.primary_purpose = SoftwarePurpose.APPLICATION

    write_spdx3_file(payload, str(tmp_path / "sbom.json"))

    expected = next(e for e in document["@graph"] if e["type"] == "software_Package")
    expected["summary"] = "An app"
    del expected["software_downloadLocation"]
    del expected["verifiedUsing"][0]
    expected["software_primaryPurpose"] = "application"
    assert _read(tmp_path / "sbom.json") == document


@pytest.mark.parametrize(
    ("spelled", "spec"),
    [
        ("sha3256", "sha3_256"),
        ("sha3512", "sha3_512"),
        ("blake2B256", "blake2b256"),
        ("crystalsKyber", "crystalsKyber"),
    ],
)
def test_a_hash_algorithm_is_spelled_the_way_the_spec_does(spelled, spec, tmp_path):
    """spdx-tools writes the first, which the schema refuses, and so did the action."""
    document = _spdx3_with_everything()
    package = next(e for e in document["@graph"] if e["type"] == "software_Package")
    package["verifiedUsing"] = [{"type": "Hash", "algorithm": spelled, "hashValue": "a" * 64}]
    payload = parse_spdx3_data(document)
    # Minted rather than carried over, so that it is the model that spells it.
    payload.arrived = None

    write_spdx3_file(payload, str(tmp_path / "sbom.json"))

    result = _read(tmp_path / "sbom.json")
    package = next(e for e in result["@graph"] if e["type"] == "software_Package")
    assert package["verifiedUsing"][0]["algorithm"] == spec


# --- SPDX 2 ----------------------------------------------------------------


def _parse_and_write_spdx2(path: Path) -> None:
    write_spdx_document(load_spdx_document(str(path)), str(path))


#: The short form of the DESCRIBES relationships, which consumers look for.
SPDX2_STEPS: dict[Step, set[str]] = {
    _parse_and_write_spdx2: {".documentDescribes"},
    _add_hashes: set(),
    _override_with_the_same: set(),
    # The action names itself as a tool, and as a processor of the root.
    _augment: {
        ".documentDescribes",
        ".creationInfo.creators[]",
        ".packages[].externalRefs",
        ".packages[].externalRefs[]",
    },
    # What the name of an operating system or a lockfile says about itself.
    _enrich: {
        ".documentDescribes",
        ".packages[].comment",
        ".packages[].description",
        ".packages[].versionInfo",
    },
    _finalize: set(),
}


def _spdx2_with_everything(version: str) -> dict[str, Any]:
    """A valid document that uses what spdx-tools moves, renames or has no field for."""
    category = "PACKAGE_MANAGER" if version == "2.2" else "PACKAGE-MANAGER"
    package: dict[str, Any] = {
        "SPDXID": "SPDXRef-app",
        "name": "app",
        "versionInfo": "1.0",
        "downloadLocation": "NOASSERTION",
        "filesAnalyzed": True,
        "packageVerificationCode": {"packageVerificationCodeValue": "d" * 40},
        "hasFiles": ["SPDXRef-file"],
        "licenseConcluded": "(MIT AND LicenseRef-acme)",
        "licenseDeclared": "NONE",
        "licenseInfoFromFiles": ["MIT"],
        "copyrightText": "NOASSERTION",
        "attributionTexts": ["Made by Acme"],
        "externalRefs": [
            {"referenceCategory": category, "referenceType": "purl", "referenceLocator": "pkg:pypi/app@1.0"},
            {"referenceCategory": "OTHER", "referenceType": "acme", "referenceLocator": "x", "comment": "internal"},
        ],
        "annotations": [
            {
                "annotationDate": "2024-01-01T00:00:00Z",
                "annotationType": "REVIEW",
                "annotator": "Person: Ann",
                "comment": "checked",
            }
        ],
    }
    if version == "2.3":
        package |= {"primaryPackagePurpose": "OPERATING-SYSTEM", "releaseDate": "2024-01-01T00:00:00Z"}
    return {
        "spdxVersion": f"SPDX-{version}",
        "SPDXID": "SPDXRef-DOCUMENT",
        "name": "app",
        "dataLicense": "CC0-1.0",
        "documentNamespace": "https://acme.test/app",
        "comment": "for the release",
        "creationInfo": {"created": "2024-01-01T00:00:00Z", "creators": ["Tool: acme"], "licenseListVersion": "3.20"},
        "externalDocumentRefs": [
            {
                "externalDocumentId": "DocumentRef-base",
                "spdxDocument": "https://acme.test/base",
                "checksum": {"algorithm": "SHA1", "checksumValue": "a" * 40},
            }
        ],
        "hasExtractedLicensingInfos": [
            {
                "licenseId": "LicenseRef-acme",
                "extractedText": "Do as you like",
                "name": "Acme",
                "seeAlsos": ["https://a.test"],
            }
        ],
        "documentDescribes": ["SPDXRef-app"],
        "packages": [package],
        "files": [
            {
                "SPDXID": "SPDXRef-file",
                "fileName": "./app.py",
                "checksums": [{"algorithm": "SHA1", "checksumValue": "b" * 40}],
                "licenseConcluded": "MIT",
                "licenseInfoInFiles": ["MIT"],
                "copyrightText": "NONE",
                "fileContributors": ["Ann"],
                "noticeText": "notice",
            }
        ],
        "snippets": [
            {
                "SPDXID": "SPDXRef-snippet",
                "name": "main",
                "snippetFromFile": "SPDXRef-file",
                "licenseConcluded": "MIT",
                "licenseInfoInSnippets": ["MIT"],
                "copyrightText": "NONE",
                "ranges": [
                    {
                        "startPointer": {"reference": "SPDXRef-file", "offset": 1},
                        "endPointer": {"reference": "SPDXRef-file", "offset": 9},
                    }
                ],
            }
        ],
        "relationships": [
            {
                "spdxElementId": "SPDXRef-app",
                "relationshipType": "DEPENDS_ON",
                "relatedSpdxElement": "DocumentRef-base:SPDXRef-os",
                "comment": "at run time",
            }
        ],
    }


@pytest.mark.parametrize("step", SPDX2_STEPS, ids=_id)
@pytest.mark.parametrize("source", _real_files("*.spdx.json"), ids=_id)
def test_a_real_spdx2_file_survives_every_step(source, step, tmp_path):
    _unchanged(_read(source), step, SPDX2_STEPS[step], tmp_path)


@pytest.mark.parametrize("step", SPDX2_STEPS, ids=_id)
@pytest.mark.parametrize("version", ["2.2", "2.3"])
def test_what_the_spdx2_model_changes_survives_every_step(version, step, tmp_path):
    document = _spdx2_with_everything(version)
    assert validate_sbom_data(document, "spdx", version).valid

    result = _unchanged(document, step, SPDX2_STEPS[step], tmp_path)

    assert validate_sbom_data(result, "spdx", version).valid


def test_a_2_2_document_with_the_2_3_spelling_is_put_right(tmp_path):
    document = _spdx2_with_everything("2.2")
    document["packages"][0]["externalRefs"][0]["referenceCategory"] = "PACKAGE-MANAGER"
    path = tmp_path / "sbom.json"
    path.write_text(json.dumps(document), encoding="utf-8")

    _parse_and_write_spdx2(path)

    assert _read(path) == _spdx2_with_everything("2.2")


@pytest.mark.parametrize(("version", "category"), [("2.2", "PACKAGE_MANAGER"), ("2.3", "PACKAGE-MANAGER")])
def test_an_added_spdx2_package_is_spelled_like_the_rest(version, category, tmp_path, monkeypatch):
    path = tmp_path / "sbom.json"
    path.write_text(json.dumps(_spdx2_with_everything(version)), encoding="utf-8")
    monkeypatch.setenv("ADDITIONAL_PACKAGES", "pkg:npm/left-pad@1.3.0")
    monkeypatch.chdir(tmp_path)

    assert inject_additional_packages(str(path)) == 1

    result = _read(path)
    assert [p["name"] for p in result["packages"]] == ["app", "left-pad"]
    assert result["packages"][0] == _spdx2_with_everything(version)["packages"][0]
    assert result["packages"][1]["externalRefs"][0]["referenceCategory"] == category


# --- signatures ------------------------------------------------------------


@pytest.mark.parametrize("version", VERSIONS[1:])
def test_a_signature_stays_on_what_was_not_changed(version, tmp_path):
    document = _with_everything(version)
    document["components"][0]["signature"] = SIGNATURE
    document["signature"] = SIGNATURE
    # Finalizing adds a completeness statement, which would break the signature.
    del document["compositions"]
    for step in (_parse_and_write, _finalize):
        assert _unchanged(document, step, set(), tmp_path)["signature"] == SIGNATURE


@pytest.mark.parametrize("version", VERSIONS[1:])
def test_a_signature_goes_with_what_it_signed(version, caplog):
    """A signature that no longer matches says the document was tampered with."""
    document = _with_everything(version)
    document["components"][0]["signature"] = SIGNATURE
    document["components"].append({"type": "library", "bom-ref": "b", "name": "b", "signature": SIGNATURE})
    document["signature"] = SIGNATURE
    bom = load_cyclonedx_bom(document)
    next(c for c in bom.components if c.name == "lib").description = "A library"

    result = json.loads(serialize_cyclonedx_bom(bom, version))

    assert "signature" not in result
    assert "signature" not in result["components"][0]
    assert result["components"][-1]["signature"] == SIGNATURE
    assert "Removed the signature of lib" in caplog.text


def test_a_repair_made_while_reading_counts_as_a_change():
    document = _with_everything("1.6")
    document["signature"] = SIGNATURE
    document["components"][0]["licenses"] = [{"license": {"id": "Not an SPDX id"}}]

    result = json.loads(serialize_cyclonedx_bom(load_cyclonedx_bom(document), "1.6"))

    assert result["components"][0]["licenses"] == [{"license": {"name": "Not an SPDX id"}}]
    assert "signature" not in result


# --- what the library used to make up --------------------------------------


def test_no_component_is_said_to_have_no_dependencies(tmp_path):
    """An empty entry in the graph is a claim. A missing one means unknown."""
    document = _with_everything("1.6")
    document["components"].append({"type": "library", "bom-ref": "unknown", "name": "unknown", "version": "1"})
    _unchanged(document, _parse_and_write, set(), tmp_path)
    _unchanged(document, _augment, CYCLONEDX_STEPS[_augment], tmp_path)


def test_a_changed_document_that_had_no_identity_gets_one():
    document = {"bomFormat": "CycloneDX", "specVersion": "1.4", "components": [{"type": "library", "name": "a"}]}
    bom = load_cyclonedx_bom(document)
    assert json.loads(serialize_cyclonedx_bom(bom, "1.4")) == document

    next(iter(bom.components)).version = "2"
    result = json.loads(serialize_cyclonedx_bom(bom, "1.4"))

    assert result["components"] == [{"type": "library", "name": "a", "version": "2"}]
    assert result["version"] == 1
    assert result["serialNumber"].startswith("urn:uuid:")
    assert result["metadata"]["timestamp"]


def test_components_without_a_bom_ref_are_named_the_same_way_twice(tmp_path):
    """The graph can only link what has a name. The library's names are random numbers."""
    document = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "metadata": {"component": {"type": "application", "name": "app", "version": "1"}},
        "components": [
            {"type": "library", "name": "a", "version": "1", "purl": "pkg:npm/a@1", "data": [{"type": "other"}]},
            {"type": "library", "name": "a", "version": "1", "group": "x", "purl": "pkg:npm/a@1"},
        ],
    }
    path = tmp_path / "sbom.json"
    graphs = []
    for _ in range(2):
        path.write_text(json.dumps(document), encoding="utf-8")
        _augment(path)
        graphs.append(_read(path)["dependencies"])
    assert graphs[0] == graphs[1] == [{"ref": "pkg:generic/app@1", "dependsOn": ["pkg:npm/a@1", "pkg:npm/a@1#2"]}]
    assert _read(path)["components"][0]["data"] == [{"type": "other"}]


# --- the comparison itself -------------------------------------------------


@pytest.mark.parametrize(
    ("original", "before", "after", "expected"),
    [
        pytest.param([1, 1, 2], [1, 2], [2], [2], id="a duplicate of what was removed goes too"),
        pytest.param([{"a": 1, "x": 1}], [{"a": 1}], [], [], id="an item goes with what the model did not hold of it"),
        pytest.param([{"a": "%3A"}], [{"a": ":"}], [], [], id="an item the model rewrote does not come back"),
        pytest.param(
            [{"a": "%3A"}, {"a": 1, "x": 1}],
            [{"a": ":"}, {"a": 1}],
            [{"a": 1}],
            [{"a": 1}],
            id="when it is unclear which item was removed the model's list is used",
        ),
        pytest.param([{"a": 1, "x": 1}], [{"a": 1}], [{"a": 1}, {"a": 2}], [{"a": 1, "x": 1}, {"a": 2}], id="added"),
        pytest.param({"a": []}, {}, {"a": [1]}, {"a": [1]}, id="an empty list the model left out can be filled"),
        pytest.param({}, {"a": {"b": 1}}, {"a": {"b": 1, "c": 2}}, {"a": {"c": 2}}, id="a default is not an edit"),
        pytest.param({"a": {"b": 1}}, {"a": {"b": 1}}, {"a": "text"}, {"a": "text"}, id="another type"),
    ],
)
def test_carry_over(original, before, after, expected):
    assert carry_over(original, before, after) == expected


@pytest.mark.parametrize(
    ("original", "before", "after", "expected"),
    [
        pytest.param(
            [{"name": "a", "x": 1}, {"name": "a", "v": 2, "x": 2}, {"name": "b", "x": 3}],
            [{"name": "a"}, {"name": "a", "v": 2}, {"name": "b"}],
            [{"name": "b", "d": 1}, {"name": "a", "v": 2, "d": 1}, {"name": "a", "d": 1}],
            [{"name": "a", "x": 1, "d": 1}, {"name": "a", "v": 2, "x": 2, "d": 1}, {"name": "b", "x": 3, "d": 1}],
            id="all edited, and in another order",
        ),
        pytest.param(
            [{"name": "a", "v": 1, "x": 1}, {"name": "a", "v": 2, "x": 2}],
            [{"name": "a", "v": 1}, {"name": "a", "v": 2}],
            [{"name": "a", "v": 2}],
            [{"name": "a", "v": 2, "x": 2}],
            id="one removed",
        ),
        pytest.param(
            [{"name": "a", "x": 1}, {"name": "a", "x": 2}],
            [{"name": "a"}],
            [{"name": "a", "d": 1}],
            [{"name": "a", "x": 1, "d": 1}, {"name": "a", "x": 2, "d": 1}],
            id="the model merged them",
        ),
        pytest.param(
            [{"name": "a", "x": 1}, {"name": "a", "x": 2}],
            [{"name": "a"}, {"name": "a"}],
            [{"name": "a"}, {"name": "a"}, {"name": "a", "v": 3}],
            [{"name": "a", "x": 1}, {"name": "a", "x": 2}, {"name": "a", "v": 3}],
            id="one added",
        ),
        pytest.param([{"name": "a"}], [], [{"name": "a", "v": 1}], [{"name": "a", "v": 1}], id="not modelled"),
        pytest.param([], [{"name": "a"}], [{"name": "a", "v": 1}], [{"name": "a", "v": 1}], id="made up and edited"),
    ],
)
def test_carry_over_when_a_name_is_used_twice(original, before, after, expected):
    assert carry_over(original, before, after) == expected


@pytest.mark.parametrize("identifier", ["bom-ref", None])
def test_a_repeated_cyclonedx_component_costs_the_others_nothing(identifier):
    document = _with_everything("1.6")
    components = [
        {"type": "library", "name": name, "version": "1", "data": [{"type": "other", "name": name}]}
        for name in ("a", "b", "c")
    ]
    components.append(components[0] | {"description": "Another one", "purl": "pkg:npm/a@1"})
    if identifier:
        components = [{identifier: component["name"], **component} for component in components]
    document["components"] += components
    bom = load_cyclonedx_bom(copy.deepcopy(document))
    for component in bom.components:
        component.author = "Jo"

    result = json.loads(serialize_cyclonedx_bom(bom, "1.6"))

    assert result["components"] == [component | {"author": "Jo"} for component in document["components"]]


def test_a_repeated_spdx3_element_costs_the_others_nothing(tmp_path):
    document = _spdx3_with_everything()
    document["@graph"].append(copy.deepcopy(next(e for e in document["@graph"] if e["type"] == "software_File")))
    assert validate_sbom_data(document, "spdx", "3.0.1").valid
    payload = parse_spdx3_data(copy.deepcopy(document))
    get_spdx3_root_package(payload).package_version = "9.9"

    write_spdx3_file(payload, str(tmp_path / "sbom.json"))

    next(e for e in document["@graph"] if e["type"] == "software_Package")["software_packageVersion"] = "9.9"
    assert _read(tmp_path / "sbom.json") == document


def test_a_creation_info_that_nothing_refers_to_is_not_ours_to_drop(tmp_path):
    document = _spdx3_with_everything()
    unnamed = {key: value for key, value in document["@graph"][0].items() if key != "@id"}
    assert unnamed["type"] == "CreationInfo"
    document["@graph"].append(unnamed)
    assert validate_sbom_data(document, "spdx", "3.0.1").valid
    for step, allowed in SPDX3_STEPS.items():
        _unchanged(document, step, allowed, tmp_path)


def test_a_repeated_spdx2_package_costs_the_others_nothing(tmp_path):
    document = _spdx2_with_everything("2.3")
    document["packages"].append(copy.deepcopy(document["packages"][0]))
    path = tmp_path / "sbom.json"
    path.write_text(json.dumps(document), encoding="utf-8")
    loaded = load_spdx_document(str(path))
    for package in loaded.packages:
        package.summary = "An app"

    write_spdx_document(loaded, str(path))

    assert _read(path)["packages"] == [package | {"summary": "An app"} for package in document["packages"]]


def test_an_injected_package_can_be_named_by_the_graph(tmp_path, monkeypatch):
    monkeypatch.setenv("ADDITIONAL_PACKAGES", "pkg:npm/extra@1.0.0")
    document = _with_everything("1.6")
    path = tmp_path / "sbom.json"
    path.write_text(json.dumps(document), encoding="utf-8")

    assert inject_additional_packages(str(path)) == 1

    damaged, added = differences(document, _read(path))
    assert (damaged, added) == ([], [".components[]"])
    assert _read(path)["components"][-1]["bom-ref"] == "pkg:npm/extra@1.0.0"


@pytest.mark.parametrize(
    ("step", "read"),
    [
        (lambda path: _apply_sbom_version_override(str(path), MagicMock(component_version="9.9.9")), 0),
        (lambda path: _apply_sbom_name_override(str(path), MagicMock(component_name="renamed")), 0),
        (lambda path: _apply_sbom_purl_override(str(path), MagicMock(component_purl="pkg:generic/x@1")), 0),
        (_add_hashes, 0),
        (_augment, 3),
    ],
    ids=["version", "name", "purl", "no hashes", "augment"],
)
def test_components_are_read_only_where_they_are_edited(step, read, tmp_path):
    """Reading them took seconds for a large document, once for every field of the root that was set."""
    components = [{"type": "library", "name": name, "bom-ref": name, "unknown": name} for name in "abc"]
    document = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "version": 1,
        "metadata": {"component": {"type": "application", "name": "root", "bom-ref": "root"}},
        "components": components,
        "dependencies": [{"ref": "root", "dependsOn": ["a", "b", "c"]}],
        "vulnerabilities": [{"id": "CVE-1", "affects": [{"ref": "a"}]}],
    }
    path = tmp_path / "sbom.json"
    path.write_text(json.dumps(document), encoding="utf-8")
    counted = []

    def from_json(data):
        counted.append(len(data.get("components", [])))
        return original(data)

    original = Bom.from_json
    with patch.object(Bom, "from_json", from_json):
        step(path)

    assert counted == [read]
    written = _read(path)
    assert written["metadata"] != document["metadata"] or step is _add_hashes
    for name in ("components", "dependencies", "vulnerabilities"):
        assert written[name] == document[name]


def test_a_document_of_which_only_the_root_was_read_is_not_written_without_the_rest():
    data = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "version": 1,
        "components": [{"type": "library", "name": "a"}],
    }
    bom = load_cyclonedx_bom(data, root_only=True)
    assert json.loads(serialize_cyclonedx_bom(bom, "1.6"))["components"] == data["components"]
    with pytest.raises(ValueError, match="Only the root"):
        serialize_cyclonedx_bom(bom, "1.5")
    del bom._carried
    with pytest.raises(ValueError, match="Only the root"):
        serialize_cyclonedx_bom(bom, "1.6")
