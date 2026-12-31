"""A version override changes the version, and nothing that identifies something."""

import json
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from sbomify_action.augmentation import augment_cyclonedx_sbom, augment_sbom_from_file
from sbomify_action.cli.main import _apply_sbom_version_override
from sbomify_action.serialization import (
    link_root_dependencies,
    load_cyclonedx_bom,
    sanitize_dependency_graph,
    serialize_cyclonedx_bom,
)

ROOT_REF = "pkg:npm/shop@1.0.0"


def _cyclonedx() -> dict:
    """The root's bom-ref is spelled like its PURL, which is what trivy and cdxgen write."""
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "version": 1,
        "metadata": {
            "component": {
                "type": "application",
                "bom-ref": ROOT_REF,
                "name": "shop",
                "version": "1.0.0",
                "purl": ROOT_REF,
            }
        },
        "components": [{"type": "library", "bom-ref": "lib", "name": "lib", "version": "3"}],
        "dependencies": [{"ref": ROOT_REF, "dependsOn": ["lib"]}],
    }


def _override(document: dict, version: str, tmp_path: Path) -> dict:
    path = tmp_path / "sbom.json"
    path.write_text(json.dumps(document), encoding="utf-8")
    _apply_sbom_version_override(str(path), MagicMock(component_version=version))
    return json.loads(path.read_text(encoding="utf-8"))


def _augment(document: dict, version: str, tmp_path: Path) -> dict:
    """The same override when augmentation is on, with the graph repairs that follow it."""
    bom = augment_cyclonedx_sbom(load_cyclonedx_bom(document), {}, component_version=version)
    sanitize_dependency_graph(bom)
    link_root_dependencies(bom)
    return json.loads(serialize_cyclonedx_bom(bom, document["specVersion"]))


@pytest.mark.parametrize("override", [_override, _augment])
def test_the_root_keeps_its_bom_ref(override, tmp_path):
    """The dependency graph names the root by it, and so does a VEX document elsewhere.

    Augmentation rewrote the bom-ref and not the graph, so the graph still named
    1.0.0, and the repair for dangling references then added a second, invented
    component for it.
    """
    result = override(_cyclonedx(), "2.0.0", tmp_path)

    root = result["metadata"]["component"]
    assert root["version"] == "2.0.0"
    assert root["purl"] == "pkg:npm/shop@2.0.0"
    assert root["bom-ref"] == ROOT_REF
    assert [c["bom-ref"] for c in result["components"]] == ["lib"]
    assert {"ref": ROOT_REF, "dependsOn": ["lib"]} in result["dependencies"]


DIGEST = "sha256:4bcff63911fcb4448bd4fdacec207030997caf25e9bea4045fa6c8c44de311d1"


def _cyclonedx_image(purl: str) -> dict:
    document = _cyclonedx()
    document["metadata"]["component"]["purl"] = purl
    return document


def _spdx2_image(purl: str) -> dict:
    return {
        "spdxVersion": "SPDX-2.3",
        "SPDXID": "SPDXRef-DOCUMENT",
        "dataLicense": "CC0-1.0",
        "name": "shop",
        "documentNamespace": "https://example.com/shop",
        "creationInfo": {"created": "2024-01-01T00:00:00Z", "creators": ["Tool: test"]},
        "documentDescribes": ["SPDXRef-Root"],
        "packages": [
            {
                "SPDXID": "SPDXRef-Root",
                "name": "shop",
                "versionInfo": "1.0.0",
                "downloadLocation": "NOASSERTION",
                "externalRefs": [
                    {"referenceCategory": "PACKAGE-MANAGER", "referenceType": "purl", "referenceLocator": purl}
                ],
            }
        ],
    }


def _spdx3_image(purl: str) -> dict:
    document = json.loads((Path(__file__).parent / "test-data" / "spdx3_conformant.json").read_text(encoding="utf-8"))
    package = next(e for e in document["@graph"] if e["type"] == "software_Package")
    package["software_packageUrl"] = purl
    return document


def _purl_and_version(document: dict) -> tuple[str, str]:
    if "bomFormat" in document:
        root = document["metadata"]["component"]
        return root["purl"], root["version"]
    if "spdxVersion" in document:
        root = document["packages"][0]
        return root["externalRefs"][0]["referenceLocator"], root["versionInfo"]
    root = next(e for e in document["@graph"] if e["type"] == "software_Package")
    return root["software_packageUrl"], root["software_packageVersion"]


def _augment_file(document: dict, version: str, tmp_path: Path) -> dict:
    path = tmp_path / "sbom.json"
    path.write_text(json.dumps(document), encoding="utf-8")
    with patch("sbomify_action.augmentation.fetch_augmentation_metadata", return_value={}):
        augment_sbom_from_file(str(path), str(path), component_version=version, validate=False)
    return json.loads(path.read_text(encoding="utf-8"))


@pytest.mark.parametrize("override", [_override, _augment_file])
@pytest.mark.parametrize("document", [_cyclonedx_image, _spdx2_image, _spdx3_image])
@pytest.mark.parametrize(
    ("before", "after"),
    [
        (f"pkg:oci/shop@{DIGEST}?tag=latest", f"pkg:oci/shop@{DIGEST}?tag=latest"),
        (f"pkg:docker/acme/shop@{DIGEST}", f"pkg:docker/acme/shop@{DIGEST}"),
        ("pkg:oci/shop?tag=latest", "pkg:oci/shop?tag=latest"),
        # A tag, a release and a Debian version with an epoch are versions.
        ("pkg:docker/acme/shop@1.0.0", "pkg:docker/acme/shop@2.0.0"),
        ("pkg:npm/shop@1.0.0", "pkg:npm/shop@2.0.0"),
        ("pkg:deb/debian/shop@1:1.0.0?arch=amd64", "pkg:deb/debian/shop@2.0.0?arch=amd64"),
    ],
)
def test_an_image_digest_is_not_a_version_to_override(before, after, document, override, tmp_path):
    """The digest is what the PURL identifies the image by."""
    purl, version = _purl_and_version(override(document(before), "2.0.0", tmp_path))
    assert version == "2.0.0"
    if document is _spdx3_image and override is _override:
        # The standalone override has never touched the PURL of an SPDX 3 package.
        after = before
    assert purl == after


@pytest.mark.parametrize("override", [_override, _augment_file])
@pytest.mark.parametrize("purl", ["pkg:pypi/shop", "pkg:github/acme/shop"])
def test_a_purl_without_a_version_gets_the_one_of_its_spdx_package(purl, override, tmp_path):
    assert _purl_and_version(override(_spdx2_image(purl), "2.0.0", tmp_path)) == (f"{purl}@2.0.0", "2.0.0")
