"""A version override changes the version, and nothing that identifies something."""

import json
from pathlib import Path
from unittest.mock import MagicMock

import pytest

from sbomify_action.augmentation import augment_cyclonedx_sbom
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
