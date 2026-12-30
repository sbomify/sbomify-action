"""SPEC_VERSION is a request: the document has that version, or the run says no.

Two ways it was ignored. The native generators declared their SPDX output as
"SPDX-2.3", which no SPEC_VERSION can match, so asking for the default version
took the project away from them. And the CycloneDX version was accepted, never
passed to the tool, and reported back as if it had been.
"""

from __future__ import annotations

import json
import shutil
from pathlib import Path

import pytest

from sbomify_action._generation import create_default_registry, utils
from sbomify_action._generation.generators import cyclonedx_cargo, cyclonedx_gomod, cyclonedx_jvm
from sbomify_action._generation.protocol import CYCLONEDX_VERSIONS, SPDX_VERSIONS, GenerationInput

PROJECTS = Path(__file__).parent / "test-data" / "projects"

NATIVE = [
    ("java/pom.xml", "cyclonedx-maven"),
    ("java-gradle/build.gradle", "cyclonedx-gradle"),
    ("scala/build.sbt", "cyclonedx-sbt"),
    ("go/go.mod", "cyclonedx-gomod"),
    ("rust/Cargo.lock", "cyclonedx-cargo"),
]


@pytest.fixture
def in_the_image(monkeypatch):
    """Route as inside our image, whatever this machine is."""
    monkeypatch.setenv("SBOMIFY_FETCH_RUNTIMES", "1")
    for module in (cyclonedx_jvm, cyclonedx_gomod):
        monkeypatch.setattr(module, "host_runs_runtimes", lambda: True)
    monkeypatch.setattr(cyclonedx_cargo, "_CARGO_CYCLONEDX_AVAILABLE", True)


@pytest.mark.parametrize("spec_version", [None, *SPDX_VERSIONS])
@pytest.mark.parametrize(("lock_file", "expected"), NATIVE)
def test_an_spdx_version_does_not_change_who_generates(in_the_image, lock_file, expected, spec_version):
    chain = create_default_registry().get_generators_for(
        GenerationInput(lock_file=str(PROJECTS / lock_file), output_format="spdx", spec_version=spec_version)
    )
    assert [g.name for g in chain][:1] == [expected]


def test_every_declared_version_is_one_a_user_can_set():
    settable = {"cyclonedx": CYCLONEDX_VERSIONS, "spdx": SPDX_VERSIONS}
    for generator in create_default_registry().list_generators():
        for declared in generator["formats"]:
            versions = {declared["default"], *declared["versions"]}
            assert versions <= set(settable[declared["format"]]), generator["name"]


@pytest.mark.skipif(not shutil.which("syft"), reason="needs syft")
@pytest.mark.parametrize("spec_version", SPDX_VERSIONS)
def test_a_converted_document_has_the_version_that_was_asked_for(tmp_path, monkeypatch, spec_version):
    monkeypatch.setattr(utils, "ensure_runtime", lambda name: None)
    source = tmp_path / "in.cdx.json"
    source.write_text(json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1, "components": []}))

    utils.convert_to_spdx(source, tmp_path / "out.json", tmp_path, spec_version)

    assert json.loads((tmp_path / "out.json").read_text())["spdxVersion"] == f"SPDX-{spec_version}"
