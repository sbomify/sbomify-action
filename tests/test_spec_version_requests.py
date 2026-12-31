"""SPEC_VERSION is a request: the document has that version, or the run says no.

Two ways it was ignored. The native generators declared their SPDX output as
"SPDX-2.3", which no SPEC_VERSION can match, so asking for the default version
took the project away from them. And the CycloneDX version was accepted, never
passed to the tool, and reported back as if it had been.
"""

from __future__ import annotations

import json
import re
import shutil
from pathlib import Path

import pytest

from sbomify_action._generation import GeneratorRegistry, create_default_registry, utils
from sbomify_action._generation.generators import cyclonedx_cargo, cyclonedx_gomod, cyclonedx_jvm
from sbomify_action._generation.protocol import CYCLONEDX_VERSIONS, SPDX_VERSIONS, FormatVersion, GenerationInput
from sbomify_action._generation.result import GenerationResult
from sbomify_action.cli.main import Config, build_config, run_pipeline
from sbomify_action.exceptions import ConfigurationError, SBOMGenerationError
from sbomify_action.validation import validate_sbom_file_auto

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


def _document(version: str, *, empty: bool = False) -> str:
    components = [] if empty else [{"type": "library", "name": "left-pad", "version": "1.0.0"}]
    return json.dumps(
        {"bomFormat": "CycloneDX", "specVersion": version, "version": 1, "metadata": {}, "components": components}
    )


def _fake_build_tool(cmd, name, cwd=None, **_kwargs):
    """Write what the real tool writes: its own default unless told a version."""
    project = Path(cwd)
    line = " ".join(cmd)
    if name == "cyclonedx-gomod":
        told, default = re.search(r"-output-version (\S+)", line), "1.6"
        written = Path(cmd[cmd.index("-output") + 1])
    elif name == "cyclonedx-maven":
        # -DschemaVersion would also replace a <properties> entry of that name.
        assert "schemaVersion" not in line
        told, default = None, "1.6"
        written = project / "target" / "bom.json"
    elif name == "cyclonedx-gradle":
        script = Path(cmd[cmd.index("-I") + 1])
        told, default = re.search(r"schemaVersion = org\.cyclonedx\.Version\.VERSION_(\d+)", script.read_text()), "1.6"
        written = script.parent / "bom.json"
    else:
        told, default = re.search(r'set every bomSchemaVersion := "([^"]+)"', line), "1.7"
        written = project / "target" / "demo-1.0.bom.json"
    written.parent.mkdir(parents=True, exist_ok=True)
    version = told.group(1) if told else default
    written.write_text(_document(version if "." in version else f"{version[0]}.{version[1:]}"))


@pytest.fixture
def fake_tools(monkeypatch):
    for module in (cyclonedx_jvm, cyclonedx_gomod):
        monkeypatch.setattr(module, "ensure_runtime", lambda name: None)
        monkeypatch.setattr(module, "run_command", _fake_build_tool)
    monkeypatch.setattr(cyclonedx_jvm, "bundle_wrappers", lambda provider: {})
    monkeypatch.setattr(cyclonedx_jvm, "bundle_plugin_version", lambda provider, name: "9.9.9")


BUILD_TOOLS = [
    (cyclonedx_jvm.CycloneDXMavenGenerator, "pom.xml"),
    (cyclonedx_jvm.CycloneDXGradleGenerator, "build.gradle"),
    (cyclonedx_jvm.CycloneDXSbtGenerator, "build.sbt"),
    (cyclonedx_gomod.CycloneDXGomodGenerator, "go.mod"),
]


@pytest.mark.parametrize("asked_for", [None, "1.4", "1.5", "1.6"])
@pytest.mark.parametrize(("generator", "build_file"), BUILD_TOOLS)
def test_the_document_has_the_version_that_was_asked_for(
    in_the_image, fake_tools, tmp_path, generator, build_file, asked_for
):
    (tmp_path / "main.go").touch()  # the Go generator reads sources
    output = tmp_path / "out.json"
    registry = GeneratorRegistry()
    registry.register(generator())
    result = registry.generate(
        GenerationInput(lock_file=str(tmp_path / build_file), output_file=str(output), spec_version=asked_for)
    )
    assert result.success, result.error_message
    assert result.validation_error is None
    assert json.loads(output.read_text())["specVersion"] == result.spec_version == (asked_for or "1.6")


@pytest.mark.parametrize(("generator", "build_file"), BUILD_TOOLS)
def test_an_spdx_version_is_not_passed_to_a_cyclonedx_tool(fake_tools, tmp_path, monkeypatch, generator, build_file):
    converted = {}

    def convert(cyclonedx, output, _cwd, spec_version):
        converted.update(source=json.loads(cyclonedx.read_text())["specVersion"], target=spec_version)
        output.write_text("{}")

    for module in (cyclonedx_jvm, cyclonedx_gomod):
        monkeypatch.setattr(module, "convert_to_spdx", convert)
    result = generator().generate(
        GenerationInput(
            lock_file=str(tmp_path / build_file),
            output_file=str(tmp_path / "out.json"),
            output_format="spdx",
            spec_version="2.2",
        )
    )
    assert result.success, result.error_message
    assert converted == {"source": "1.6", "target": "2.2"}


class _Writes:
    """A generator that claims every version and writes the one it likes."""

    supported_formats = [FormatVersion("cyclonedx", CYCLONEDX_VERSIONS, "1.6")]

    def __init__(self, name: str, priority: int, version: str | None, *, empty: bool = False) -> None:
        self.name, self.priority, self.version, self.empty = name, priority, version, empty

    def supports(self, _input: GenerationInput) -> bool:
        return True

    def generate(self, input: GenerationInput) -> GenerationResult:
        output = Path(input.output_file)
        if self.version:
            output.write_text(_document(self.version, empty=self.empty))
        outcome = GenerationResult.success_result if output.exists() else GenerationResult.failure_result
        first = str(output) if output.exists() else "wrote nothing"
        return outcome(first, "cyclonedx", input.spec_version or "1.6", self.name)


def _generate(tmp_path: Path, monkeypatch, asked_for: str | None, *generators: _Writes) -> GenerationResult:
    # As in our image, where a broken generator ends the run.
    monkeypatch.setenv("SBOMIFY_IN_CONTAINER", "1")
    registry = GeneratorRegistry()
    for generator in generators:
        registry.register(generator)
    return registry.generate(
        GenerationInput(lock_file="pom.xml", output_file=str(tmp_path / "out.json"), spec_version=asked_for)
    )


@pytest.mark.parametrize(("written", "asked_for"), [("1.6", "1.5"), ("1.5", "1.6"), ("1.7", "1.4")])
def test_another_version_than_asked_for_is_converted(tmp_path, monkeypatch, written, asked_for):
    """A pom.xml can set the version. The better generator must not lose its turn over that."""
    result = _generate(
        tmp_path, monkeypatch, asked_for, _Writes("native", 10, written), _Writes("scanner", 20, asked_for)
    )
    assert (result.success, result.generator_name, result.spec_version) == (True, "native", asked_for)
    assert result.validation_error is None
    document = json.loads((tmp_path / "out.json").read_text())
    assert document["specVersion"] == asked_for
    assert [component["name"] for component in document["components"]] == ["left-pad"]


def test_a_converted_document_without_components_still_counts_as_empty(tmp_path, monkeypatch):
    result = _generate(
        tmp_path, monkeypatch, "1.5", _Writes("empty", 10, "1.6", empty=True), _Writes("scanner", 20, "1.5")
    )
    assert (result.success, result.generator_name) == (True, "scanner")


@pytest.fixture
def no_conversion(monkeypatch):
    def refuse(_bom, _version):
        raise ValueError("not possible")

    monkeypatch.setattr("sbomify_action._generation.registry.serialize_cyclonedx_bom", refuse)


def test_a_version_that_cannot_be_converted_to_is_a_failure(no_conversion, tmp_path, monkeypatch):
    # The second one writes nothing: the first one's document must not pass for its own.
    monkeypatch.setenv("SBOMIFY_ALLOW_GENERATOR_FALLBACK", "1")
    generators = _Writes("stubborn", 10, "1.6"), _Writes("broken", 20, None)
    result = _generate(tmp_path, monkeypatch, "1.2", *generators)
    assert not result.success
    assert "wrote CycloneDX 1.6 where 1.2 was asked for" in result.error_message

    # Without that switch a weaker generator does not step in, as for every other failure.
    monkeypatch.delenv("SBOMIFY_ALLOW_GENERATOR_FALLBACK")
    with pytest.raises(SBOMGenerationError, match="Generator 'stubborn' claimed this input and then failed"):
        _generate(tmp_path, monkeypatch, "1.2", *generators)


def test_a_refused_version_does_not_take_an_empty_document_along(no_conversion, tmp_path, monkeypatch):
    """A project without dependencies is entitled to the empty document it got."""
    monkeypatch.setenv("SBOMIFY_ALLOW_GENERATOR_FALLBACK", "1")
    result = _generate(
        tmp_path, monkeypatch, "1.2", _Writes("empty", 10, "1.2", empty=True), _Writes("stubborn", 20, "1.6")
    )
    assert (result.success, result.generator_name) == (True, "empty")
    assert json.loads((tmp_path / "out.json").read_text())["specVersion"] == "1.2"


def test_a_version_nobody_asked_for_is_reported_as_it_is(tmp_path, monkeypatch):
    result = _generate(tmp_path, monkeypatch, None, _Writes("modern", 10, "1.7"))
    assert (result.success, result.spec_version, result.validation_error) == (True, "1.7", None)


# ---------------------------------------------------------------------------
# LOCK_FILE=none: an SBOM built only from ADDITIONAL_PACKAGES, without a generator.


def _from_additional_packages(tmp_path: Path, monkeypatch, sbom_format: str, spec_version: str | None) -> None:
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("ADDITIONAL_PACKAGES", "pkg:pypi/requests@2.31.0")
    run_pipeline(
        build_config(
            lock_file="none",
            sbom_format=sbom_format,
            spec_version=spec_version,
            component_name="app",
            component_version="1.0.0",
            augment=True,  # which refuses a document that its schema refuses
            upload=False,
            output_file="out.json",
        )
    )


@pytest.mark.parametrize(
    ("sbom_format", "asked_for", "written"),
    [
        *(("cyclonedx", version, version) for version in ("1.3", "1.4", "1.5", "1.6", "1.7")),
        ("cyclonedx", None, "1.6"),
        ("spdx", "2.2", "2.2"),
        ("spdx", "2.3", "2.3"),
        ("spdx", "3.0.1", "3.0.1"),
        ("spdx", None, "2.3"),
    ],
)
def test_an_sbom_of_additional_packages_has_the_version_that_was_asked_for(
    tmp_path, monkeypatch, sbom_format, asked_for, written
):
    _from_additional_packages(tmp_path, monkeypatch, sbom_format, asked_for)

    checked = validate_sbom_file_auto(str(tmp_path / "out.json"))
    assert (checked.sbom_format, checked.spec_version, checked.valid) == (sbom_format, written, True)


def test_cyclonedx_1_2_takes_what_a_run_adds_to_it(tmp_path, monkeypatch):
    """On its own because no 1.2 schema ships here to check it against."""
    _from_additional_packages(tmp_path, monkeypatch, "cyclonedx", "1.2")

    document = json.loads((tmp_path / "out.json").read_text())
    root = document["metadata"]["component"]
    assert (document["specVersion"], root["name"], root["version"]) == ("1.2", "app", "1.0.0")
    assert [component["name"] for component in document["components"]] == ["requests"]


@pytest.mark.parametrize(
    ("sbom_format", "asked_for", "supported"),
    [
        ("cyclonedx", "1.1", "1.2, 1.3, 1.4, 1.5, 1.6, 1.7"),
        ("spdx", "2.1", "2.2, 2.3, 3.0.1"),
        ("spdx", "3.0.0", "3.0.1"),
    ],
)
def test_a_version_that_additional_packages_cannot_have_is_refused(monkeypatch, sbom_format, asked_for, supported):
    monkeypatch.setenv("ADDITIONAL_PACKAGES", "pkg:pypi/requests@2.31.0")
    config = Config(
        token="", component_id="", upload=False, lock_file="none", sbom_format=sbom_format, spec_version=asked_for
    )
    with pytest.raises(ConfigurationError, match=f"Invalid spec_version '{asked_for}'.* {supported}"):
        config.validate()
