"""The SBOM is the document this run wrote, whatever else lies in the checkout.

The Gradle and sbt generators took the largest matching file in the whole tree,
so a committed sbom.json, a test fixture or an earlier run's output was
published in place of the new one whenever it listed more components.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from sbomify_action._generation.generators import cyclonedx_jvm as jvm
from sbomify_action._generation.protocol import GenerationInput


def _write(path: Path, *names: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    components = [{"type": "library", "name": name, "version": "1"} for name in names]
    path.write_text(
        json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1, "components": components})
    )


OLD = [f"old-{number}" for number in range(9)]


@pytest.fixture
def generate(tmp_path, monkeypatch):
    """Run a generator against a stand-in for its build tool; return the component names."""
    monkeypatch.setattr(jvm, "ensure_runtime", lambda name: None)
    monkeypatch.setattr(jvm, "bundle_wrappers", lambda provider: {})
    monkeypatch.setattr(jvm, "bundle_plugin_version", lambda provider, name: "9.9.9")
    project = tmp_path / "project"
    project.mkdir()

    def run(generator, build_file, tool):
        monkeypatch.setattr(jvm, "run_command", lambda cmd, name, **kwargs: tool(project, cmd))
        output = tmp_path / "out.json"
        result = generator().generate(
            GenerationInput(lock_file=str(project / build_file), output_file=str(output), output_format="cyclonedx")
        )
        if not result.success:
            return result.error_message
        return [component["name"] for component in json.loads(output.read_text())["components"]]

    run.project = project
    return run


def _gradle(project: Path, cmd: list[str]) -> None:
    """The plugin writes an aggregate per project, the invoked one where it is told to."""
    init_script = Path(cmd[cmd.index("-I") + 1])
    redirected = "jsonOutput" in init_script.read_text()
    _write(project / "app" / "build/reports/cyclonedx/bom.json", "commons-io")
    _write(
        init_script.parent / "bom.json" if redirected else project / "build/reports/cyclonedx/bom.json",
        "commons-io",
        "slf4j-api",
    )


def test_gradle_ignores_every_document_that_was_already_there(generate):
    for place in ("sbom.json", "docs/sbom.json", "app/build/reports/cyclonedx/bom.json", "bom.json"):
        _write(generate.project / place, *OLD)
    assert generate(jvm.CycloneDXGradleGenerator, "build.gradle", _gradle) == ["commons-io", "slf4j-api"]


def test_gradle_fails_when_the_plugin_wrote_nothing(generate):
    _write(generate.project / "build/reports/cyclonedx/bom.json", *OLD)
    outcome = generate(jvm.CycloneDXGradleGenerator, "build.gradle", lambda project, cmd: None)
    assert "wrote no output file" in outcome


def test_gradle_leaves_nothing_in_the_checkout(generate):
    seen = []
    generate(jvm.CycloneDXGradleGenerator, "build.gradle", lambda project, cmd: seen.extend(project.rglob("*")))
    assert seen == []


def _sbt(project: Path, _cmd: list[str]) -> None:
    _write(project / "target/root-1.0.bom.json")
    _write(project / "core/target/core-1.0.bom.json", "cats", "circe")


def test_sbt_takes_the_largest_document_of_this_run_only(generate):
    _write(generate.project / "docs/release.bom.json", *OLD)
    # The previous version's file, and one that this run writes again.
    _write(generate.project / "core/target/core-0.9.bom.json", *OLD)
    _write(generate.project / "core/target/core-1.0.bom.json", *OLD)
    (generate.project / "dangling.bom.json").symlink_to("nowhere")
    assert generate(jvm.CycloneDXSbtGenerator, "build.sbt", _sbt) == ["cats", "circe"]


def test_maven_does_not_fall_back_to_an_earlier_document(generate):
    """A pom.xml can configure another output name, which outranks ours."""
    _write(generate.project / "target/bom.json", *OLD)
    outcome = generate(
        jvm.CycloneDXMavenGenerator, "pom.xml", lambda project, cmd: _write(project / "target/custom.json", "junit")
    )
    assert "wrote no output file" in outcome


def test_maven_takes_the_document_it_wrote(generate):
    _write(generate.project / "target/bom.json", *OLD)
    names = generate(
        jvm.CycloneDXMavenGenerator, "pom.xml", lambda project, cmd: _write(project / "target/bom.json", "junit")
    )
    assert names == ["junit"]
