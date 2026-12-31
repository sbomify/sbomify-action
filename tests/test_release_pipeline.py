"""The release workflows only run on GitHub, so their rules are checked here.

Steps are taken from the workflow files and run with stand-ins for ``gh`` and
``docker``, so what is tested is the script that will run.
"""

import ast
import json
import os
import re
import shutil
import subprocess
import sys
import tomllib
import zipfile
from importlib.metadata import packages_distributions
from pathlib import Path

import pytest
import yaml

from sbomify_action.tool_manifest import load_tools

REPO_ROOT = Path(__file__).resolve().parent.parent
WORKFLOWS = REPO_ROOT / ".github" / "workflows"


def _jobs(workflow: str) -> dict:
    return yaml.safe_load((WORKFLOWS / workflow).read_text())["jobs"]


def _run_step(job: dict, name: str, cwd: Path, stand_ins: dict[str, str], **env: str) -> subprocess.CompletedProcess:
    """Run one step's script the way the runner does, with fake commands first on PATH."""
    script = next(step["run"] for step in job["steps"] if step.get("name") == name)
    fake_bin = cwd / "fake-bin"
    fake_bin.mkdir(exist_ok=True)
    for command, body in stand_ins.items():
        (fake_bin / command).write_text(f"#!/bin/bash\n{body}\n")
        (fake_bin / command).chmod(0o755)
    return subprocess.run(
        ["bash", "-e", "-c", script],
        cwd=cwd,
        env={"PATH": f"{fake_bin}{os.pathsep}{os.environ['PATH']}", **env},
        capture_output=True,
        text=True,
    )


@pytest.mark.skipif(shutil.which("jq") is None, reason="jq is not installed")
@pytest.mark.parametrize(
    ("answers", "publishes", "asks"),
    [
        ([["success"]], True, 1),
        ([[None], [None], ["success"]], True, 3),
        ([[None], ["failure"]], False, 2),
        ([["cancelled"]], False, 1),
        ([["failure", None], ["failure", "success"]], True, 2),
        ([[]], False, 1),
        ([[None]] * 99, False, 40),
        (["Bad Gateway", ["success"]], True, 2),
        ([], False, 40),
    ],
    ids=[
        "green",
        "in progress, then green",
        "in progress, then red",
        "cancelled",
        "red, but run once more",
        "no run on master",
        "never finishes",
        "one bad answer",
        "GitHub does not answer",
    ],
)
def test_pypi_takes_only_a_commit_that_passed_ci_on_master(tmp_path, answers, publishes, asks):
    """Each answer lists the conclusions of the runs of this commit; a run in progress has none."""
    lines = [
        answer if isinstance(answer, str) else json.dumps({"workflow_runs": [{"conclusion": c} for c in answer]})
        for answer in answers
    ]
    (tmp_path / "answers").write_text("".join(f"{line}\n" for line in lines))
    result = _run_step(
        _jobs("pypi.yaml")["ci-passed"],
        "Require a green CI run on master",
        tmp_path,
        {"gh": 'echo "$2" >> asked\nsed -n "$(($(wc -l < asked)))p" answers | jq -r "$4"', "sleep": ""},
        GITHUB_REPOSITORY="sbomify/sbomify-action",
        GITHUB_SHA="abc123",
    )
    assert (result.returncode == 0) is publishes, result.stdout + result.stderr
    assert ("::error::" in result.stdout) is not publishes

    asked = (tmp_path / "asked").read_text().split()
    assert len(asked) == asks
    path, _, query = asked[0].partition("?")
    assert path == "repos/sbomify/sbomify-action/actions/workflows/sbomify.yaml/runs"
    assert set(query.split("&")) == {"head_sha=abc123", "branch=master", "event=push"}


def test_the_pypi_job_starts_only_after_the_ci_check():
    jobs = _jobs("pypi.yaml")
    publish, check = jobs["build-and-publish-pypi"], jobs["ci-passed"]
    assert "ci-passed" in publish["needs"]
    # always() or the like would start it after a failed check, too
    assert publish["if"] == check["if"] == "github.event_name == 'release'"
    assert check["permissions"] == {"actions": "read"}


@pytest.mark.skipif(shutil.which("jq") is None, reason="jq is not installed")
@pytest.mark.parametrize("job", ["build-and-publish-testpypi", "build-and-publish-pypi"])
def test_publish_jobs_take_one_filled_sbom_and_nothing_else_from_the_artifact(tmp_path, job):
    steps = _jobs("pypi.yaml")[job]
    download = next(s for s in steps["steps"] if s.get("name") == "Download SBOM (PEP 770)")
    assert download["with"]["path"] == "${{ runner.temp }}/pep770-sbom"

    checkout, artifact = tmp_path / "checkout", tmp_path / "temp" / "pep770-sbom"
    checkout.mkdir()
    artifact.mkdir(parents=True)
    (checkout / "hatch_build.py").write_text("ours")
    (artifact / "hatch_build.py").write_text("not ours")
    sbom = artifact / "sbomify-action.cdx.json"

    def take() -> int:
        name = "Take only the SBOM from the artifact"
        return _run_step(steps, name, checkout, {}, RUNNER_TEMP=str(tmp_path / "temp")).returncode

    assert take() != 0, "no SBOM in the artifact"
    for unusable in ("not json", '{"components": []}', "{}"):
        sbom.write_text(unusable)
        assert take() != 0, unusable

    sbom.write_text(json.dumps({"components": [{"name": "click"}]}))
    assert take() == 0
    assert (checkout / sbom.name).read_text() == sbom.read_text()
    assert (checkout / "hatch_build.py").read_text() == "ours"

    sbom.unlink()
    sbom.mkdir()
    assert take() != 0, "a directory where the SBOM should be"


@pytest.mark.slow
@pytest.mark.skipif(shutil.which("uv") is None, reason="uv is not available to build a wheel")
@pytest.mark.parametrize("generated", [True, False], ids=["release build", "any other build"])
def test_a_wheel_carries_the_generated_sbom_or_none(tmp_path, generated):
    source = tmp_path / "source"
    source.mkdir()
    for name in ("pyproject.toml", "README.md", "LICENSE", "uv.lock", "hatch_build.py"):
        shutil.copy2(REPO_ROOT / name, source)
    for name in ("sbomify_action", "scripts"):
        shutil.copytree(REPO_ROOT / name, source / name, ignore=shutil.ignore_patterns("__pycache__"))
    sbom = json.dumps({"components": [{"name": "click"}]})
    if generated:
        (source / "sbomify-action.cdx.json").write_text(sbom)

    # Both, as the Dockerfile does: the wheel is then built from the sdist
    built = subprocess.run(["uv", "build", "--out-dir", tmp_path / "dist"], cwd=source, capture_output=True, text=True)
    assert built.returncode == 0, built.stderr

    with zipfile.ZipFile(next((tmp_path / "dist").glob("*.whl"))) as wheel:
        found = {Path(name).name: wheel.read(name).decode() for name in wheel.namelist() if "/sboms/" in name}
        about = wheel.read(next(name for name in wheel.namelist() if name.endswith(".dist-info/WHEEL"))).decode()
    assert found == ({"sbomify-action.cdx.json": sbom} if generated else {})

    pins = tomllib.loads((REPO_ROOT / "pyproject.toml").read_text())["tool"]["uv"]["build-constraint-dependencies"]
    assert f"Generator: {pins[0].replace('==', ' ')}\n" in about


def test_ci_jobs_get_a_read_only_token_and_do_not_leave_it_on_disk():
    pipeline = yaml.safe_load((WORKFLOWS / "sbomify.yaml").read_text())
    assert pipeline["permissions"] == {"contents": "read"}

    wider = {name for name, job in pipeline["jobs"].items() if "write" in job.get("permissions", {}).values()}
    assert wider == {"build-images", "push-images"}

    for name, job in pipeline["jobs"].items():
        for step in job["steps"]:
            if step.get("uses", "").startswith("actions/checkout@"):
                assert step["with"]["persist-credentials"] is False, name


def test_the_suite_runs_on_the_python_that_the_image_ships():
    image = re.findall(r"^FROM python:(\d+\.\d+)-", (REPO_ROOT / "Dockerfile").read_text(), re.MULTILINE)
    tested = _jobs("sbomify.yaml")["integration-tests"]["strategy"]["matrix"]["python-version"]
    assert image
    assert set(image) <= set(tested)


@pytest.mark.parametrize(
    ("tag", "current_run", "moves"),
    [
        ("latest", "echo 99", True),
        ("latest", "echo 100", True),
        ("latest", "echo 101", False),
        ("latest", "exit 1", True),
        ("latest", "echo", True),
        ("26.12.0", "echo 101", True),
    ],
    ids=["older", "this run again", "newer", "no image yet", "image without a label", "release tag"],
)
def test_latest_never_goes_back_to_an_older_run(tmp_path, tag, current_run, moves):
    (tmp_path / "d1gest").touch()
    result = _run_step(
        _jobs("sbomify.yaml")["push-images"],
        "Create and push multi-arch manifests",
        tmp_path,
        {"docker": f'[[ "$3" == inspect ]] && {{ {current_run}; exit; }}\necho "$5" >> pushed'},
        IMAGE_TAG=tag,
        GHCR_REPO="ghcr.io/x",
        DOCKERHUB_REPO="hub/x",
        GITHUB_RUN_ID="100",
    )
    assert result.returncode == 0, result.stderr
    pushed = (tmp_path / "pushed").read_text().split() if (tmp_path / "pushed").exists() else []
    assert pushed == ([f"ghcr.io/x:{tag}", f"hub/x:{tag}"] if moves else [])


@pytest.mark.parametrize(
    ("current_run", "fails", "output"),
    [("echo 100", False, ""), ("echo 101", False, "skip=true\n"), ("echo", False, "skip=true\n"), ("exit 1", True, "")],
    ids=["own image", "image of a newer run", "image without a label", "registry does not answer"],
)
def test_staging_files_no_sbom_for_the_image_of_another_run(tmp_path, current_run, fails, output):
    job = _jobs("sboms.yml")["sbom"]
    (tmp_path / "output").touch()
    result = _run_step(
        job,
        "Check that :latest is the image of this run",
        tmp_path,
        {"docker": current_run},
        RUN_ID="100",
        GITHUB_OUTPUT=str(tmp_path / "output"),
    )
    assert (result.returncode != 0) is fails, result.stderr
    assert (tmp_path / "output").read_text() == output

    # Everything after the check depends on it, the upload and the attestation alike
    steps = job["steps"]
    after = steps[next(i for i, step in enumerate(steps) if step.get("id") == "image") + 1 :]
    assert [step["uses"].partition("@")[0] for step in after] == ["./", "actions/attest-build-provenance"]
    assert {step["if"] for step in after} == {"steps.image.outputs.skip != 'true'"}


def test_every_base_image_is_pinned_by_digest():
    images = re.findall(r"^FROM (\S+)", (REPO_ROOT / "Dockerfile").read_text(), re.MULTILINE)
    assert images
    assert [image for image in images if not re.search(r"@sha256:[0-9a-f]{64}$", image)] == []
    # Both Python stages move together, or the venv is built for another interpreter
    assert len({image for image in images if image.startswith("python:")}) == 1


def test_the_monthly_check_fails_when_a_newer_cosign_is_out(tmp_path):
    (tmp_path / "sbomify_action").mkdir()
    shutil.copy2(REPO_ROOT / "sbomify_action" / "tools.toml", tmp_path / "sbomify_action")
    job = _jobs("lifecycle-staleness.yaml")["cosign"]

    def check(newest: str) -> subprocess.CompletedProcess:
        return _run_step(job, "Compare with the newest release", tmp_path, {"gh": f"echo {newest}"})

    pinned = load_tools()["cosign"].version
    assert check(f"v{pinned}").returncode == 0
    behind = check("v99.0.0")
    assert behind.returncode == 1
    assert f"cosign v99.0.0 is out, sbomify_action/tools.toml pins {pinned}." in behind.stdout


def test_every_package_we_import_is_declared():
    """uv.lock hides a missing one: it only protects the image, not ``pip install``."""
    requirements = tomllib.loads((REPO_ROOT / "pyproject.toml").read_text())["project"]["dependencies"]
    declared = {re.match(r"[\w.-]+", requirement)[0] for requirement in requirements}
    providers = packages_distributions()

    undeclared = set()
    for path in (REPO_ROOT / "sbomify_action").rglob("*.py"):
        for node in ast.walk(ast.parse(path.read_text())):
            if isinstance(node, ast.Import):
                names = [alias.name for alias in node.names]
            elif isinstance(node, ast.ImportFrom) and node.level == 0:
                names = [node.module]
            else:
                continue
            for package in {name.partition(".")[0] for name in names} - sys.stdlib_module_names:
                # toml is an optional fallback that is not installed
                if package not in ("sbomify_action", "toml"):
                    if not declared & {name.lower().replace("_", "-") for name in providers[package]}:
                        undeclared.add(package)
    assert undeclared == set()
