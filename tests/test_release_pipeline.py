"""The release workflows only run on GitHub, so their rules are checked here.

Steps are taken from the workflow files and run with stand-ins for ``gh`` and
``docker``, so what is tested is the script that will run.
"""

import os
import subprocess
from pathlib import Path

import pytest
import yaml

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


@pytest.mark.parametrize(
    ("gh", "publishes"),
    [("echo true", True), ("echo false", False), ("exit 1", False), ("true", False)],
    ids=["green", "not green", "GitHub does not answer", "empty answer"],
)
def test_pypi_takes_only_a_commit_that_passed_ci_on_master(tmp_path, gh, publishes):
    result = _run_step(
        _jobs("pypi.yaml")["build-and-publish-pypi"],
        "Require a green CI run on master",
        tmp_path,
        {"gh": f'echo "$2" > asked\n{gh}'},
        GITHUB_REPOSITORY="sbomify/sbomify-action",
        GITHUB_SHA="abc123",
    )
    assert (result.returncode == 0) is publishes, result.stdout + result.stderr

    path, _, query = (tmp_path / "asked").read_text().strip().partition("?")
    assert path == "repos/sbomify/sbomify-action/actions/workflows/sbomify.yaml/runs"
    assert set(query.split("&")) == {"head_sha=abc123", "branch=master", "event=push", "status=success"}
