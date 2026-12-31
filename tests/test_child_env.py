"""A project's build runs as our child process, and must not receive our credentials."""

import ast
import json
import subprocess
import sys
from pathlib import Path

import pytest

import sbomify_action
from sbomify_action._generation.utils import run_command

OURS = [
    "TOKEN",
    "SBOMIFY_TOKEN",
    "DTRACK_API_KEY",
    "ACTIONS_ID_TOKEN_REQUEST_TOKEN",
    "ACTIONS_ID_TOKEN_REQUEST_URL",
    "ACTIONS_RUNTIME_TOKEN",
    "SENTRY_DSN",
]
IMAGE_REGISTRY = ["DOCKER_AUTH_CONFIG", "SYFT_REGISTRY_AUTH_PASSWORD", "TRIVY_PASSWORD"]
#: What builds are known to need. None of these may go missing.
BUILD = [
    "PATH",
    "HOME",
    "HTTPS_PROXY",
    "NO_PROXY",
    "JAVA_HOME",
    "GRADLE_OPTS",
    "ORG_GRADLE_PROJECT_repoPassword",
    "MAVEN_ARGS",
    "NPM_TOKEN",
    "NODE_AUTH_TOKEN",
    "PIP_INDEX_URL",
    "UV_INDEX_PRIVATE_PASSWORD",
    "COMPOSER_AUTH",
    "CARGO_REGISTRIES_PRIVATE_TOKEN",
    "GOPRIVATE",
    "GITHUB_TOKEN",
    "GH_TOKEN",
    "CI_JOB_TOKEN",
    "AWS_ACCESS_KEY_ID",
    "SENTRY_AUTH_TOKEN",
    "LC_ALL",
    "SBOMIFY_TOOL_CACHE",
]


@pytest.fixture
def environment(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in [*OURS, *IMAGE_REGISTRY, *BUILD]:
        if name not in ("PATH", "HOME"):
            monkeypatch.setenv(name, "C" if name == "LC_ALL" else f"value of {name}")


def seen_by_child(**kwargs: object) -> set[str]:
    script = "import json, os; print(json.dumps(sorted(os.environ)))"
    return set(json.loads(run_command([sys.executable, "-c", script], "show", **kwargs).stdout))  # type: ignore[arg-type]


@pytest.mark.usefixtures("environment")
def test_a_build_gets_everything_but_our_credentials() -> None:
    seen = seen_by_child()
    assert seen.isdisjoint(OURS)
    assert seen.isdisjoint(IMAGE_REGISTRY)
    assert set(BUILD) <= seen


@pytest.mark.usefixtures("environment")
def test_an_image_scan_keeps_the_registry_credentials() -> None:
    seen = seen_by_child(docker_image="registry.example/app:1")
    assert seen.isdisjoint(OURS)
    assert {*IMAGE_REGISTRY, *BUILD} <= seen


def test_a_generator_can_still_set_a_variable_itself() -> None:
    assert "TOKEN" in seen_by_child(env={"TOKEN": "chosen by the generator"})


def test_no_child_is_started_with_our_whole_environment() -> None:
    """Without ``env`` a child inherits everything, so every call has to say what it passes."""
    package = Path(sbomify_action.__file__).parent
    bare = []
    for path in package.rglob("*.py"):
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if (
                isinstance(node, ast.Call)
                and isinstance(node.func, ast.Attribute)
                and isinstance(node.func.value, ast.Name)
                and node.func.value.id == "subprocess"
                and node.func.attr in ("run", "Popen", "call", "check_call", "check_output")
            ):
                env = next((keyword.value for keyword in node.keywords if keyword.arg == "env"), None)
                if env is None or "os.environ" in ast.unparse(env):
                    bare.append(f"{path.relative_to(package)}:{node.lineno}")
    assert bare == []


@pytest.mark.skipif(sys.platform != "linux", reason="/proc is a Linux interface")
def test_a_child_cannot_read_our_environment_from_proc() -> None:
    script = """
import subprocess, sys
from sbomify_action._runtime.child_env import child_environment, close_own_environment
close_own_environment()
read = "import os; print(open(f'/proc/{os.getppid()}/environ').read())"
result = subprocess.run([sys.executable, "-c", read], capture_output=True, text=True, env=child_environment())
print(result.stdout, result.stderr)
"""
    result = subprocess.run([sys.executable, "-c", script], capture_output=True, text=True, env={"TOKEN": "canary"})
    assert "PermissionError" in result.stdout
    assert "canary" not in result.stdout
