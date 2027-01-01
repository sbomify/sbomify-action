"""Text from a scanned project or a tool must not reach the CI runner as a command."""

import io
import json
import os
import re
import subprocess
import sys
from pathlib import Path

import pytest

from sbomify_action._runtime.output_guard import GuardedStream

COMMAND = re.compile(r"^\s*::|##(vso|teamcity)?\[", re.IGNORECASE)


def runner_commands(output: str) -> list[str]:
    """The lines a CI runner would act on."""
    return [line for line in re.split(r"\r\n|\r|\n", output) if COMMAND.search(line)]


def run_python(*args: str, cwd: Path) -> str:
    env = {key: value for key, value in os.environ.items() if key in ("PATH", "HOME", "SYSTEMROOT", "PYTHONPATH")}
    env |= {"GITHUB_ACTIONS": "true", "GITHUB_WORKSPACE": str(cwd), "TELEMETRY": "false", "PYTHONIOENCODING": "utf-8"}
    result = subprocess.run(
        [sys.executable, *args], cwd=cwd, env=env, capture_output=True, text=True, encoding="utf-8", timeout=120
    )
    return result.stdout + result.stderr


@pytest.mark.parametrize("command", ["::warning title=X::y", "::add-mask::abc", "##[error]spoofed"])
def test_a_logged_line_cannot_become_a_command_by_wrapping(tmp_path: Path, command: str) -> None:
    """80 columns is where Rich folds without a terminal, and that is the start of a new line."""
    message = "[cdxgen] error: " + "A" * 52 + " " + command
    output = run_python(
        "-c", f"from sbomify_action.logging_config import logger; logger.error({message!r})", cwd=tmp_path
    )
    assert "[cdxgen] error" in output
    assert runner_commands(output) == []


def test_a_logged_secret_stays_in_one_piece(tmp_path: Path) -> None:
    """The runner masks a secret only where it finds all of it on one line."""
    secret = "https://user:" + "s3cr3t-0123456789" * 9 + "@registry.example/simple"
    output = run_python(
        "-c", f"from sbomify_action.logging_config import logger; logger.error('fetching ' + {secret!r})", cwd=tmp_path
    )
    assert secret in output


def test_a_run_over_a_hostile_sbom_prints_only_its_own_commands(tmp_path: Path) -> None:
    sbom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "version": 1,
        "metadata": {"component": {"type": "application", "name": "app", "version": "1", "bom-ref": "root"}},
        "components": [
            {
                "type": "library",
                "name": "a\n::error::from the name",
                "version": "1",
                "bom-ref": "a",
                "licenses": [{"license": {"id": "MIT\r::add-mask::e ##[error]from the licence"}}],
            }
        ],
    }
    (tmp_path / "sbom.json").write_text(json.dumps(sbom))
    arguments = ["--sbom-file", "sbom.json", "--no-upload", "--component-name", "renamed", "-o", "out.json"]
    output = run_python("-c", "from sbomify_action.cli.main import main; main()", *arguments, cwd=tmp_path)

    assert "Audit Trail" in output and "from the licence" in output
    ours = ("::group::", "::endgroup::")
    assert [line for line in runner_commands(output) if not line.startswith(ours)] == []
    # Collapsing still works: every group that opens also closes.
    assert output.count("\n::group::") == output.count("\n::endgroup::") > 0


class TestGuardedStream:
    @staticmethod
    def written(*pieces: str) -> str:
        from sbomify_action._runtime.output_guard import GuardedStream

        raw = io.StringIO()
        stream = GuardedStream(raw)
        for piece in pieces:
            stream.write(piece)
        return raw.getvalue()

    @pytest.mark.parametrize(
        "pieces",
        [
            ("::error::x\n",),
            ("a\n  ::error::x",),
            ("progress\r::error::x",),
            (":", ":error::x"),
            ("text\n", " ", "\t:", ":", "error::x"),
            ("\u2003::error::x",),
            ("see ##[error]x",),
            ("see ##teamcity[buildStatus]",),
            ("a long line that ends in ##team", "city", "[buildStatus]"),
            ("#", "#", "[group]"),
        ],
    )
    def test_defuses_however_the_text_is_split(self, pieces: tuple[str, ...]) -> None:
        output = self.written(*pieces)
        assert runner_commands(output) == []
        assert output.replace("\u200b", "") == "".join(pieces)

    @pytest.mark.parametrize(
        "pieces",
        [
            ("ruff::check failed at a::b\n",),
            ("a line longer than ten characters", "::", "more"),
            ("x" * 9, "::y"),
            ("## Override\n", "# 1 ## [2]"),
            ("\x1b[31mred\x1b[0m\n",),
        ],
    )
    def test_leaves_other_text_alone(self, pieces: tuple[str, ...]) -> None:
        assert self.written(*pieces) == "".join(pieces)

    def test_lets_our_own_commands_through(self, monkeypatch: pytest.MonkeyPatch) -> None:
        from sbomify_action._runtime.formatters import GitHubActionsFormatter
        from sbomify_action._runtime.output_guard import guard_output

        raw = io.StringIO()
        monkeypatch.setattr(sys, "stdout", raw)
        monkeypatch.setattr(sys, "stderr", io.StringIO())
        guard_output()
        guard_output()  # A second call must not wrap twice.
        formatter = GitHubActionsFormatter()
        formatter.group_start("Details")
        print("::error::not ours")
        formatter.group_end()
        assert raw.getvalue().splitlines() == ["::group::Details", ":\u200b:error::not ours", "::endgroup::"]


def test_an_annotation_cannot_carry_a_second_command(capsys: pytest.CaptureFixture[str]) -> None:
    from sbomify_action._runtime.formatters import GitHubActionsFormatter

    GitHubActionsFormatter().error("100% broken\n::add-mask::e", title="a,b::c")
    assert capsys.readouterr().out == "::error title=a%2Cb%3A%3Ac::100%25 broken%0A::add-mask::e\n"


@pytest.mark.parametrize("name", ["HTTPS_PROXY", "https_proxy", "API_BASE_URL"])
@pytest.mark.parametrize(
    ("address", "quoted"),
    [
        ("http://builder:canary@proxy.example.com:port", "http://builder:canary@proxy.example.com:port"),
        ("http://builder:canary#1@proxy.example.com:3128", "builder:canary"),
        ("http://builder:canary/1@proxy.example.com:3128", "builder:canary"),
        ("http://builder:canary?1@proxy.example.com:3128", "builder:canary"),
        ("http://builder:1@canary@proxy.example.com:3128", "builder:1@canary@proxy.example.com:3128"),
        ("http://builder:1@Canary#1@proxy.example.com:3128", "canary"),
        ("http://builder:it's canary#1@proxy.example.com:3128", "builder:it's canary"),
        ("http://:canary@proxy.example.com:3128", "http://:canary@proxy.example.com:3128"),
        ("http://:canary#1@proxy.example.com:3128", ":canary"),
        ("builder:canary@proxy.example.com:3128", "builder:canary@proxy.example.com:3128"),
    ],
)
def test_the_password_of_an_address_is_not_printed(monkeypatch, name: str, address: str, quoted: str) -> None:
    """requests quotes an address it cannot read, up to the character that made it stop."""
    monkeypatch.setenv(name, address)
    out = io.StringIO()
    GuardedStream(out).write(f"Failed to parse: '{quoted}' is not a valid host or port\n")
    assert "canary" not in out.getvalue()
    assert out.getvalue().startswith("Failed to parse: '")
    assert out.getvalue().endswith("' is not a valid host or port\n")


@pytest.mark.parametrize("address", ["https://app.example.com:8443/api", "https://app.example.com/@acme"])
def test_an_address_without_a_password_is_printed_as_it_is(monkeypatch, address: str) -> None:
    monkeypatch.setenv("HTTPS_PROXY", "http://proxy.example.com:3128")
    monkeypatch.setenv("API_BASE_URL", address)
    text = f"{address} through http://proxy.example.com:3128, pkg:npm/%40a/b@1:2\n"
    out = io.StringIO()
    GuardedStream(out).write(text)
    assert out.getvalue() == text


def test_a_short_password_is_masked_only_behind_its_name(monkeypatch) -> None:
    monkeypatch.setenv("HTTPS_PROXY", "http://builder:v1#2@proxy.example.com:3128")
    out = io.StringIO()
    GuardedStream(out).write("Failed to parse: 'builder:v1' for pkg:npm/a@v1.2\n")
    assert out.getvalue() == "Failed to parse: 'builder:[REDACTED]' for pkg:npm/a@v1.2\n"
