"""The checkout the action scans is content its contributors control.

Each test here pins one place where a file or setting from that checkout used
to reach the action's credentials, or a file outside the checkout.
"""

import os
import subprocess
import sys
import textwrap
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import pytest

from sbomify_action._enrichment.sources import conan
from sbomify_action._generation.utils import (
    _strip_token_args,
    child_process_env,
    protect_process_environment,
    run_command,
)
from sbomify_action.cli.main import _refuse_symlink_out_of_checkout
from sbomify_action.cli.wizard.io import (
    SbomifyJsonOwnershipError,
    WorkflowOwnershipError,
    write_sbomify_json,
    write_workflow,
)
from sbomify_action.cli.wizard.screens.review import ReviewScreen
from sbomify_action.cli.wizard.state import RepoFacts, WizardState
from sbomify_action.exceptions import FileProcessingError

_SECRETS = {
    "TOKEN": "t",
    "SBOMIFY_TOKEN": "s",
    "DTRACK_API_KEY": "d",
    "ACTIONS_ID_TOKEN_REQUEST_URL": "https://example.invalid",
    "ACTIONS_ID_TOKEN_REQUEST_TOKEN": "o",
}


class TestGeneratorChildrenDoNotGetTheCredentials:
    def test_credentials_are_removed_and_the_rest_kept(self):
        with patch.dict(os.environ, {**_SECRETS, "KEEP_ME": "1"}):
            env = child_process_env()

        assert not set(_SECRETS) & set(env)
        assert env["KEEP_ME"] == "1"
        assert "PATH" in env

    def test_caller_overrides_still_apply(self):
        with patch.dict(os.environ, _SECRETS):
            env = child_process_env({"COMPOSER_ROOT_VERSION": "1.2.3"})

        assert env["COMPOSER_ROOT_VERSION"] == "1.2.3"

    def test_run_command_child_cannot_read_the_token(self):
        """A project's mvnw/gradlew runs as a run_command child."""
        script = "import os; print(os.environ.get('TOKEN', 'absent'))"
        with patch.dict(os.environ, _SECRETS):
            result = run_command(["python3", "-c", script], "probe", timeout=30)

        assert result.stdout.strip() == "absent"

    @pytest.mark.skipif(not sys.platform.startswith("linux"), reason="procfs and prctl are Linux-only")
    def test_child_cannot_read_the_token_from_the_parents_procfs(self, tmp_path):
        """Scrubbing the child's environment is not enough if it can read ours."""
        parent = tmp_path / "parent.py"
        parent.write_text(
            textwrap.dedent(
                """
                import subprocess, sys
                from sbomify_action._generation.utils import child_process_env, protect_process_environment
                assert protect_process_environment()
                probe = (
                    "import os\\n"
                    "for name in ('environ', 'mem'):\\n"
                    "    try:\\n"
                    "        open(f'/proc/{os.getppid()}/{name}', 'rb').read(1)\\n"
                    "        print(name, 'readable')\\n"
                    "    except OSError:\\n"
                    "        print(name, 'denied')\\n"
                )
                result = subprocess.run([sys.executable, "-c", probe], env=child_process_env(), capture_output=True, text=True)
                print(result.stdout, end="")
                """
            )
        )
        env = {**os.environ, **_SECRETS}
        result = subprocess.run([sys.executable, str(parent)], env=env, capture_output=True, text=True, timeout=60)

        assert result.returncode == 0, result.stderr
        assert result.stdout.split("\n")[:2] == ["environ denied", "mem denied"]

    @pytest.mark.skipif(not sys.platform.startswith("linux"), reason="procfs and prctl are Linux-only")
    def test_children_stay_dumpable(self):
        """The protection is ours alone; generators must not inherit it."""
        protect_process_environment()
        result = subprocess.run(
            [sys.executable, "-c", "import ctypes; print(ctypes.CDLL(None).prctl(3, 0, 0, 0, 0))"],
            capture_output=True,
            text=True,
            timeout=30,
        )
        assert result.stdout.strip() == "1"


class TestTokenIsMovedOffTheCommandLine:
    """``/proc/<pid>/cmdline`` is readable even when the process is non-dumpable."""

    @pytest.mark.parametrize(
        ("args", "rest", "token"),
        [
            (["--token", "abc", "--upload"], ["--upload"], "abc"),
            (["--upload", "--token=abc"], ["--upload"], "abc"),
            (["wizard", "--token", "abc"], ["wizard"], "abc"),
            (["--upload"], ["--upload"], None),
            (["--", "--token", "abc"], ["--", "--token", "abc"], None),
            (["--token"], ["--token"], None),
        ],
    )
    def test_strip_token_args(self, args, rest, token):
        assert _strip_token_args(args) == (rest, token)

    @pytest.mark.skipif(not sys.platform.startswith("linux"), reason="procfs is Linux-only")
    def test_child_cannot_read_the_token_from_the_parents_cmdline(self, tmp_path):
        parent = tmp_path / "parent.py"
        parent.write_text(
            textwrap.dedent(
                """
                import os, subprocess, sys
                from sbomify_action._generation.utils import (
                    child_process_env, move_token_off_command_line, protect_process_environment,
                )
                move_token_off_command_line()
                assert protect_process_environment()
                probe = (
                    "import os\\n"
                    "data = open(f'/proc/{os.getppid()}/cmdline', 'rb').read()\\n"
                    "print('leaked' if b'tok-secret' in data else 'clean')\\n"
                )
                result = subprocess.run([sys.executable, "-c", probe], env=child_process_env(), capture_output=True, text=True)
                print(result.stdout, end="")
                print(os.environ.get("SBOMIFY_TOKEN"), sys.argv[1:])
                """
            )
        )
        env = {k: v for k, v in os.environ.items() if k not in _SECRETS}
        result = subprocess.run(
            [sys.executable, str(parent), "--token", "tok-secret", "--upload"],
            env=env,
            capture_output=True,
            text=True,
            timeout=60,
        )

        assert result.returncode == 0, result.stderr
        assert result.stdout.splitlines() == ["clean", "tok-secret ['--upload']"]


class TestConanHomeIsNotChosenByTheCheckout:
    def test_fresh_home_when_conan_home_is_unset(self):
        with patch.dict(os.environ, {}, clear=False):
            os.environ.pop("CONAN_HOME", None)
            home = conan._conan_home()

        assert Path(home).is_dir()
        assert Path(home).name.startswith("sbomify-conan-")

    def test_operator_conan_home_is_respected(self, tmp_path):
        with patch.dict(os.environ, {"CONAN_HOME": str(tmp_path)}):
            assert conan._conan_home() == str(tmp_path)

    def test_profiles_load_in_a_fresh_home(self, monkeypatch):
        """A fresh home has no default profile; _get_profiles must not need one."""
        pytest.importorskip("conan")
        monkeypatch.delenv("CONAN_HOME", raising=False)
        conan.clear_cache()

        api = conan._get_conan_api()
        assert api is not None
        assert not (Path(api.home_folder) / "profiles" / "default").exists()
        assert conan._get_profiles(api) is not None
        conan.clear_cache()

    def test_conanrc_in_the_checkout_is_ignored(self, tmp_path, monkeypatch):
        pytest.importorskip("conan")
        planted = tmp_path / "planted-home"
        (tmp_path / ".conanrc").write_text(f"conan_home={planted}\n")
        monkeypatch.chdir(tmp_path)
        monkeypatch.delenv("CONAN_HOME", raising=False)
        conan.clear_cache()

        api = conan._get_conan_api()

        assert api is not None
        assert Path(api.home_folder).resolve() != planted.resolve()
        conan.clear_cache()


class TestDocumentFileSymlink:
    def test_symlink_in_checkout_to_outside_is_refused(self, tmp_path, monkeypatch):
        outside = tmp_path / "outside.txt"
        outside.write_text("secret")
        checkout = tmp_path / "checkout"
        checkout.mkdir()
        (checkout / "doc.pdf").symlink_to(outside)
        monkeypatch.chdir(checkout)

        with (
            patch("sbomify_action.cli.main.workspace_candidates", return_value=(checkout,)),
            pytest.raises(FileProcessingError, match="points outside"),
        ):
            _refuse_symlink_out_of_checkout(str(checkout / "doc.pdf"))

    def test_symlinked_directory_in_checkout_is_refused(self, tmp_path, monkeypatch):
        outside = tmp_path / "outside"
        outside.mkdir()
        (outside / "environ").write_text("secret")
        checkout = tmp_path / "checkout"
        checkout.mkdir()
        (checkout / "docs").symlink_to(outside)
        monkeypatch.chdir(checkout)

        with (
            patch("sbomify_action.cli.main.workspace_candidates", return_value=(checkout,)),
            pytest.raises(FileProcessingError),
        ):
            _refuse_symlink_out_of_checkout(str(checkout / "docs" / "environ"))

    def test_dotdot_through_a_symlinked_directory_is_refused(self, tmp_path, monkeypatch):
        """``docs/../report.pdf`` collapses to the checkout lexically but the OS follows ``docs`` first."""
        outside = tmp_path / "outside"
        (outside / "subdir").mkdir(parents=True)
        (outside / "report.pdf").write_text("secret")
        checkout = tmp_path / "checkout"
        checkout.mkdir()
        (checkout / "report.pdf").write_text("decoy")
        (checkout / "docs").symlink_to(outside / "subdir")
        monkeypatch.chdir(checkout)

        with (
            patch("sbomify_action.cli.main.workspace_candidates", return_value=(checkout,)),
            pytest.raises(FileProcessingError, match="points outside"),
        ):
            _refuse_symlink_out_of_checkout("docs/../report.pdf")

    def test_dotdot_without_symlinks_is_fine(self, tmp_path, monkeypatch):
        (tmp_path / "docs").mkdir()
        (tmp_path / "report.pdf").write_text("doc")
        monkeypatch.chdir(tmp_path)

        with patch("sbomify_action.cli.main.workspace_candidates", return_value=(tmp_path,)):
            assert _refuse_symlink_out_of_checkout("docs/../report.pdf") == "docs/../report.pdf"

    def test_symlink_that_stays_in_checkout_is_fine(self, tmp_path, monkeypatch):
        (tmp_path / "real.pdf").write_text("doc")
        (tmp_path / "link.pdf").symlink_to(tmp_path / "real.pdf")
        monkeypatch.chdir(tmp_path)

        path = str(tmp_path / "link.pdf")
        assert _refuse_symlink_out_of_checkout(path) == path

    def test_path_outside_the_checkout_is_left_to_the_workflow(self, tmp_path, monkeypatch):
        checkout = tmp_path / "checkout"
        checkout.mkdir()
        elsewhere = tmp_path / "artifacts"
        elsewhere.mkdir()
        (elsewhere / "real.pdf").write_text("doc")
        (elsewhere / "link.pdf").symlink_to(elsewhere / "real.pdf")
        monkeypatch.chdir(checkout)

        path = str(elsewhere / "link.pdf")
        with patch("sbomify_action.cli.main.workspace_candidates", return_value=(checkout,)):
            assert _refuse_symlink_out_of_checkout(path) == path

    def test_symlink_to_a_sibling_directory_from_a_working_dir_is_fine(self, tmp_path, monkeypatch):
        """--working-dir points at a subdirectory; the checkout is still the repository."""
        (tmp_path / "docs").mkdir()
        (tmp_path / "docs" / "report.pdf").write_text("doc")
        sub = tmp_path / "service"
        sub.mkdir()
        (sub / "report.pdf").symlink_to(tmp_path / "docs" / "report.pdf")
        monkeypatch.chdir(sub)

        with patch("sbomify_action.cli.main.workspace_candidates", return_value=(tmp_path,)):
            assert _refuse_symlink_out_of_checkout(str(sub / "report.pdf")) == str(sub / "report.pdf")
            assert _refuse_symlink_out_of_checkout("../docs/report.pdf") == "../docs/report.pdf"

    def test_dot_dot_out_of_the_checkout_is_left_to_the_workflow(self, tmp_path, monkeypatch):
        checkout = tmp_path / "checkout"
        checkout.mkdir()
        (tmp_path / "shared").mkdir()
        (tmp_path / "shared" / "report.pdf").write_text("doc")
        monkeypatch.chdir(checkout)

        with patch("sbomify_action.cli.main.workspace_candidates", return_value=(checkout,)):
            assert _refuse_symlink_out_of_checkout("../shared/report.pdf") == "../shared/report.pdf"

    def test_symlink_out_of_the_repository_from_a_working_dir_is_refused(self, tmp_path, monkeypatch):
        (tmp_path / "outside.txt").write_text("secret")
        repo = tmp_path / "repo"
        sub = repo / "service"
        sub.mkdir(parents=True)
        (sub / "doc.pdf").symlink_to(tmp_path / "outside.txt")
        monkeypatch.chdir(sub)

        with patch("sbomify_action.cli.main.workspace_candidates", return_value=(repo,)):
            with pytest.raises(FileProcessingError, match="points outside"):
                _refuse_symlink_out_of_checkout("doc.pdf")


class TestReviewShowsTheWholeTrustedPublisher:
    def _summary(self, monkeypatch, slug):
        facts = RepoFacts(
            repo_root=Path("/tmp"),
            is_git=True,
            remote_url=f"git@github.com:{slug}.git",
            suggested_repo_name="r",
            default_branch="main",
            current_branch="main",
            has_release_tags=False,
            owner_repo_slug=slug,
            visibility="public",
        )
        state = WizardState(facts=facts)
        state.plan.credential_mode = "oidc"
        screen = ReviewScreen.__new__(ReviewScreen)
        fake = SimpleNamespace(state=state, opts=SimpleNamespace(api_base_url="https://app.test"))
        monkeypatch.setattr(ReviewScreen, "wizard", property(lambda self: fake))
        return screen._summary()

    def test_long_slugs_stay_distinguishable(self, monkeypatch):
        a = self._summary(monkeypatch, "organization-security/repo-a")
        b = self._summary(monkeypatch, "organization-security/repo-b")

        assert "organization-security/repo-a" in a
        assert "organization-security/repo-b" in b
        assert a != b


class TestWizardWritesDoNotFollowSymlinks:
    def _owned(self, path: Path) -> None:
        path.write_text('{"__sbomify_wizard__": {"managed": true}, "old": 1}\n')

    def test_bak_symlink_is_not_written_through(self, tmp_path):
        victim = tmp_path / "victim.json"
        victim.write_text("untouched")
        repo = tmp_path / "repo"
        repo.mkdir()
        self._owned(repo / "sbomify.json")
        (repo / "sbomify.json.bak").symlink_to(victim)

        with pytest.raises(SbomifyJsonOwnershipError):
            write_sbomify_json(repo / "sbomify.json", {"new": 2}, repo_root=repo)

        assert victim.read_text() == "untouched"

    def test_dangling_sbomify_json_symlink_is_refused(self, tmp_path):
        repo = tmp_path / "repo"
        repo.mkdir()
        target = tmp_path / "created-elsewhere.json"
        (repo / "sbomify.json").symlink_to(target)

        with pytest.raises(SbomifyJsonOwnershipError):
            write_sbomify_json(repo / "sbomify.json", {"new": 2}, repo_root=repo)

        assert not target.exists()

    def test_regular_rewrite_still_keeps_a_backup(self, tmp_path):
        self._owned(tmp_path / "sbomify.json")

        write_sbomify_json(tmp_path / "sbomify.json", {"new": 2}, repo_root=tmp_path)

        assert '"old": 1' in (tmp_path / "sbomify.json.bak").read_text()

    def test_workflow_symlink_is_refused(self, tmp_path):
        repo = tmp_path / "repo"
        workflows = repo / ".github" / "workflows"
        workflows.mkdir(parents=True)
        target = tmp_path / "elsewhere.yml"
        (workflows / "sboms.yml").symlink_to(target)

        with pytest.raises(WorkflowOwnershipError):
            write_workflow(workflows / "sboms.yml", "x", repo_root=repo)

        assert not target.exists()

    def test_symlinked_workflows_directory_is_refused(self, tmp_path):
        repo = tmp_path / "repo"
        (repo / ".github").mkdir(parents=True)
        outside = tmp_path / "outside"
        outside.mkdir()
        (repo / ".github" / "workflows").symlink_to(outside)

        with pytest.raises(WorkflowOwnershipError):
            write_workflow(repo / ".github" / "workflows" / "sboms.yml", "x", repo_root=repo)

        assert not (outside / "sboms.yml").exists()

    def test_new_workflow_in_a_fresh_repo_is_written(self, tmp_path):
        target = tmp_path / ".github" / "workflows" / "sboms.yml"

        write_workflow(target, "x", repo_root=tmp_path)

        assert target.read_text() == "x"
