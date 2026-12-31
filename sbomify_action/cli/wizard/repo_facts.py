"""Read-only git + filesystem observations gathered at wizard start.

Populated once during ``App.__init__`` so screens can render accurate
defaults — suggested component name, OIDC binding instructions, tag-
vs-trunk release default — without touching git later.
"""

from __future__ import annotations

import re
import subprocess
from pathlib import Path
from typing import Literal

import requests

from sbomify_action._runtime.child_env import child_environment
from sbomify_action.cli.wizard.state import RepoFacts


def gather_repo_facts(repo_root: Path) -> RepoFacts:
    """Snapshot git + filesystem state of ``repo_root``."""
    repo_root = repo_root.resolve()
    is_git = _git(["rev-parse", "--is-inside-work-tree"], cwd=repo_root) == "true"

    remote_url: str | None = None
    suggested_repo_name: str | None = None
    default_branch = "main"
    current_branch: str | None = None
    has_release_tags = False
    owner_repo_slug: str | None = None
    visibility: Literal["public", "private", "unknown"] = "unknown"

    if is_git:
        remote_url = _git(["config", "--get", "remote.origin.url"], cwd=repo_root) or None
        if remote_url:
            # owner_repo_slug stays github-only (it feeds OIDC binding
            # instructions where a wrong value is harmful), but the bare
            # repo *name* can be read from any remote — GitLab, Bitbucket,
            # self-hosted, nested groups — so we don't fall back to the
            # checkout's directory name just because the host isn't github.
            owner_repo_slug = _parse_owner_repo_slug(remote_url)
            suggested_repo_name = _repo_name_from_remote(remote_url)
        head_ref = _git(["symbolic-ref", "--short", "refs/remotes/origin/HEAD"], cwd=repo_root)
        if head_ref and "/" in head_ref:
            default_branch = head_ref.split("/", 1)[1]
        current_branch = _git(["rev-parse", "--abbrev-ref", "HEAD"], cwd=repo_root) or None
        # Version tags: v-prefixed (v1.2.3) or bare-numeric — SemVer
        # (1.2.3) or CalVer (2026.7.1). Mirrors the tag patterns the
        # emitted workflow triggers on (ci_emitter._trigger_block).
        tags = _git(["tag", "--list", "v*", "[0-9]*"], cwd=repo_root)
        has_release_tags = bool(tags)
        if remote_url and owner_repo_slug:
            visibility = detect_visibility(remote_url, owner_repo_slug)

    if not suggested_repo_name:
        suggested_repo_name = repo_root.name

    # Detect an existing repo-root sbomify.json so the wizard can pre-fill
    # the json_config form from it and avoid dead-ending on the ownership
    # check at apply time.
    has_sbomify_json = (repo_root / "sbomify.json").is_file()

    return RepoFacts(
        repo_root=repo_root,
        is_git=is_git,
        remote_url=remote_url,
        suggested_repo_name=suggested_repo_name,
        default_branch=default_branch,
        current_branch=current_branch,
        has_release_tags=has_release_tags,
        owner_repo_slug=owner_repo_slug,
        visibility=visibility,
        has_sbomify_json=has_sbomify_json,
    )


def _git(args: list[str], *, cwd: Path) -> str | None:
    """Run ``git <args>``; return stripped stdout, or None on any failure.

    ``-c safe.directory=*`` is prepended so the wizard still reads facts
    when the repo is bind-mounted into a container owned by a different
    UID than the process — git's "detected dubious ownership" guard would
    otherwise make every command fail and silently degrade the suggested
    repo name and visibility to their no-git fallbacks. All commands here
    are read-only, so disabling the guard for them is safe.
    """
    try:
        result = subprocess.run(
            ["git", "-c", "safe.directory=*", *args],
            cwd=cwd,
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
            env=child_environment(),
        )
    except (FileNotFoundError, subprocess.TimeoutExpired):
        return None
    if result.returncode != 0:
        return None
    return result.stdout.strip()


# Match SSH (``git@github.com:owner/repo.git``) and HTTPS
# (``https://github.com/owner/repo.git``, ``https://x:y@github.com/...``)
# git remotes anchored at ``github.com``. Non-github URLs — GitHub
# Enterprise, GitLab, Gitea, Bitbucket, and especially nested-group
# URLs like ``https://git.example.com/team/group/sub/repo.git`` —
# intentionally miss: extracting ``sub/repo`` would feed the wrong
# slug into the Done screen's OIDC binding instructions.
_GITHUB_OWNER_REPO_RE = re.compile(
    r"^(?:"
    r"git@github\.com:"
    r"|https?://(?:[^@/]+@)?github\.com/"
    r")(?P<owner>[^/]+)/(?P<repo>[^/]+?)(?:\.git)?/?$"
)


def _parse_owner_repo_slug(remote_url: str) -> str | None:
    """Extract ``owner/repo`` from a github.com remote URL.

    Returns None for any non-github remote — the slug is only used in
    OIDC binding instructions on the Done screen, where a wrong value
    is worse than no value (it tells the user to paste an incorrect
    identifier into the sbomify UI).
    """
    cleaned = remote_url.strip()
    match = _GITHUB_OWNER_REPO_RE.match(cleaned)
    if not match:
        return None
    return f"{match.group('owner')}/{match.group('repo')}"


def _repo_name_from_remote(remote_url: str) -> str | None:
    """Extract the bare repository name from any git remote URL.

    Host-agnostic, unlike :func:`_parse_owner_repo_slug`: it takes the
    final path segment and strips a trailing ``.git``, so it works for
    SSH and HTTPS remotes on GitHub, GitLab, Bitbucket, self-hosted
    forges, and nested-group URLs alike. Only the leaf name is used (for
    the suggested component name), so nested groups are not a problem
    here the way they are for the OIDC slug.

    Returns None when nothing usable remains.
    """
    cleaned = remote_url.strip().rstrip("/")
    if cleaned.endswith(".git"):
        cleaned = cleaned[: -len(".git")]
    # The repo name follows the final path separator ("/") or the
    # scp-style host separator (":") in "git@host:owner/repo".
    name = re.split(r"[/:]", cleaned)[-1].strip()
    return name or None


# Matches both SSH (git@github.com:...) and HTTPS
# (https://github.com/..., https://user:token@github.com/...) forms.
# Anything else (gitlab, bitbucket, self-hosted GHES) misses on purpose
# — visibility detection only works against the public github.com API.
_GITHUB_REMOTE_RE = re.compile(r"^(git@github\.com:|https?://([^@/]+@)?github\.com/)")


def _is_github_remote(remote_url: str) -> bool:
    """True iff the remote URL points at github.com (not GHES, GitLab, etc.)."""
    return bool(_GITHUB_REMOTE_RE.match(remote_url.strip()))


# How long we'll wait for the GitHub API before giving up and treating
# the visibility as unknown. The call is on the hot path of wizard
# startup, so this needs to stay tight.
_VISIBILITY_TIMEOUT = 2.0


def detect_visibility(remote_url: str, owner_repo_slug: str) -> Literal["public", "private", "unknown"]:
    """Ask github.com whether ``owner_repo_slug`` is publicly visible.

    Unauthenticated, so it only distinguishes "anonymously visible"
    (= public) from "not anonymously visible" (= private OR non-
    existent — same UX outcome). Rate-limited at 60/hr per IP which
    is fine for typical wizard usage.

    - 200 + ``private: false`` → ``"public"``
    - 200 + ``private: true``  → ``"private"`` (defensive — this branch
      only fires if a future API change starts returning private repo
      metadata to anonymous callers)
    - 404 → ``"private"`` (could also be non-existent; same UX)
    - Anything else (network down, rate-limited, non-github remote, no
      slug) → ``"unknown"``

    Pure helper — no side effects, no logging — so it can be called
    from ``gather_repo_facts`` without polluting the launch path.
    """
    if not _is_github_remote(remote_url):
        return "unknown"
    url = f"https://api.github.com/repos/{owner_repo_slug}"
    try:
        response = requests.get(
            url,
            timeout=_VISIBILITY_TIMEOUT,
            headers={"Accept": "application/vnd.github+json"},
        )
    except requests.RequestException:
        return "unknown"
    if response.status_code == 404:
        return "private"
    if response.status_code != 200:
        return "unknown"
    try:
        body = response.json()
    except ValueError:
        return "unknown"
    if isinstance(body, dict) and body.get("private") is False:
        return "public"
    if isinstance(body, dict) and body.get("private") is True:
        return "private"
    return "unknown"
