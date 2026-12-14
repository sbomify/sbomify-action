"""Shared utilities for SBOM generation."""

import os
import re
import shutil
import subprocess
import sys
import threading
from collections.abc import Callable
from pathlib import Path
from typing import Optional

from sbomify_action._runtime.git import git_safe_directory_env
from sbomify_action.exceptions import DockerImageNotFoundError, ProjectResolutionError, SBOMGenerationError
from sbomify_action.logging_config import ESCAPE_RE as _ANSI_RE
from sbomify_action.logging_config import logger
from sbomify_action.release_version import normalize_release_version, tag_from_ci
from sbomify_action.runtimes import ensure_runtime, fetching_is_enabled

# Credentials the action itself uses, which no generator needs. Generators run
# code from the scanned project -- a committed mvnw/gradlew, build.gradle,
# build.sbt -- so whatever the child inherits, that code can read. The upload
# token and the OIDC request pair are what would let it publish SBOMs as the
# victim, so they never reach a child.
_CHILD_ENV_DENYLIST = frozenset(
    {
        "TOKEN",
        "SBOMIFY_TOKEN",
        "DTRACK_API_KEY",
        "ACTIONS_ID_TOKEN_REQUEST_URL",
        "ACTIONS_ID_TOKEN_REQUEST_TOKEN",
    }
)


def child_process_env(extra: dict[str, str] | None = None) -> dict[str, str]:
    """The environment for a generator child: ours, minus the action's credentials.

    ``extra`` is layered on top, so a caller can still set what its tool needs.
    """
    env = {k: v for k, v in os.environ.items() if k not in _CHILD_ENV_DENYLIST}
    return {**env, **git_safe_directory_env(), **(extra or {})}


_PR_SET_DUMPABLE = 4


def protect_process_environment() -> bool:
    """Stop processes running as our user from reading our memory or environment.

    Scrubbing a child's environment is not enough on its own: the child runs as
    the same user, so a committed mvnw could read the credentials straight from
    ``/proc/$PPID/environ`` (or ``/proc/$PPID/mem``). Marking this process
    non-dumpable makes the kernel refuse that to anyone without
    ``CAP_SYS_PTRACE``, which the container does not grant. It does not carry
    over to children: exec makes them dumpable again, so generators run as
    before. Call it once, at startup.

    It covers this process only. A launcher above us that holds the same
    credentials -- the CI job's shell on GitLab or Bitbucket, a developer's
    shell running the CLI -- stays readable to a generator. That is outside
    what this guards: those launchers run the checkout's own pipeline file, so
    whoever controls the checkout already controls them. In the GitHub Action
    this process is the container's entrypoint, with no ancestor in its PID
    namespace for a generator to reach.

    Returns True when the protection is in place. Linux only; elsewhere, and if
    the call fails, it returns False and the action carries on.
    """
    if not sys.platform.startswith("linux"):
        return False
    try:
        import ctypes

        libc = ctypes.CDLL(None, use_errno=True)
        if libc.prctl(_PR_SET_DUMPABLE, 0, 0, 0, 0) != 0:
            logger.debug(f"prctl(PR_SET_DUMPABLE, 0) failed: errno {ctypes.get_errno()}")
            return False
    except (OSError, AttributeError) as e:
        logger.debug(f"Could not mark the process non-dumpable: {e}")
        return False
    return True


_TOKEN_ENV = "SBOMIFY_TOKEN"
_REEXEC_MARKER = "_SBOMIFY_TOKEN_MOVED"


def _strip_token_args(args: list[str]) -> tuple[list[str], str | None]:
    """Remove every ``--token X`` / ``--token=X`` from ``args``; return the rest and the last value.

    Stops at ``--``, after which nothing is an option.
    """
    rest: list[str] = []
    token: str | None = None
    i = 0
    while i < len(args):
        arg = args[i]
        if arg == "--":
            rest.extend(args[i:])
            break
        if arg == "--token" and i + 1 < len(args):
            token = args[i + 1]
            i += 2
            continue
        if arg.startswith("--token="):
            token = arg[len("--token=") :]
            i += 1
            continue
        rest.append(arg)
        i += 1
    return rest, token


def move_token_off_command_line() -> None:
    """Re-exec ourselves with a ``--token`` value moved into the environment.

    ``/proc/<pid>/cmdline`` stays readable to our own user even once the
    process is non-dumpable, so a token given as ``--token`` would be there for
    any generator child to read via its parent. Moving it to ``$SBOMIFY_TOKEN``
    -- which ``--token`` already falls back to, and which outranks ``$TOKEN``
    just as ``--token`` does -- puts it in ``environ``, which
    :func:`protect_process_environment` does cover. Linux only, since that is
    where procfs exposes it; a no-op when no ``--token`` is given.
    """
    if os.environ.pop(_REEXEC_MARKER, None) or not sys.platform.startswith("linux"):
        return
    user_args = sys.argv[1:]
    rest, token = _strip_token_args(user_args)
    if token is None:
        return
    # sys.orig_argv is what was exec'd (interpreter, its flags, the script or
    # -m module); its tail is exactly the user's arguments.
    orig = sys.orig_argv
    if user_args and orig[len(orig) - len(user_args) :] != user_args:
        return
    launcher = orig[: len(orig) - len(user_args)]
    env = {**os.environ, _TOKEN_ENV: token, _REEXEC_MARKER: "1"}
    try:
        os.execve(sys.executable, [*launcher, *rest], env)
    except OSError as e:
        logger.debug(f"Could not re-exec to move --token off the command line: {e}")


# Track whether Java/Maven has been installed on-demand
_java_maven_installed = False
_java_maven_lock = threading.Lock()

# Track whether Go has been installed on-demand
_go_installed = False
_go_lock = threading.Lock()

# Lock file constants by ecosystem
PYTHON_LOCK_FILES = [
    "Pipfile.lock",
    "poetry.lock",
    "pyproject.toml",
    "requirements.txt",
    "uv.lock",
]

# Cargo.toml is the manifest fallback, mirroring pyproject.toml / package.json /
# go.mod in the other ecosystems. It matters for Rust in particular because
# `cargo new --lib` gitignores Cargo.lock by convention, so a library crate often
# has no lockfile committed at all -- without the manifest, such a repo looks like
# it contains no Rust to the wizard and to LOCK_FILE validation.
# Cargo.lock stays first and outranks it (see the wizard's _LOCKFILE_PRIORITY).
RUST_LOCK_FILES = ["Cargo.lock", "Cargo.toml"]

JAVASCRIPT_LOCK_FILES = [
    "package.json",
    "package-lock.json",
    # npm's older pinning file. It was known to resolve_npm_lockfile and to
    # nothing else, so a repository holding only this was not discoverable as
    # JavaScript at all, and pointing at its package.json skipped resolution
    # (a lock file exists) to produce nothing (the pipeline could not read it).
    "npm-shrinkwrap.json",
    "yarn.lock",
    "pnpm-lock.yaml",
    "bun.lock",
]

RUBY_LOCK_FILES = ["Gemfile.lock"]

GO_LOCK_FILES = [
    "go.mod",
    "go.sum",
]

DART_LOCK_FILES = ["pubspec.lock"]
CPP_LOCK_FILES = ["conan.lock"]

JAVA_LOCK_FILES = [
    "pom.xml",
    "build.gradle",
    "build.gradle.kts",
    "gradle.lockfile",
]

PHP_LOCK_FILES = [
    "composer.json",
    "composer.lock",
]

DOTNET_LOCK_FILES = [
    "packages.lock.json",
]

#: .NET project files, matched by extension because their names are the
#: project's, not a convention.
#:
#: `packages.lock.json` only exists if a project opts into NuGet lock files,
#: which most do not: of ten .NET repositories surveyed, five had no
#: recognised input at all and the other five were matched on a stray
#: `package-lock.json` or `requirements.txt` belonging to something else --
#: `quartznet` was described as 627 JavaScript packages. So .NET was
#: nominally supported and almost never actually detected.
#:
#: cdxgen reads a project file directly, without the SDK and without a lock
#: file: pointed at AutoMapper, which commits no lock file, it returns its
#: PackageReference set. Like every manifest read this yields declared
#: versions rather than a resolved graph -- see LOCKFILE_FOR_MANIFEST -- but
#: that is the difference between a partial answer and none.
DOTNET_PROJECT_SUFFIXES = (".csproj", ".fsproj", ".vbproj", ".sln")

SWIFT_LOCK_FILES = [
    "Package.swift",
    "Package.resolved",
]

ELIXIR_LOCK_FILES = ["mix.lock"]

# Haskell. Two build tools, two conventions, and syft reads both.
#
#   stack.yaml.lock   stack's resolved snapshot -- the authoritative one
#   stack.yaml        the manifest, whose extra-deps are still pinned
#   cabal.project.freeze  cabal's equivalent, a list of == constraints
#
# Measured on PostgREST: 7 packages from either stack file. The freeze file
# there holds only an index-state and yields nothing, which is the file being
# empty rather than the parser failing -- given real constraints it returns
# one package each.
HASKELL_LOCK_FILES = [
    "stack.yaml.lock",
    "stack.yaml",
    "cabal.project.freeze",
]

# Erlang, for projects that build with rebar3. rebar.lock pins every
# dependency with a version, which is what makes it worth reading; projects on
# erlang.mk have no equivalent and are not covered. Measured on rebar3 itself:
# 9 hex packages.
ERLANG_LOCK_FILES = ["rebar.lock"]

# Clojure, via cdxgen rather than syft, which has no Clojure cataloger.
# deps.edn is the tools.deps manifest and project.clj is Leiningen's; cdxgen
# reads either. Measured on clj-kondo: 9 components from each, independently.
CLOJURE_LOCK_FILES = ["deps.edn", "project.clj"]

SCALA_LOCK_FILES = ["build.sbt"]

TERRAFORM_LOCK_FILES = [".terraform.lock.hcl"]

# PlatformIO (Arduino, ESP32 and other embedded targets). Not a lock file:
# the generator reads what `pio pkg install` recorded under .pio/libdeps --
# see sbomify_action._platformio.
PLATFORMIO_LOCK_FILES = ["platformio.ini"]

# All supported lock files
ALL_LOCK_FILES = (
    PYTHON_LOCK_FILES
    + RUST_LOCK_FILES
    + JAVASCRIPT_LOCK_FILES
    + RUBY_LOCK_FILES
    + GO_LOCK_FILES
    + DART_LOCK_FILES
    + CPP_LOCK_FILES
    + JAVA_LOCK_FILES
    + PHP_LOCK_FILES
    + DOTNET_LOCK_FILES
    + SWIFT_LOCK_FILES
    + ELIXIR_LOCK_FILES
    + SCALA_LOCK_FILES
    + TERRAFORM_LOCK_FILES
    + HASKELL_LOCK_FILES
    + ERLANG_LOCK_FILES
    + CLOJURE_LOCK_FILES
    + PLATFORMIO_LOCK_FILES
)

# =============================================================================
# Tool-specific lock file support
# Each tool supports different ecosystems - this drives generator selection
# =============================================================================

# cyclonedx-py: Native Python generator - Python only
CYCLONEDX_PY_LOCK_FILES = PYTHON_LOCK_FILES

# cdxgen: Comprehensive multi-ecosystem support
# Excellent for Java (pom.xml, gradle), JavaScript, Python, Go, Rust, etc.
CDXGEN_LOCK_FILES = (
    PYTHON_LOCK_FILES
    + JAVASCRIPT_LOCK_FILES
    + JAVA_LOCK_FILES  # Best tool for Java/Gradle lock files
    # Go belongs here. It was removed on the strength of a measurement that
    # does not reproduce: cdxgen was said to hit "Invalid purl: name is a
    # required field" and emit 0 components on go.mod. Re-measured, it returns
    # 4 components on the go fixture and 4 on a bare go.mod as well. The
    # original reading was taken without a Go toolchain on PATH -- cdxgen
    # shells out to `go` -- and the go bundle now supplies one, so the
    # condition that produced it no longer exists.
    #
    # cyclonedx-gomod still leads at priority 10 and remains the right tool
    # for Go. Keeping cdxgen at 20 restores the middle rung of the ladder, so
    # a project where the native generator declines degrades to cdxgen rather
    # than falling all the way to syft.
    + GO_LOCK_FILES
    + RUST_LOCK_FILES
    + RUBY_LOCK_FILES
    + DART_LOCK_FILES
    + CPP_LOCK_FILES
    + PHP_LOCK_FILES
    + DOTNET_LOCK_FILES
    # Swift is deliberately absent. cdxgen claims SwiftPM and then fails on a
    # real project, and in strict mode a generator that claims an input and
    # fails is fatal -- so claiming it cost the SBOM entirely instead of
    # degrading to syft, which produces one. Syft still lists Swift.
    + ELIXIR_LOCK_FILES
    + SCALA_LOCK_FILES
    # cdxgen is the only tool here that reads Clojure; syft has no cataloger
    # for it.
    + CLOJURE_LOCK_FILES
)

# Trivy: Good multi-ecosystem support
# Supports most common ecosystems but may have varying quality
TRIVY_LOCK_FILES = (
    PYTHON_LOCK_FILES
    + JAVASCRIPT_LOCK_FILES
    + GO_LOCK_FILES
    + RUST_LOCK_FILES
    + RUBY_LOCK_FILES
    + JAVA_LOCK_FILES
    + CPP_LOCK_FILES
    + PHP_LOCK_FILES
    + DOTNET_LOCK_FILES
)

# Syft: Good multi-ecosystem support
# Note: Java support is for compiled artifacts (jar/war/ear), not pom.xml/gradle
SYFT_LOCK_FILES = (
    PYTHON_LOCK_FILES
    + JAVASCRIPT_LOCK_FILES
    + GO_LOCK_FILES
    + RUST_LOCK_FILES
    + RUBY_LOCK_FILES
    + DART_LOCK_FILES
    + CPP_LOCK_FILES
    + PHP_LOCK_FILES
    + DOTNET_LOCK_FILES
    + SWIFT_LOCK_FILES
    + ELIXIR_LOCK_FILES
    + TERRAFORM_LOCK_FILES
    # syft is the only tool here that reads either of these.
    + HASKELL_LOCK_FILES
    + ERLANG_LOCK_FILES
)

# Default command timeout in seconds
DEFAULT_TIMEOUT = 1800  # 30 minutes (large Maven projects can take a while)

# Progress indicator interval in seconds
PROGRESS_INTERVAL = 60  # Log progress every minute


def convert_to_spdx(cyclonedx: Path, output: Path, cwd: Path) -> None:
    """Turn a native CycloneDX document into SPDX.

    Measured on spring-petclinic: 106 components in, 108 packages out at 99%
    purl coverage. syft rather than cyclonedx-cli, which is marginally cleaner
    (106 packages, 100%) but a 77MB self-contained .NET binary.

    syft is not free here. Nothing is baked into the image, so a caller whose
    ecosystem did not already need syft pays one bundle fetch the first time a
    conversion happens; it is cached afterwards. Most callers have it already,
    because the bundles that carry a native generator carry syft too.
    """
    ensure_runtime("syft")
    # Absolute, because syft runs in the project directory and the caller's
    # paths are relative to wherever sbomify-action was started. With
    # LOCK_FILE in a subdirectory and a relative OUTPUT_FILE, syft looked
    # for the staged document inside the project and failed.
    run_command(
        ["syft", "convert", str(cyclonedx.resolve()), "-o", f"spdx-json={output.resolve()}"],
        "syft",
        timeout=600,
        cwd=str(cwd),
    )


# Volatile fragments that differ between runs of the *same* failure: absolute
# paths, hex ids, line/column numbers, durations.
_VOLATILE_RE = re.compile(
    r"""
      (/[^\s'"]+)          # absolute paths
    | (\b[0-9a-f]{7,}\b)   # shas / hashes
    | (\b\d+\b)            # any bare number
    """,
    re.VERBOSE | re.IGNORECASE,
)


def error_signature(output: str) -> str:
    """A stable grouping key for a tool's error output.

    Sentry groups log-derived events by message, and these messages are raw
    tool stderr — so one root cause splinters into an issue per variant. A
    single cdxgen complaint ("SECURE MODE: DO NOT run cdxgen with root
    privileges") produced 23 separate issues, differing only in colour codes,
    paths and line numbers.

    Reduce the output to its first meaningful line with the volatile parts
    removed, so those variants collapse to one issue while genuinely
    different failures stay apart.
    """
    plain = _ANSI_RE.sub("", output or "")
    for line in plain.splitlines():
        stripped = line.strip()
        if stripped:
            normalised = _VOLATILE_RE.sub("", stripped)
            return " ".join(normalised.split())[:120]
    return ""


def _log_error_grouped(command_name: str, output: str, message: str) -> None:
    """Log ``message`` at error level under a stable Sentry fingerprint.

    Exactly one error record is emitted whether or not the telemetry side
    works, and nothing here can raise. That matters because this sits on the
    SBOM generation error path: its whole job is to report someone else's
    failure, so it must not be able to add one. Losing the grouping degrades
    a Sentry view; turning "the tool failed" into "sbomify-action crashed"
    would be a regression.

    Not a context manager: ``new_scope()`` runs on ``__enter__``, so a
    contextmanager-returning helper cannot catch its own failures -- they
    surface in the caller's ``with``.
    """
    logged = False
    try:
        import sentry_sdk

        with sentry_sdk.new_scope() as scope:
            scope.fingerprint = ["tool-error", command_name, error_signature(output)]
            logger.error(message)
            logged = True
    except Exception:  # noqa: BLE001 - deliberately broad; see above
        logger.debug("Could not scope the tool-error fingerprint", exc_info=True)
    if not logged:
        logger.error(message)


def combined_output(stderr: str | None, stdout: str | None) -> str:
    """Both streams of a failed command, in the order a terminal would show them.

    Was ``stderr or stdout``, which reads as "prefer stderr, fall back to
    stdout" but is really "if stderr has *anything at all*, discard stdout".
    cdxgen is the case that exposes it: on a composer failure it writes 24
    bytes to stderr --

        Error running composer:

    -- and the 3,410 bytes that say *why* to stdout. stderr was non-empty, so
    the fallback never fired, and every PHP resolution failure was reported as
    that bare colon with nothing after it. The answer was in hand the whole
    time and was being thrown away.

    Joining is right rather than reordering: neither stream is reliably the
    interesting one, and a tool that splits a single message across both is
    only readable if both are kept.

    Only blank lines are trimmed from the front, not indentation. Composer
    says what is wrong in the shape of the text --

        Problem 1
          - laravel/framework is present at version 1.0.0+no-version-set

    -- and a plain ``strip()`` would flatten the first line of that against
    the left margin. Trailing whitespace goes entirely; nothing reads it.
    """
    parts = [part.lstrip("\r\n").rstrip() for part in (stderr, stdout) if part and part.strip()]
    return "\n".join(parts)


def log_command_error(command_name: str, stderr: str, stdout: str, level: str = "error") -> None:
    """
    Log command errors with a standardized format.

    Args:
        command_name: The name of the command that failed
        stderr: The stderr output from the command
        stdout: The stdout output from the command (some tools output errors here)
        level: Log level to use ("error", "warning", or "debug"). Default is
            "error". "debug" is used for failures inside a generator priority
            chain where a later generator is expected to succeed, so the
            failure is benign noise on the happy path.
    """
    output = combined_output(stderr, stdout)
    if not output:
        return
    # Strip ANSI so the escape bytes don't land in the log (or the issue title).
    message = f"[{command_name}] error: {_ANSI_RE.sub('', output).strip()}"
    # Branch on the level string, NOT on the identity of the bound method.
    # ``logger.error is logger.error`` is False — attribute access builds a new
    # bound method each time — so an identity check here silently disables the
    # fingerprinting for every call.
    if level not in ("debug", "warning"):
        _log_error_grouped(command_name, output, message)
        return
    log_fn = logger.debug if level == "debug" else logger.warning
    log_fn(message)


# Patterns that indicate a Docker image was not found in the registry
# These are common error messages from trivy, syft, cdxgen, and Docker itself
DOCKER_IMAGE_NOT_FOUND_PATTERNS = [
    r"MANIFEST_UNKNOWN",
    r"manifest unknown",
    r"manifest for .* not found",
    r"unable to find the specified image",
    r"No such image:",
    r"not found: manifest unknown",
    r"pull access denied",
    r"repository does not exist",
    r"name unknown: repository .* not found",
]


def detect_docker_image_not_found(stderr: str) -> bool:
    """
    Detect if an error message indicates a Docker image was not found.

    This function checks stderr output from SBOM generation tools (trivy, syft, cdxgen)
    for patterns that indicate the specified Docker image doesn't exist in any registry.

    Args:
        stderr: The stderr output from a failed command

    Returns:
        True if the error indicates the Docker image was not found, False otherwise

    Examples:
        >>> detect_docker_image_not_found("MANIFEST_UNKNOWN: manifest unknown")
        True
        >>> detect_docker_image_not_found("manifest for alpine:nonexistent not found")
        True
        >>> detect_docker_image_not_found("some other error")
        False
    """
    if not stderr:
        return False

    for pattern in DOCKER_IMAGE_NOT_FOUND_PATTERNS:
        if re.search(pattern, stderr, re.IGNORECASE):
            return True

    return False


# Patterns to identify key error lines in command output
# These patterns match anywhere in the line to handle prefixed output like:
# - "2024-01-28 10:00:00 ERROR: something failed" (timestamp prefix)
# - "[trivy] FATAL: scan failed" (tool prefix)
ERROR_LINE_PATTERNS = [
    r"\bFATAL\b",
    r"\bERROR\b",
    r"\berror:",
    r"\bError:",
    r"\bfailed:",
    r"\bunable to\b",
    r"\bcould not\b",
    r"\bcannot ",
]


def extract_error_summary(output: str | None, max_chars: int = 500) -> str:
    """
    Extract a concise error summary from command output.

    This function looks for lines containing error keywords (FATAL, ERROR, error:, etc.)
    and returns them as a summary. If no error lines are found, it returns a truncated
    version of the full output.

    Args:
        output: The stderr or stdout from a failed command
        max_chars: Maximum characters to include in the summary

    Returns:
        A string containing the most relevant error information, truncated to max_chars

    Examples:
        >>> extract_error_summary("INFO: Starting\\nFATAL: Something went wrong\\nINFO: Done")
        'FATAL: Something went wrong'
        >>> extract_error_summary("Some long output...", max_chars=10)
        'Some lo...'
    """
    if not output:
        return ""

    # The summary ends up in the SBOMGenerationError message, which the
    # registry logs when it falls back to the next generator.
    output = _ANSI_RE.sub("", output).strip()

    # Try to find error-specific lines
    error_lines = []
    for line in output.split("\n"):
        line = line.strip()
        if not line:
            continue
        for pattern in ERROR_LINE_PATTERNS:
            if re.search(pattern, line, re.IGNORECASE):
                error_lines.append(line)
                break

    if error_lines:
        # Join error lines and truncate if needed
        summary = " | ".join(error_lines)
    else:
        # No specific error lines found, use the full output
        summary = output.replace("\n", " | ")

    # Truncate to max_chars
    if len(summary) > max_chars:
        summary = summary[: max_chars - 3] + "..."

    return summary


def run_command(
    cmd: list[str],
    command_name: str,
    timeout: int = DEFAULT_TIMEOUT,
    capture_output: bool = True,
    cwd: str | None = None,
    docker_image: str | None = None,
    log_errors: bool = True,
    env: dict[str, str] | None = None,
    project_unresolvable: Callable[[str], bool] | None = None,
) -> subprocess.CompletedProcess[str]:
    """
    Run a command and handle common error cases.

    For long-running commands, logs progress every PROGRESS_INTERVAL seconds.

    Args:
        cmd: Command to run as a list
        command_name: Name of the command for error reporting
        timeout: Command timeout in seconds
        capture_output: Whether to capture stdout/stderr
        cwd: Working directory for the command (optional)
        docker_image: Docker image being scanned (optional, for better error messages)
        log_errors: When True (default), a failure (non-zero exit, timeout, or
            missing binary) logs at ERROR. Set
            False for a generator that runs inside the priority chain and is
            expected to fail gracefully when a higher-priority or fallback
            generator can still succeed (e.g. cdxgen on a Python lockfile,
            where cyclonedx-py/syft take over) — its failure is then logged
            at DEBUG so it doesn't spam ERROR on the happy path. The
            ``SBOMGenerationError`` is still raised either way; the
            orchestrator surfaces the real ERROR only if *every* generator
            in the chain fails.
        env: Extra environment variables for the child, layered over the
            current environment rather than replacing it — the generators need
            PATH, HOME and the proxy settings they were started with. The
            action's own credentials (the upload token, the Dependency-Track
            key, the OIDC request pair) are removed first, because generators
            run build code from the scanned project. Every
            child also gets ``safe.directory`` via git's environment
            configuration (see ``git_safe_directory_env``), since generators
            routinely shell out to tools that ask git about the workspace.
        project_unresolvable: Given the failed command's combined output,
            whether the tool rejected the user's project rather than failed
            itself. When it returns True the failure is logged as a warning
            and raised as ``ProjectResolutionError``, which stays out of
            error telemetry.

    Returns:
        CompletedProcess result

    Raises:
        DockerImageNotFoundError: If the Docker image doesn't exist in the registry
        ProjectResolutionError: If ``project_unresolvable`` recognises the failure
        SBOMGenerationError: If command fails or times out for other reasons
    """
    import threading
    import time

    cwd_info = f" (cwd: {cwd})" if cwd else ""
    logger.info(f"Running command: {' '.join(cmd)}{cwd_info}")

    # Use Popen for progress tracking on long-running commands
    start_time = time.time()
    stop_progress = threading.Event()

    def log_progress() -> None:
        """Log progress periodically while command is running."""
        timeout_minutes = timeout // 60
        while not stop_progress.wait(PROGRESS_INTERVAL):
            elapsed = int(time.time() - start_time)
            minutes = elapsed // 60
            seconds = elapsed % 60
            logger.info(f"{command_name} still running... ({minutes}m {seconds}s elapsed, timeout: {timeout_minutes}m)")

    # Start progress thread
    progress_thread = threading.Thread(target=log_progress, daemon=True)
    progress_thread.start()

    try:
        # Untrusted values (lockfile paths, image refs) reach only argv, and
        # shell=False means no shell parsing, so shell injection is not reachable.
        # cmd[0] is a generator constant ("syft", "cdxgen", "trivy", ...) except
        # for the JVM generators, which run the project's own mvnw/gradlew; build
        # tools run project code anyway. That is why the child never gets the
        # action's credentials (see child_process_env).
        # nosemgrep: dangerous-subprocess-use-audit
        result = subprocess.run(
            cmd,
            capture_output=capture_output,
            check=True,
            text=True,
            shell=False,
            timeout=timeout,
            cwd=cwd,
            # The caller's own overrides win over the safe.directory default,
            # so a generator that deliberately configures git keeps control.
            env=child_process_env(env),
        )
        return result
    except subprocess.CalledProcessError as e:
        stderr = e.stderr or ""
        stdout = e.stdout or ""

        # Check if this is a Docker image not found error (user configuration issue)
        # Log at WARNING level since this isn't a bug - user specified a non-existent image
        if docker_image and detect_docker_image_not_found(stderr):
            logger.warning(f"Docker image '{docker_image}' not found")
            log_command_error(command_name, stderr, stdout, level="warning")
            raise DockerImageNotFoundError(
                image=docker_image,
                message=(
                    f"Docker image '{docker_image}' not found. "
                    "Verify the image exists in the registry and the tag is correct."
                ),
                stderr=stderr,
                stdout=stdout,
                returncode=e.returncode,
            )

        # The tool ran and told us what is wrong with the user's project: a
        # manifest that does not parse, a registry it cannot reach. Theirs to
        # fix, so a warning that carries the tool's words, not an error event.
        output = combined_output(stderr, stdout)
        if project_unresolvable and project_unresolvable(output):
            log_command_error(command_name, stderr, stdout, level="warning")
            message = f"{command_name} could not resolve this project"
            if error_summary := extract_error_summary(output):
                message += f": {error_summary}"
            raise ProjectResolutionError(message, stderr=stderr, stdout=stdout, returncode=e.returncode)

        # Other errors normally log at ERROR (potential bugs or system issues).
        # When the caller is a priority-chain generator that fails gracefully
        # (log_errors=False), drop to DEBUG so an expected fallback doesn't
        # spam red ERROR lines on the happy path — the SBOMGenerationError is
        # still raised, and the orchestrator logs ERROR only if all generators
        # fail.
        if log_errors:
            # The exit status alone says nothing about the cause, and as an
            # ERROR it became one Sentry issue per tool holding every failure
            # that tool ever had. When there is output, log_command_error
            # reports it under a fingerprint of the actual cause; the status
            # line only needs to be an error when it is all we have.
            status_log = logger.warning if output else logger.error
            status_log(f"{command_name} command failed with error: {e}")
            log_command_error(command_name, stderr, stdout)
        else:
            logger.debug(f"{command_name} command failed (trying next generator): {e}")
            log_command_error(command_name, stderr, stdout, level="debug")

        # Include error summary in the exception message for better diagnostics
        error_summary = extract_error_summary(output)
        message = f"{command_name} command failed with return code {e.returncode}"
        if error_summary:
            message += f": {error_summary}"

        raise SBOMGenerationError(
            message,
            stderr=stderr,
            stdout=stdout,
            returncode=e.returncode,
        )
    except subprocess.TimeoutExpired:
        elapsed = int(time.time() - start_time)
        # Honor log_errors here too: a cdxgen timeout on, say, a Python
        # lockfile is the same benign priority-chain fallback as a non-zero
        # exit — it shouldn't spam red ERROR when a later generator succeeds.
        timeout_msg = f"{command_name} command timed out after {elapsed}s (limit: {timeout}s)"
        logger.error(timeout_msg) if log_errors else logger.debug(timeout_msg)
        raise SBOMGenerationError(f"{command_name} command timed out")
    except FileNotFoundError:
        not_found_msg = f"{command_name} command not found"
        logger.error(not_found_msg) if log_errors else logger.debug(not_found_msg)
        raise SBOMGenerationError(f"{command_name} command not found - is it installed?")
    finally:
        # Stop the progress thread
        stop_progress.set()
        progress_thread.join(timeout=1)


def get_lock_file_ecosystem(lock_file_name: str) -> Optional[str]:
    """
    Get the ecosystem for a lock file.

    Args:
        lock_file_name: Name of the lock file

    Returns:
        Ecosystem name or None if not recognized
    """
    if lock_file_name in PYTHON_LOCK_FILES:
        return "python"
    elif lock_file_name in RUST_LOCK_FILES:
        return "rust"
    elif lock_file_name in JAVASCRIPT_LOCK_FILES:
        return "javascript"
    elif lock_file_name in RUBY_LOCK_FILES:
        return "ruby"
    elif lock_file_name in GO_LOCK_FILES:
        return "go"
    elif lock_file_name in DART_LOCK_FILES:
        return "dart"
    elif lock_file_name in CPP_LOCK_FILES:
        return "cpp"
    elif lock_file_name in JAVA_LOCK_FILES:
        return "java"
    elif lock_file_name in PHP_LOCK_FILES:
        return "php"
    elif lock_file_name.endswith(DOTNET_PROJECT_SUFFIXES):
        return "dotnet"
    elif lock_file_name in DOTNET_LOCK_FILES:
        return "dotnet"
    elif lock_file_name in SWIFT_LOCK_FILES:
        return "swift"
    elif lock_file_name in ELIXIR_LOCK_FILES:
        return "elixir"
    elif lock_file_name in SCALA_LOCK_FILES:
        return "scala"
    elif lock_file_name in TERRAFORM_LOCK_FILES:
        return "terraform"
    elif lock_file_name in HASKELL_LOCK_FILES:
        return "haskell"
    elif lock_file_name in ERLANG_LOCK_FILES:
        return "erlang"
    elif lock_file_name in CLOJURE_LOCK_FILES:
        return "clojure"
    return None


# Lock files whose generator also needs the project manifest beside them.
#
# A lock file records resolved versions; the manifest names the project. Tools
# that build a root component from the manifest fail without it, and the
# failure is obscure:
#
#   Cargo.lock  without Cargo.toml    cargo metadata: manifest path ... does not exist
#   pubspec.lock without pubspec.yaml TypeError: Cannot read properties of
#                                     undefined (reading 'bom-ref')
#
# Both were being absorbed by the fallback chain, so the generator looked
# merely unlucky rather than mis-declared. Declining an input we cannot handle
# is a routing decision; claiming it and failing is a defect.
#
# Only pairs verified to matter are listed. Adding one on suspicion would
# silently narrow a generator's coverage.
LOCK_FILE_MANIFESTS = {
    "Cargo.lock": "Cargo.toml",
    "pubspec.lock": "pubspec.yaml",
}


def has_required_manifest(lock_file: str | None) -> bool:
    """Whether a lock file has the project manifest its generator needs."""
    if not lock_file:
        return True
    required = LOCK_FILE_MANIFESTS.get(Path(lock_file).name)
    if not required:
        return True
    return (Path(lock_file).parent / required).exists()


def is_supported_input(name: str) -> bool:
    """Whether an input file is one we can generate from.

    Most are matched by exact name. .NET project files are matched by
    extension instead, because their names belong to the project rather than
    to a convention.
    """
    return name in ALL_LOCK_FILES or name.endswith(DOTNET_PROJECT_SUFFIXES)


def is_supported_lock_file(lock_file_name: str) -> bool:
    """Whether an input file is supported. Alias of is_supported_input.

    The name predates .NET project files, which are supported inputs without
    being lock files -- a .csproj is a manifest. Callers are spread across the
    CLI and the wizard, so the name stays; what it answers is is_supported_input's
    question, and new callers should ask that one.
    """
    return is_supported_input(lock_file_name)


def ensure_java_maven_installed() -> None:
    """Make a JDK and Maven available for Java/Scala dependency resolution.

    Previously this ran `apt-get install maven default-jdk-headless` during
    the run: whatever the Debian mirror happened to serve that day, requiring
    root, and recorded in no SBOM. Both are now pinned artifacts verified
    against the vendor's published digest and unpacked into an unprivileged
    prefix, so a release resolves Java projects with exactly the toolchain it
    was built against.
    """
    ensure_runtime("java")
    ensure_runtime("maven")


def ensure_dotnet_installed() -> None:
    """Make the .NET SDK available for packages.lock.json resolution.

    cdxgen shells out to `dotnet` here. Without it the run does not degrade,
    it fails outright -- measured: cdxgen exits 1 and produces no document at
    all for a NuGet lock file. This was claimed in README.md's supported list
    long before anything fetched an SDK.
    """
    ensure_runtime("dotnet")


def _js_lock_files() -> tuple[str, ...]:
    """Lock files a JavaScript project may have committed.

    Read from the shared map rather than restated here. The private copy had
    already drifted: it listed npm-shrinkwrap.json, which nothing else in the
    pipeline recognised, so a repository holding one skipped resolution *and*
    could not be read -- worse than either behaviour alone.
    """
    from .registry import COMMITTED_RESOLUTION_FOR

    return COMMITTED_RESOLUTION_FOR["package.json"]


def resolve_npm_lockfile(directory: Path) -> Path | None:
    """Resolve a bare package.json into a lock file cdxgen can read.

    cdxgen cannot read a package.json on its own. Measured on express v5.2.1,
    whose 28 runtime dependencies are declared and whose lock file is
    gitignored: cdxgen exits 0 and produces **zero** components, with or
    without --required-only. Resolve the manifest first and the same command
    returns 67 -- the transitive closure of those 28.

    This is the common case rather than a corner. A JavaScript library
    gitignores its lock file because the consuming application resolves it, so
    most libraries on GitHub arrive as a manifest and nothing else. eslint and
    express both produced empty documents for exactly this reason.

    The versions this produces are a resolution performed now, not a record of
    what the project committed to -- which is why every document built this
    way carries the notice and the remedy from
    ``_disclose_inferred_resolution``. Generating it is still worth doing: an
    answer to "what would I install today" beats a document with nothing in
    it, as long as it cannot be mistaken for the other thing.

    bun is used because it is already in the cdxgen bundle -- no extra
    toolchain, no extra download -- and ``--lockfile-only`` resolves without
    fetching package contents. Measured at 368 packages in 846ms for express.

    Returns the lock file created, so the caller can remove it: it is a
    working file, and leaving it in a checkout invites someone to commit a
    resolution nobody chose. Returns None when a lock file already exists, when
    bun is unavailable, or when resolution fails -- all of which leave the
    previous behaviour untouched.
    """
    if any((directory / name).is_file() for name in _js_lock_files()):
        return None

    # Resolving reaches the registry, so it honours the same opt-out as
    # fetching a runtime does. Without this an air-gapped build waits out the
    # full timeout on every JavaScript project to arrive where it started.
    if not fetching_is_enabled():
        logger.debug("Runtime fetching is disabled; not resolving package.json against the registry")
        return None

    if not shutil.which("bun"):
        logger.debug("bun is not on PATH; cannot resolve package.json into a lock file")
        return None

    logger.info("No lock file beside package.json; resolving one so the manifest can be read")

    # What is already here, before bun runs.
    #
    # The caller deletes whatever this returns, so returning a file we did not
    # create deletes someone else's work. Recognising every lock file name is
    # necessary and not sufficient: a name can be missed, and the cost of
    # missing one is a committed file removed from a checkout. Ownership is
    # recorded instead of inferred.
    candidates = (directory / "bun.lock", directory / "bun.lockb")
    pre_existing = {c for c in candidates if c.is_file()}

    try:
        subprocess.run(
            ["bun", "install", "--lockfile-only", "--ignore-scripts"],
            cwd=str(directory),
            capture_output=True,
            text=True,
            timeout=300,
            check=True,
        )
    except (subprocess.CalledProcessError, subprocess.TimeoutExpired, OSError) as e:
        # Offline, private registry, or a manifest bun will not resolve. The
        # generator carries on and fails the way it did before, which is the
        # right outcome: this is an improvement when it works and must not be
        # a new way to break.
        detail = getattr(e, "stderr", "") or str(e)
        logger.debug(f"Could not resolve package.json into a lock file: {str(detail)[:300]}")
        return None

    # Whichever bun actually wrote, and only if it was not there before.
    for candidate in candidates:
        if candidate.is_file() and candidate not in pre_existing:
            logger.info(f"Resolved package.json into a temporary {candidate.name} for this run only")
            return candidate
    return None


def ensure_php_installed() -> None:
    """Make PHP and Composer available for composer.json resolution.

    Without Composer, cdxgen cannot read a composer.json at all: it stops with
    "No composer version found. Check if composer is installed and available
    in PATH", falls through to syft, and syft writes a document with no
    components -- while still exiting 0. A silent empty SBOM, which is the
    worst of the three possible outcomes.

    This is squarely the manifest case, and PHP is where it bites hardest:
    libraries gitignore composer.lock because the consuming application
    resolves it, so most PHP on GitHub arrives as a manifest and nothing else.
    """
    ensure_runtime("composer")


#: A version Composer will accept as the root package's: a numeric core, with
#: whatever the project appends to it. Anything else -- "latest", a commit SHA,
#: a branch name -- would be worse than saying nothing, because Composer feeds
#: the root version into resolution rather than merely recording it.
_COMPOSER_VERSION = re.compile(r"^v?\d+(?:\.\d+)*(?:[-+.].*)?$", re.IGNORECASE)


def composer_root_version() -> str | None:
    """The version Composer should treat this repository's own package as.

    Composer works this out by asking git for the tag at HEAD. That fails
    whenever the workspace is bind-mounted into the container under a
    different UID: git refuses the repository with "detected dubious
    ownership", Composer falls back to ``1.0.0+no-version-set``, and any
    project that depends on its own version stops resolving. Measured on
    ``laravel/framework`` v13.24.0, whose ``require-dev`` names
    ``orchestra/testbench-core``, which in turn conflicts with
    ``laravel/framework <13``:

        Root composer.json requires orchestra/testbench-core ^11.0.0
        - orchestra/testbench-core[...] conflict with laravel/framework <13.23.0

    cdxgen then exits 1 having written nothing, the chain falls through to
    syft, and syft writes a document with no components and exit code 0.
    Telling Composer the version directly takes that repository from 0 to 72
    components. It is the same failure for ``symfony/symfony`` (which requires
    its own subpackages at an exact version) and ``Seldaek/monolog`` (whose
    ``rollbar/rollbar`` dev dependency requires ``monolog/monolog ^2 || ^3``).

    The repository's git config is deliberately left alone -- it belongs to
    whoever is running this, not to us -- so the version comes from what the
    build already knows: an explicit ``COMPONENT_VERSION``, or the tag the
    release was triggered by.

    Returns None when neither source yields something Composer would accept,
    in which case the caller passes nothing and Composer behaves as before.
    """
    for candidate in (os.environ.get("COMPONENT_VERSION"), _version_from_tag()):
        if not candidate:
            continue
        candidate = candidate.strip()
        if _COMPOSER_VERSION.match(candidate):
            return candidate.lstrip("vV")
        logger.debug(f"Not usable as a Composer root version: {candidate!r}")
    return None


def _version_from_tag() -> str | None:
    """The release tag this build was triggered by, reduced to a version."""
    tag = tag_from_ci()
    if not tag:
        return None
    # repo_name is not passed: the foreign-package check belongs to the SBOM's
    # own version, and getting a monorepo's per-package tag slightly wrong here
    # only affects how Composer resolves, never what the document claims.
    return normalize_release_version(tag) or tag


def ensure_go_installed() -> None:
    """Make the Go toolchain available for Go dependency resolution.

    Was `apt-get install golang`, with the same problems: unpinned, root-only
    and absent from every SBOM. Now a pinned tarball from go.dev, checked
    against their published SHA256.
    """
    ensure_runtime("go")
