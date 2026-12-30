"""What the programs we start get to see of our environment.

Generating an SBOM often runs the project's own build: a Gradle, sbt or Mix
project is code, and so are the plugins and dependencies it loads. That code
has no use for the credentials this action was given for its own work.

This stops accidents and ordinary build plugins, not a build that searches the
machine for a credential; see :func:`close_own_environment`.

Only the names below are withheld. A build may need any other variable (a
private package registry, a proxy, a language setting), and we cannot tell
which, so everything else is passed on. SECURITY.md documents the list.
"""

import ctypes
import os
import sys

#: What this action authenticates with, or reports errors to.
OWN_SECRETS = frozenset(
    {
        "TOKEN",
        "SBOMIFY_TOKEN",
        "DTRACK_API_KEY",
        # Whoever holds these two can get an OIDC token in the name of the workflow.
        "ACTIONS_ID_TOKEN_REQUEST_TOKEN",
        "ACTIONS_ID_TOKEN_REQUEST_URL",
        # GitHub hands this one to actions but not to a workflow's own steps. It
        # can write to the repository's build cache.
        "ACTIONS_RUNTIME_TOKEN",
        "SENTRY_DSN",
    }
)

#: Container registry credentials that syft, Trivy and cdxgen read. They need
#: them to scan an image. The build of a project does not.
IMAGE_REGISTRY_SECRETS = frozenset(
    {
        "SYFT_REGISTRY_AUTH_USERNAME",
        "SYFT_REGISTRY_AUTH_PASSWORD",
        "SYFT_REGISTRY_AUTH_TOKEN",
        "TRIVY_USERNAME",
        "TRIVY_PASSWORD",
        "TRIVY_REGISTRY_TOKEN",
        "DOCKER_AUTH_CONFIG",
        "DOCKER_USER",
        "DOCKER_PASSWORD",
    }
)


def child_environment(*, for_image: bool = False) -> dict[str, str]:
    """Our environment without the credentials a child process has no use for.

    Args:
        for_image: The child reads a container image, so it keeps the
            registry credentials.
    """
    withheld = OWN_SECRETS if for_image else OWN_SECRETS | IMAGE_REGISTRY_SECRETS
    return {name: value for name, value in os.environ.items() if name not in withheld}


def close_own_environment() -> None:
    """Stop our children from reading this process's environment through ``/proc``.

    On Linux a process can read ``/proc/<pid>/environ`` of any other process of
    the same user, which would undo :func:`child_environment`. A process that
    is not "dumpable" is exempt, unless the reader has CAP_SYS_PTRACE, which a
    container does not have by default. The setting ends at ``exec``, so the
    programs we start are not affected.

    It covers this process alone. Whoever started us was given the same
    variables, and a CI job's shell stays readable. That cannot be closed from
    here, so SECURITY.md tells users to keep untrusted code in another job.
    """
    if sys.platform != "linux":
        return
    pr_set_dumpable = 4
    try:
        ctypes.CDLL(None).prctl(pr_set_dumpable, 0, 0, 0, 0)
    except (OSError, AttributeError):
        pass  # No such call in this libc. The credentials are still not inherited.
