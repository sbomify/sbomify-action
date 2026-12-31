"""HTTP client utilities with consistent user agent."""

import logging
import os
import re
import time
from typing import Any, Optional

from requests import Response
from requests.adapters import HTTPAdapter

from .exceptions import ConfigurationError

# By name: logging_config imports the platforms, and one of them imports this module.
logger = logging.getLogger("sbomify_action")


def _get_package_version() -> str:
    """Get the package version for User-Agent header."""
    try:
        from importlib.metadata import version

        return version("sbomify-action")
    except Exception:
        try:
            import tomllib
            from pathlib import Path

            pyproject_path = Path(__file__).parent.parent / "pyproject.toml"
            if pyproject_path.exists():
                with open(pyproject_path, "rb") as f:
                    pyproject_data = tomllib.load(f)
                return str(pyproject_data.get("project", {}).get("version", "unknown"))
        except Exception:
            pass
    return "unknown"


USER_AGENT = f"sbomify-action/{_get_package_version()} (hello@sbomify.com)"


class _KeptConnections(HTTPAdapter):
    """Open connections that outlast the session that used them.

    Most calls to sbomify build a client of their own. Mounted on the session of
    each, this spares them a TCP and TLS handshake, while cookies and headers
    stay with the one session.

    A connection that was idle for a while is not used again. A server or a NAT
    gateway on the way may drop it without a word, and an upload that is lost
    like that cannot be repeated safely.
    """

    MAX_IDLE = 30.0  # Seconds. Load balancers wait for 60 or more.

    _last_used = 0.0

    def send(self, *args: Any, **kwargs: Any) -> Response:
        if time.monotonic() - self._last_used > self.MAX_IDLE:
            self.close()
        try:
            return super().send(*args, **kwargs)
        finally:
            self._last_used = time.monotonic()


KEPT_CONNECTIONS = _KeptConnections()


def clean_credential(value: str, name: str) -> str:
    """Prepare a credential for use in a request header.

    A secret pasted or piped into a CI variable often ends in a line break.
    requests refuses such a header with an error that quotes it, and the CI
    runner does not mask a value that differs from the stored secret.

    Args:
        value: The credential as configured.
        name: What to call it in the error, which never shows the value.

    Raises:
        ConfigurationError: If it holds characters no token has.
    """
    value = value.strip()
    if re.search(r"[^!-~]", value):
        raise ConfigurationError(
            f"{name} contains a space, a line break or another character that is not valid in a token. "
            "Check that the whole value, and nothing else, was stored in the secret."
        )
    return value


def get_default_headers(token: Optional[str] = None, content_type: Optional[str] = None) -> dict[str, str]:
    """
    Get default HTTP headers with user agent.

    Args:
        token: Optional authentication token to include
        content_type: Optional Content-Type header value (e.g., "application/json")

    Returns:
        Dictionary of HTTP headers

    Raises:
        ConfigurationError: If the token cannot be sent in a header
    """
    headers = {"User-Agent": USER_AGENT}
    if token:
        headers["Authorization"] = f"Bearer {clean_credential(token, 'The API token')}"
    if content_type:
        headers["Content-Type"] = content_type
    return headers


def github_auth_headers() -> dict[str, str]:
    """Authorization header for the GitHub API when a token is available.

    The API is rate limited to 60 requests/hour per IP when unauthenticated,
    and CI runners share IPs, so lookups fail intermittently there. An
    authenticated call gets 5000/hour.

    No token is required, and one that cannot be sent is left out: the lookups
    that use this are best effort.
    """
    name = "GITHUB_TOKEN" if os.environ.get("GITHUB_TOKEN") else "GH_TOKEN"
    try:
        token = clean_credential(os.environ.get(name, ""), name)
    except ConfigurationError as e:
        logger.warning(f"{e} Continuing without it.")
        return {}
    return {"Authorization": f"Bearer {token}"} if token else {}
