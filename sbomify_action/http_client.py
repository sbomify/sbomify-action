"""HTTP client utilities with consistent user agent."""

import os
from typing import Optional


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


def get_default_headers(token: Optional[str] = None, content_type: Optional[str] = None) -> dict[str, str]:
    """
    Get default HTTP headers with user agent.

    Args:
        token: Optional authentication token to include
        content_type: Optional Content-Type header value (e.g., "application/json")

    Returns:
        Dictionary of HTTP headers
    """
    headers = {"User-Agent": USER_AGENT}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    if content_type:
        headers["Content-Type"] = content_type
    return headers


def github_auth_headers() -> dict[str, str]:
    """Authorization header for the GitHub API when a token is available.

    The API is rate limited to 60 requests/hour per IP when unauthenticated,
    and CI runners share IPs, so lookups fail intermittently there. An
    authenticated call gets 5000/hour.

    No token is required. The token of a job on another server, GitHub
    Enterprise or Gitea, is that server's and not for this one.
    """
    if os.environ.get("GITHUB_API_URL", "").rstrip("/") not in ("", "https://api.github.com"):
        return {}
    token = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN")
    return {"Authorization": f"Bearer {token}"} if token else {}
