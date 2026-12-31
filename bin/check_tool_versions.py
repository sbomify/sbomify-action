#!/usr/bin/env python3
"""Check if the tools pinned in tools.toml are up to date with their latest GitHub releases.

This only reports. uv is pinned in uv.lock, where Dependabot updates it, and
cosign needs its digests updated by hand together with its version.

Usage:
    ./bin/check_tool_versions.py [--json] [--timeout SECONDS]

Options:
    --json              Output in JSON format for machine parsing
    --timeout SECONDS   Request timeout in seconds (default: 30)
"""

import argparse
import json
import re
import subprocess
import sys
from dataclasses import dataclass
from typing import Optional

from sbomify_action.tool_manifest import load_tools


@dataclass
class ToolInfo:
    """Information about a tool and its versions."""

    name: str
    env_var: str
    github_repo: str
    current_version: Optional[str] = None
    latest_version: Optional[str] = None
    error: Optional[str] = None

    @property
    def is_outdated(self) -> bool:
        """Check if the tool is outdated."""
        if not self.current_version or not self.latest_version:
            return False
        return self.current_version != self.latest_version

    @property
    def status(self) -> str:
        """Get the status string for display."""
        if self.error:
            return f"ERROR: {self.error}"
        if not self.current_version:
            return "NOT FOUND"
        if not self.latest_version:
            return "UNKNOWN"
        if self.is_outdated:
            return "OUTDATED"
        return "OK"


def _tools_from_manifest() -> list[ToolInfo]:
    """Every pinned tool that has an upstream we can query.

    Derived from tools.toml rather than restated here. The previous hardcoded
    list is exactly how cosign and crane fell out of monitoring when they
    moved from the Dockerfile to on-demand fetching: nothing failed, they just
    silently stopped being checked, and both went stale.
    """
    return [
        ToolInfo(
            name=name,
            env_var=tool.dockerfile_arg or "",
            github_repo=tool.github_repo,
            current_version=tool.version,
        )
        for name, tool in sorted(load_tools().items())
        if tool.github_repo
    ]


TOOLS = _tools_from_manifest()


DEFAULT_TIMEOUT = 30


#: Suffixes that mark a pre-release. GitHub's releases/latest is meant to skip
#: these, but it only honours the release's own prerelease flag, and Apache
#: does not set it: maven was reported as 3.10.0-rc-1.
_PRERELEASE = re.compile(r"[-_.](rc|alpha|beta|pre|preview|dev|snapshot|m)\d*", re.IGNORECASE)


def _curl_json(url: str, timeout: int) -> tuple[Optional[object], Optional[str]]:
    """GET a JSON document, returning (parsed, error)."""
    try:
        result = subprocess.run(
            [
                "curl",
                "-s",
                "-f",
                "-L",
                "--max-time",
                str(timeout),
                "-H",
                "Accept: application/vnd.github.v3+json",
                "-H",
                "User-Agent: sbomify-version-checker",
                url,
            ],
            capture_output=True,
            text=True,
            timeout=timeout + 5,
        )
        if result.returncode != 0:
            # curl -f exits 22 on an HTTP error status.
            return (
                None,
                "HTTP error (404 or other)" if result.returncode == 22 else f"curl failed ({result.returncode})",
            )
        return json.loads(result.stdout), None
    except subprocess.TimeoutExpired:
        return None, "Request timed out"
    except json.JSONDecodeError:
        return None, "Invalid JSON response"
    except FileNotFoundError:
        return None, "curl not found - please install curl"
    except Exception as e:  # noqa: BLE001
        return None, f"Error: {e}"


def _strip_tag_prefix(tag: str) -> str:
    """Reduce a release tag to a bare version.

    Tags carry project-specific prefixes -- "v1.50.0" (syft),
    "cargo-cyclonedx-0.5.9", "bun-v1.3.14". Without stripping them a tool
    reads as permanently outdated, because the prefix never matches the pin.
    """
    match = re.search(r"\d.*$", tag)
    return match.group(0) if match else tag


def get_latest_github_release(repo: str, timeout: int = DEFAULT_TIMEOUT) -> tuple[Optional[str], Optional[str]]:
    """Fetch the latest release version from GitHub API using curl.

    Args:
        repo: GitHub repository in "owner/repo" format
        timeout: Request timeout in seconds

    Returns:
        Tuple of (version, error_message). Version is None if error occurred.
    """
    data, error = _curl_json(f"https://api.github.com/repos/{repo}/releases/latest", timeout)
    if error:
        return None, error
    if not isinstance(data, dict):
        return None, "Unexpected response from GitHub"

    version = _strip_tag_prefix(str(data.get("tag_name", "")))
    if not _PRERELEASE.search(version):
        return version, None

    # The repo published a pre-release without flagging it as one. Walk the
    # release list and take the newest that is genuinely stable.
    listing, error = _curl_json(f"https://api.github.com/repos/{repo}/releases?per_page=30", timeout)
    if error:
        return None, error
    if not isinstance(listing, list):
        return None, "Unexpected response from GitHub"
    for release in listing:
        if release.get("draft") or release.get("prerelease"):
            continue
        candidate = _strip_tag_prefix(str(release.get("tag_name", "")))
        if candidate and not _PRERELEASE.search(candidate):
            return candidate, None
    return None, f"only pre-releases found (newest: {version})"


def check_all_tools(timeout: int = DEFAULT_TIMEOUT) -> list[ToolInfo]:
    """Check all tools for updates.

    Args:
        timeout: Request timeout in seconds

    Returns:
        List of ToolInfo objects with version information
    """
    results = []

    for tool in TOOLS:
        # Create a copy to avoid mutating the original
        tool_info = ToolInfo(
            name=tool.name,
            env_var=tool.env_var,
            github_repo=tool.github_repo,
            current_version=tool.current_version,
        )

        latest, error = get_latest_github_release(tool.github_repo, timeout=timeout)
        if error:
            tool_info.error = error
        else:
            tool_info.latest_version = latest

        results.append(tool_info)

    return results


def print_table(tools: list[ToolInfo]) -> None:
    """Print results as a formatted table.

    Args:
        tools: List of ToolInfo objects
    """
    # Check if terminal supports colors
    use_colors = sys.stdout.isatty()

    def colorize(text: str, color: str) -> str:
        if not use_colors:
            return text
        colors = {
            "green": "\033[32m",
            "red": "\033[31m",
            "yellow": "\033[33m",
            "reset": "\033[0m",
        }
        return f"{colors.get(color, '')}{text}{colors['reset']}"

    print("\nTool Version Audit")
    print("=" * 50)
    print()

    # Column headers
    headers = ["Tool", "Current", "Latest", "Status"]
    widths = [18, 14, 14, 20]

    header_line = "".join(h.ljust(w) for h, w in zip(headers, widths))
    print(header_line)
    print("-" * sum(widths))

    outdated_count = 0

    for tool in tools:
        current = tool.current_version or "N/A"
        latest = tool.latest_version or "N/A"
        status = tool.status

        # Colorize status
        if status == "OK":
            status_display = colorize(status, "green")
        elif status == "OUTDATED":
            status_display = colorize(status, "red")
            outdated_count += 1
        elif status.startswith("ERROR"):
            status_display = colorize(status, "yellow")
        else:
            status_display = status

        row = f"{tool.name.ljust(widths[0])}{current.ljust(widths[1])}{latest.ljust(widths[2])}{status_display}"
        print(row)

    print()

    error_count = sum(1 for t in tools if t.error)

    if error_count > 0:
        print(colorize(f"{error_count} tool(s) had errors fetching latest version.", "yellow"))

    if outdated_count > 0:
        print(colorize(f"{outdated_count} tool(s) are outdated.", "yellow"))
    elif error_count == 0:
        print(colorize("All tools are up to date!", "green"))


def print_json(tools: list[ToolInfo]) -> None:
    """Print results as JSON.

    Args:
        tools: List of ToolInfo objects
    """
    output = {
        "tools": [
            {
                "name": t.name,
                "env_var": t.env_var,
                "github_repo": t.github_repo,
                "current_version": t.current_version,
                "latest_version": t.latest_version,
                "is_outdated": t.is_outdated,
                "status": t.status,
                "error": t.error,
            }
            for t in tools
        ],
        "summary": {
            "total": len(tools),
            "outdated": sum(1 for t in tools if t.is_outdated),
            "errors": sum(1 for t in tools if t.error),
        },
    }
    print(json.dumps(output, indent=2))


def main() -> int:
    """Main entry point.

    Returns:
        Exit code (0 if all up to date, 1 if outdated, 2 if errors)
    """
    parser = argparse.ArgumentParser(description="Check if the tools pinned in tools.toml are up to date")
    parser.add_argument(
        "--json",
        action="store_true",
        help="Output in JSON format",
    )
    parser.add_argument(
        "--timeout",
        type=int,
        default=DEFAULT_TIMEOUT,
        help=f"Request timeout in seconds (default: {DEFAULT_TIMEOUT})",
    )
    args = parser.parse_args()

    tools = check_all_tools(timeout=args.timeout)

    if args.json:
        print_json(tools)
    else:
        print_table(tools)

    # Determine exit code
    has_errors = any(t.error for t in tools)
    has_outdated = any(t.is_outdated for t in tools)

    if has_errors:
        return 2
    if has_outdated:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
