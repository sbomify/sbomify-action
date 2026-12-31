"""Dependency Track destination for SBOM uploads.

Dependency Track only supports CycloneDX format. SPDX uploads will be rejected.

Configuration via environment variables (DTRACK_* prefix):
    DTRACK_API_KEY: API key for authentication (required)
    DTRACK_API_URL: Full API base URL (required). We append /v1/bom to this.
                    Examples:
                    - https://dtrack.example.com/api (standard)
                    - https://api.dtrack.example.com (subdomain)
                    - https://proxy.example.com/dtrack/api (reverse proxy)
    DTRACK_PROJECT_ID: UUID of the project to upload to (optional if using name+version)
    DTRACK_AUTO_CREATE: Auto-create project if it doesn't exist (default: false)
    DTRACK_PROJECT_TAGS: Tags to add to the project (comma separated)
    DTRACK_PARENT_ID: UUID of the parent project
    DTRACK_PARENT_NAME: Name of the parent project
    DTRACK_PARENT_VERSION: Version of the parent project
    DTRACK_IS_LATEST: Mark the uploaded BOM as the latest version

Note: Project name and version come from the global COMPONENT_NAME and COMPONENT_VERSION
environment variables, not from DTRACK_* prefixed variables.
"""

import base64
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, Optional
from urllib.parse import urljoin, urlsplit

import requests

from sbomify_action.http_client import check_api_url, clean_credential
from sbomify_action.logging_config import logger
from sbomify_action.sbomify_api import connection_failure

from ..protocol import DestinationConfig, UploadInput
from ..result import UploadResult

# Upload timeout in seconds
UPLOAD_TIMEOUT = 120

# Dependency Track takes 20,000,000 characters of base64 in JSON, which is this many bytes.
MAX_JSON_BOM_SIZE = 15_000_000


@dataclass
class DependencyTrackConfig(DestinationConfig):
    """
    Configuration for Dependency Track destination.

    Loaded from DTRACK_* prefixed environment variables.

    DTRACK_API_URL should be the full API base URL where the Dependency Track
    API is accessible. We append /v1/bom to this URL.

    Project name and version come from global COMPONENT_NAME/COMPONENT_VERSION.

    Examples:
        - https://dtrack.example.com/api (standard install)
        - https://api.dtrack.example.com (API on subdomain)
        - https://dtrack.example.com:8081/api (custom port)
        - https://proxy.example.com/dependency-track/api (behind reverse proxy)
    """

    ENV_PREFIX = "DTRACK"

    api_key: str
    api_url: str  # Full API base URL, we append /v1/bom
    project_id: Optional[str] = None
    auto_create: bool = False
    project_tags: list[str] | None = None
    parent_id: str | None = None
    parent_name: str | None = None
    parent_version: str | None = None
    is_latest: bool = False

    @classmethod
    def from_env(cls) -> Optional["DependencyTrackConfig"]:
        """Load configuration from DTRACK_* environment variables."""
        api_key = cls._get_env("API_KEY")
        api_url = cls._get_env("API_URL")

        # Require at least API key and URL
        if not api_key or not api_url:
            return None

        _project_tags = cls._get_env_list("PROJECT_TAGS") if cls._get_env("PROJECT_TAGS") is not None else None

        return cls(
            api_key=api_key,
            api_url=api_url.rstrip(
                "/"
            ),  # Only strip trailing "/" so custom paths like /api or /dtrack/api are preserved
            project_id=cls._get_env("PROJECT_ID"),
            auto_create=cls._get_env_bool("AUTO_CREATE", default=False),
            project_tags=_project_tags,
            parent_id=cls._get_env("PARENT_ID"),
            parent_name=cls._get_env("PARENT_NAME"),
            parent_version=cls._get_env("PARENT_VERSION"),
            is_latest=cls._get_env_bool("IS_LATEST", default=False),
        )

    def is_configured(self) -> bool:
        """
        Check if configuration is valid for upload.

        Note: Project name/version come from UploadInput, so we only check
        API credentials here. The full validation happens at upload time.
        """
        return bool(self.api_key and self.api_url)


def _report_redirect(response: requests.Response, **_kwargs: Any) -> None:
    """Say where the API key goes. requests only holds back Authorization from another host."""
    if response.is_redirect:
        target = urlsplit(urljoin(response.url, response.headers["Location"]))
        logger.warning(
            f"DTRACK_API_URL redirects to {target.scheme}://{target.hostname}, and the API key is sent there too. "
            "Set DTRACK_API_URL to the final address."
        )


class DependencyTrackDestination:
    """
    Destination for uploading SBOMs to Dependency Track.

    Dependency Track is an open source Component Analysis platform that
    allows organizations to identify and reduce risk in their software
    supply chain.

    Configuration is loaded from DTRACK_* prefixed environment variables.
    Project name/version come from the global COMPONENT_NAME/COMPONENT_VERSION.

    Environment Variables:
        DTRACK_API_KEY: API key for authentication (required)
        DTRACK_API_URL: Base URL of Dependency Track (required)
        DTRACK_PROJECT_ID: UUID of the project (optional, alternative to name/version)
        DTRACK_AUTO_CREATE: Auto-create project (default: false)
        DTRACK_PROJECT_TAGS: Tags to add to the project (optional, comma separated)
        DTRACK_PARENT_ID: UUID of the parent project (optional)
        DTRACK_PARENT_NAME: Name of the parent project (optional)
        DTRACK_PARENT_VERSION: Version of the parent project (optional)
        DTRACK_IS_LATEST: Mark the uploaded BOM as the latest version (default: false)
    """

    def __init__(self, config: Optional[DependencyTrackConfig] = None):
        """
        Initialize Dependency Track destination.

        Args:
            config: Configuration object. If None, loads from environment.
        """
        self._config = config or DependencyTrackConfig.from_env()

    @property
    def name(self) -> str:
        return "dependency-track"

    def is_configured(self) -> bool:
        """Check if Dependency Track destination is configured."""
        return self._config is not None and self._config.is_configured()

    def upload(self, input: UploadInput) -> UploadResult:
        """
        Upload SBOM to Dependency Track.

        Uses the /api/v1/bom endpoint to upload the SBOM.

        Args:
            input: UploadInput with file and format

        Returns:
            UploadResult with token if successful
        """
        if not self.is_configured() or self._config is None:
            return UploadResult.failure_result(
                destination_name=self.name,
                error_message="Dependency Track not configured (check DTRACK_* env vars)",
            )

        # Dependency Track only supports CycloneDX format
        if input.sbom_format != "cyclonedx":
            return UploadResult.failure_result(
                destination_name=self.name,
                error_message=f"Dependency Track only supports CycloneDX format, got: {input.sbom_format}",
            )

        # Read SBOM file
        try:
            sbom_data = Path(input.sbom_file).read_bytes()
        except FileNotFoundError:
            return UploadResult.failure_result(
                destination_name=self.name,
                error_message=f"SBOM file not found: {input.sbom_file}",
            )
        except IOError as e:
            return UploadResult.failure_result(
                destination_name=self.name,
                error_message=f"Failed to read SBOM file: {e}",
            )

        # Build the upload URL - append /v1/bom to the API base URL
        url = f"{check_api_url(self._config.api_url, 'DTRACK_API_URL')}/v1/bom"

        # Prepare headers
        headers = {
            "X-Api-Key": clean_credential(self._config.api_key, "DTRACK_API_KEY"),
        }

        payload: Dict[str, Any] = {
            "autoCreate": self._config.auto_create,
            "isLatest": self._config.is_latest,
        }

        # Add project identifier
        if self._config.project_id:
            payload["project"] = self._config.project_id
            logger.info(f"Uploading SBOM to Dependency Track project ID: {self._config.project_id}")
        elif input.component_name and input.component_version:
            payload["projectName"] = input.component_name
            payload["projectVersion"] = input.component_version
            logger.info(f"Uploading SBOM to Dependency Track project: {input.component_name}:{input.component_version}")
        else:
            return UploadResult.failure_result(
                destination_name=self.name,
                error_message=(
                    "Dependency Track requires either DTRACK_PROJECT_ID or both COMPONENT_NAME and COMPONENT_VERSION"
                ),
            )

        # add project tags if set
        if self._config.project_tags is not None:
            payload["projectTags"] = [{"name": t} for t in self._config.project_tags]

        if self._config.parent_id:
            payload["parentUUID"] = self._config.parent_id
        elif self._config.parent_name and self._config.parent_version:
            payload["parentName"] = self._config.parent_name
            payload["parentVersion"] = self._config.parent_version
        # ensure parent settings are coherent
        elif bool(self._config.parent_name) ^ bool(self._config.parent_version):
            return UploadResult.failure_result(
                destination_name=self.name,
                error_message=(
                    "Dependency Track parent project configuration requires either DTRACK_PARENT_ID or both DTRACK_PARENT_NAME and DTRACK_PARENT_VERSION"
                ),
            )

        body: Dict[str, Any]
        if len(sbom_data) <= MAX_JSON_BOM_SIZE:
            send = requests.put
            body = {"json": {**payload, "bom": base64.b64encode(sbom_data).decode()}}
        else:
            # The same fields as a form, which has no list of objects for the tags.
            send = requests.post
            form = {key: str(value).lower() if isinstance(value, bool) else value for key, value in payload.items()}
            if self._config.project_tags:
                form["projectTags"] = ",".join(self._config.project_tags)
            body = {"data": form, "files": {"bom": sbom_data}}

        # Execute the upload
        try:
            response = send(
                url,
                headers=headers,
                timeout=UPLOAD_TIMEOUT,
                hooks={"response": _report_redirect},
                **body,
            )
        except requests.exceptions.ConnectionError as e:
            return UploadResult.failure_result(
                destination_name=self.name,
                error_message=f"Failed to connect to Dependency Track at {self._config.api_url}: {connection_failure(e)}",
            )
        except requests.exceptions.Timeout:
            return UploadResult.failure_result(
                destination_name=self.name,
                error_message="SBOM upload to Dependency Track timed out",
            )
        except requests.exceptions.RequestException as e:
            # Any other transport-layer failure (SSLError, ProxyError,
            # TooManyRedirects, …). Return a clean failure result rather than
            # letting it propagate and crash the upload step — the upload
            # destination contract is to report failures, not raise.
            return UploadResult.failure_result(
                destination_name=self.name,
                error_message=f"SBOM upload to Dependency Track failed: {e}",
            )

        # Handle response
        if not response.ok:
            err_msg = f"Failed to upload SBOM to Dependency Track. [{response.status_code}]"
            try:
                response_text = response.text[:500]
                if response_text:
                    err_msg += f" - {response_text}"
            except Exception:
                pass

            return UploadResult.failure_result(
                destination_name=self.name,
                error_message=err_msg,
            )

        # Dependency Track answers every BOM it takes with the token of the task
        # that processes it. A 2xx without one came from something else.
        try:
            response_data = response.json()
        except ValueError:
            response_data = None
        token = response_data.get("token") if isinstance(response_data, dict) else None
        if not token:
            return UploadResult.failure_result(
                destination_name=self.name,
                error_message=(
                    f"The server answered [{response.status_code}] without an upload token, so the upload does not "
                    "count. Check that DTRACK_API_URL is the address of the Dependency Track API server, and that no "
                    "login page or proxy answers in its place."
                ),
            )
        logger.info(f"Dependency Track upload token: {token}")

        logger.info("SBOM uploaded successfully to Dependency Track")

        return UploadResult.success_result(
            destination_name=self.name,
            sbom_id=token,  # Use token as sbom_id for consistency
            validated=False,
            metadata=response_data,
        )
