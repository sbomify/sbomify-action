"""sbomify releases processor for tagging artifacts with product releases.

This processor handles the creation or retrieval of product releases
in the sbomify platform and associates (tags) uploaded artifacts -- SBOMs, or
documents when ``ProcessorInput.artifact_kind`` says so -- with those releases.
"""

from typing import List, Optional

from sbomify_action.exceptions import APIError
from sbomify_action.logging_config import logger
from sbomify_action.release_version import is_prerelease

from ..protocol import ProcessorInput
from ..releases_api import (
    check_release_exists,
    create_release,
    get_release_details,
    get_release_friendly_name,
    get_release_id,
    link_release,
    tag_artifact_with_release,
)
from ..result import ProcessorResult

#: The release sbomify keeps for each product on its own. It always holds the
#: newest SBOM of every component in the product, and the API refuses to have
#: artifacts added to it by hand, so tagging it can only fail.
LATEST_RELEASE_NAME = "latest"


class SbomifyReleasesProcessor:
    """
    Processor that tags SBOMs with sbomify product releases.

    This processor:
    1. Checks if each specified release exists in sbomify
    2. Creates the release if it doesn't exist (with get-or-create pattern)
    3. Tags the uploaded SBOM with each release in sbomify

    Triggered by: PRODUCT_RELEASE environment variable being set.
    """

    def __init__(self, api_base_url: Optional[str] = None, token: Optional[str] = None) -> None:
        """
        Initialize the SbomifyReleasesProcessor.

        Args:
            api_base_url: Base URL for the sbomify API
            token: API authentication token
        """
        self._api_base_url = api_base_url
        self._token = token

    @property
    def name(self) -> str:
        """Return the processor name."""
        return "sbomify_releases"

    def is_enabled(self, input: ProcessorInput) -> bool:
        """
        Check if this processor should run.

        Returns True if product_releases is set in the input.
        """
        return bool(input.product_releases)

    def process(self, input: ProcessorInput) -> ProcessorResult:
        """
        Process product releases by tagging the SBOM with each release.

        Args:
            input: ProcessorInput with SBOM ID and product releases

        Returns:
            ProcessorResult with success/failure info
        """
        if not input.product_releases:
            return ProcessorResult.skipped_result(
                processor_name=self.name,
                reason="No product releases specified",
            )

        # Use input values or fall back to constructor values
        api_base_url = input.api_base_url or self._api_base_url
        token = input.token or self._token

        if not api_base_url or not token:
            return ProcessorResult.failure_result(
                processor_name=self.name,
                error_message="API base URL and token are required for release processing",
            )

        processed = 0
        failed = 0
        release_ids: List[str] = []
        errors: List[str] = []

        for release_spec in input.product_releases:
            try:
                product_id, version = release_spec.split(":", 1)
                if version.strip() == LATEST_RELEASE_NAME:
                    logger.warning(
                        f"Skipping {release_spec}: sbomify maintains the '{LATEST_RELEASE_NAME}' release itself "
                        f"and adds this component's newest SBOM to it automatically. Remove it from "
                        f"PRODUCT_RELEASE, or name a real release version instead."
                    )
                    continue
                logger.info(f"Processing release {version} for product {product_id}")

                release_id = self._process_single_release(
                    api_base_url=api_base_url,
                    token=token,
                    sbom_id=input.sbom_id,
                    product_id=product_id,
                    version=version,
                    artifact_kind=input.artifact_kind,
                    replace=input.replace_release_artifact,
                )

                if release_id:
                    # A product release includes whole releases of other products,
                    # such as the toolchain it ships with. The link is made from
                    # this release, so the included release is never touched.
                    for include in input.release_includes or []:
                        include_product, include_version = include.split(":", 1)
                        logger.info(f"Including {include_product}:{include_version} in release {version}")
                        link_release(api_base_url, token, release_id, include_product, include_version)
                    release_ids.append(release_id)
                    processed += 1
                else:
                    failed += 1
                    errors.append(f"Could not get release ID for {product_id}:{version}")

            except Exception as e:
                failed += 1
                errors.append(f"Error processing {release_spec}: {str(e)}")
                logger.error(f"Error processing release {release_spec}: {e}")

        # Any failed release is fatal, including partial success (some
        # succeeded, some failed) — a silently missing release must fail the run.
        if failed > 0:
            if processed > 0:
                logger.warning(f"Partial failure: {processed} release(s) processed, {failed} failed")
            return ProcessorResult.failure_result(
                processor_name=self.name,
                error_message="; ".join(errors),
                processed_items=processed,
                failed_items=failed,
                metadata={"release_ids": release_ids},
            )

        return ProcessorResult.success_result(
            processor_name=self.name,
            processed_items=processed,
            metadata={"release_ids": release_ids},
        )

    def _process_single_release(
        self,
        api_base_url: str,
        token: str,
        sbom_id: str,
        product_id: str,
        version: str,
        artifact_kind: str = "sbom",
        replace: bool = False,
    ) -> Optional[str]:
        """
        Process a single release: check/create and tag.

        Returns the release ID if successful, None otherwise.
        """
        release_id = None
        release_details = None

        # Check if release exists
        release_exists = check_release_exists(api_base_url, token, product_id, version)

        if release_exists:
            # Get release details for user-friendly logging
            try:
                release_details = get_release_details(api_base_url, token, product_id, version)
                friendly_name = get_release_friendly_name(release_details, version)
                logger.info(f"{friendly_name} already exists for product {product_id}")
                release_id = release_details.get("id") if release_details else None
            except APIError as e:
                logger.warning(f"Could not get release details for logging: {e}")
                logger.info(f"Release {version} already exists for product {product_id}")
        else:
            # sbomify keeps is_prerelease as its own indexed field, so an
            # alpha recorded as a final release is not merely mislabelled --
            # it is indexed and queried alongside every genuine one, and it
            # can become the release a customer is pointed at.
            #
            # Only sent when the version says so. Passing False for everything
            # unrecognised would assert "this is final" about versions we have
            # simply not been able to read, so an unparseable version leaves
            # the backend's own default in place.
            prerelease = is_prerelease(version)
            if prerelease:
                logger.info(f"Creating release {version} for product {product_id} (prerelease)")
            else:
                logger.info(f"Creating release {version} for product {product_id}")
            created_release_id = create_release(
                api_base_url,
                token,
                product_id,
                version,
                is_prerelease=True if prerelease else None,
            )
            if created_release_id:
                release_id = created_release_id
            # Get details after creation for consistent logging
            try:
                release_details = get_release_details(api_base_url, token, product_id, version)
                if not release_id and release_details:
                    release_id = release_details.get("id")
            except APIError as e:
                logger.warning(f"Could not get release details after creation: {e}")

        # Fall back to explicit lookup if we still don't know the release ID
        if not release_id:
            release_id = get_release_id(api_base_url, token, product_id, version)

        if release_id:
            artifact_label = "SBOM" if artifact_kind == "sbom" else "document"
            # Use friendly name if we have release details
            if release_details:
                friendly_name = get_release_friendly_name(release_details, version)
                logger.info(f"Tagging {artifact_label} {sbom_id} with {friendly_name} (ID: {release_id})")
            else:
                logger.info(f"Tagging {artifact_label} {sbom_id} with release {version} (ID: {release_id})")
            tag_artifact_with_release(
                api_base_url, token, sbom_id, release_id, artifact_kind=artifact_kind, replace=replace
            )
        else:
            logger.error(f"Could not get release ID for {product_id}:{version}")

        return release_id
