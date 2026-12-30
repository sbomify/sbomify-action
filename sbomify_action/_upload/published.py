"""Find what an earlier run already published.

sbomify refuses a second artifact with the same identity (409
DUPLICATE_ARTIFACT) and does not say which one it has. A job that is run again
because a step after the upload failed needs to know, or it can never finish
that step.

The same version is not enough to go by. A branch that publishes every commit
under one version would put an old SBOM in the release and report success. So a
published artifact counts only when it holds what this run was about to upload.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

from sbomify_action.exceptions import APIError
from sbomify_action.logging_config import logger
from sbomify_action.sbomify_api import SbomifyApiClient
from sbomify_action.serialization import get_spdx_json_root_package
from sbomify_action.spdx3 import get_spdx3_root_package, is_spdx3, parse_spdx3_file


def find_published_sbom(
    api_base_url: str, token: str | None, component_id: str, sbom_file: str, sbom_format: str
) -> str | None:
    """ID of the published SBOM with the version and the packages of ``sbom_file``, or None.

    Two runs never write the same bytes, because of timestamps, serial numbers
    and looked up metadata, so it is the packages that are compared.
    """
    document = json.loads(Path(sbom_file).read_text(encoding="utf-8"))
    version = _version(document, sbom_file)
    packages = _packages(document)
    client = SbomifyApiClient(api_base_url, token)
    try:
        for sbom_id in client.find_component_sboms(component_id, version, sbom_format):
            if _packages(client.download_sbom(sbom_id)) == packages:
                return sbom_id
    except APIError as e:
        logger.warning(f"Could not look up the SBOM that is already published: {e}")
        return None
    logger.warning(f"No SBOM published at version '{version}' has the same packages as the one from this run.")
    return None


def find_published_document(
    api_base_url: str, token: str | None, component_id: str, document_file: str, name: str, version: str
) -> str | None:
    """ID of the published document with this name, version and exact content, or None."""
    digest = hashlib.sha256(Path(document_file).read_bytes()).hexdigest()
    client = SbomifyApiClient(api_base_url, token)
    try:
        for item in client.list_component_documents(component_id):
            document = item.get("document") or {}
            if (document.get("name"), document.get("version")) != (name, version):
                continue
            if client.get_document(document["id"]).get("sha256_hash") == digest:
                return str(document["id"])
    except APIError as e:
        logger.warning(f"Could not look up the document that is already published: {e}")
        return None
    logger.warning(f"The document published as '{name}' {version} is not the file from this run.")
    return None


def _version(document: dict[str, Any], sbom_file: str) -> str:
    """The version sbomify files the SBOM under: that of what it describes."""
    if document.get("bomFormat") == "CycloneDX":
        version = ((document.get("metadata") or {}).get("component") or {}).get("version")
    elif is_spdx3(document):
        root = get_spdx3_root_package(parse_spdx3_file(sbom_file))
        version = root.package_version if root else None
    else:
        version = (get_spdx_json_root_package(document) or {}).get("versionInfo")
    return version or ""


def _packages(document: dict[str, Any]) -> set[tuple[Any, ...]]:
    """Name, version and PURL of everything in an SBOM, what it describes included."""
    if document.get("bomFormat") == "CycloneDX":
        found = set()
        pending = [(document.get("metadata") or {}).get("component") or {}, *(document.get("components") or [])]
        while pending:
            component = pending.pop()
            found.add(tuple(component.get(key) for key in ("group", "name", "version", "purl")))
            pending += component.get("components") or []
        return found
    if is_spdx3(document):
        return {
            tuple(element.get(key) for key in ("name", "software_packageVersion", "software_packageUrl"))
            for element in document["@graph"]
            if element.get("type") == "software_Package"
        }
    return {
        (
            package.get("name"),
            package.get("versionInfo"),
            *sorted(
                ref["referenceLocator"]
                for ref in package.get("externalRefs") or []
                if ref.get("referenceType") == "purl" and "referenceLocator" in ref
            ),
        )
        for package in document.get("packages") or []
    }
