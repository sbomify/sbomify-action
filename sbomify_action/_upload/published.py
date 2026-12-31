"""Find what an earlier run already published.

sbomify refuses a second artifact with the same identity (409
DUPLICATE_ARTIFACT) and does not say which one it has. A job that is run again
because a step after the upload failed needs to know, or it can never finish
that step.

The same version is not enough to go by. A branch that publishes every commit
under one version, or a run that corrects a licence, would put the old SBOM in
the release and report success. So a published artifact counts only when it says
what this run was about to upload.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Iterator
from pathlib import Path
from typing import Any

from sbomify_action.exceptions import APIError, ForbiddenError
from sbomify_action.logging_config import logger
from sbomify_action.sbomify_api import SbomifyApiClient
from sbomify_action.serialization import get_spdx_json_root_package
from sbomify_action.spdx3 import get_spdx3_root_package, is_spdx3, parse_spdx3_file


def find_published_sbom(
    api_base_url: str, token: str | None, component_id: str, sbom_file: str, sbom_format: str
) -> str | None:
    """ID of the published SBOM that says the same as ``sbom_file``, or None."""
    document = json.loads(Path(sbom_file).read_text(encoding="utf-8"))
    version = _version(document, sbom_file)
    content = _content(document)
    client = SbomifyApiClient(api_base_url, token)
    differences: list[list[str]] = []
    try:
        for sbom_id in client.find_component_sboms(component_id, version, sbom_format):
            published = _content(client.download_sbom(sbom_id))
            if published == content:
                return sbom_id
            differences.append(sorted(k for k in content | published if content.get(k) != published.get(k)))
    except APIError as e:
        _warn_not_compared("SBOM", e)
        return None
    if differences:
        fields: list[str] = min(differences, key=len)
        logger.warning(
            f"The SBOM published at version '{version}' is not the one from this run, which was not uploaded. "
            f"They differ in: {', '.join(fields)}."
        )
    else:
        logger.warning(f"The component lists no SBOM at version '{version}'.")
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
            if _published_sha256(client, document["id"]) == digest:
                return str(document["id"])
    except APIError as e:
        _warn_not_compared("document", e)
        return None
    logger.warning(f"The document published as '{name}' {version} is not the file from this run.")
    return None


def _published_sha256(client: SbomifyApiClient, document_id: str) -> str | None:
    try:
        return client.get_document(document_id).get("sha256_hash")
    except ForbiddenError:
        return hashlib.sha256(client.download_public_document(document_id)).hexdigest()


def _warn_not_compared(what: str, error: APIError) -> None:
    message = f"Could not compare this {what} with the one that is already published: {error}."
    if isinstance(error, ForbiddenError):
        message += (
            f" This token may publish but not read what is published, so the run cannot go on with that {what}."
            " Use a token with full access, or do what is left in sbomify."
        )
    logger.warning(message)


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


#: What two runs on the same input write differently, as (parent, field): the
#: number of the document, the time, and the tools with their versions.
_PER_RUN = {
    ("", "serialNumber"),
    ("", "documentNamespace"),
    ("metadata", "timestamp"),
    ("metadata", "tools"),
    ("creationInfo", "created"),
    ("creationInfo", "createdUsing"),
    ("creationInfo", "licenseListVersion"),
    ("annotations", "annotationDate"),
}

#: An identifier that is made up anew in every run: a UUID, or what
#: cyclonedx-python-lib gives a component that came without a bom-ref.
_RANDOM_ID = re.compile(r"BomRef\.\d+\.\d+|[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}", re.IGNORECASE)


def _content(document: dict[str, Any]) -> dict[str, str]:
    """What an SBOM says, by top level field, spelled the same way in every run.

    Everything counts but ``_PER_RUN`` and the order of lists. A random
    identifier is replaced by a hash of what it stands for, so a reference to a
    package is compared by the package.
    """
    named = {
        node[key]: node
        for node in _objects(document)
        for key in ("bom-ref", "SPDXID", "spdxId")
        if isinstance(node.get(key), str) and _RANDOM_ID.search(node[key])
    }
    unnamed = dict.fromkeys(named, "")
    names = {id_: hashlib.sha256(_spell(node, unnamed).encode()).hexdigest() for id_, node in named.items()}
    return {key: _spell(value, names, key) for key, value in document.items() if ("", key) not in _PER_RUN}


def _objects(value: Any) -> Iterator[dict[str, Any]]:
    if isinstance(value, dict):
        yield value
    if isinstance(value, dict | list):
        for item in value.values() if isinstance(value, dict) else value:
            yield from _objects(item)


def _spell(value: Any, names: dict[str, str], parent: str = "") -> str:
    if isinstance(value, dict):
        if value.get("type") == "Tool":  # SPDX 3
            return '"Tool"'
        fields = (f"{json.dumps(k)}:{_spell(value[k], names, k)}" for k in sorted(value) if (parent, k) not in _PER_RUN)
        return f"{{{','.join(fields)}}}"
    if isinstance(value, list):
        return f"[{','.join(sorted(_spell(item, names, parent) for item in value if not _by_a_tool(item, parent)))}]"
    return json.dumps(names.get(value, value) if isinstance(value, str) else value)


def _by_a_tool(item: Any, parent: str) -> bool:
    """Whether a list entry names a tool, or is what a tool noted down about its own run."""
    if parent == "creators":
        return str(item).startswith("Tool:")
    if parent == "annotations" and isinstance(item, dict):
        annotator = item.get("annotator")
        return isinstance(annotator, dict) and "component" in annotator
    return False
