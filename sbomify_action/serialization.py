"""
SBOM serialization utilities for version-aware output.

This module provides centralized serialization functions for both CycloneDX and SPDX
formats, supporting multiple versions and making it easy to add new versions in the future.
"""

import functools
import hashlib
import itertools
import json
import re
import warnings
from collections.abc import Iterable, Iterator
from typing import TYPE_CHECKING, Any, Optional

from cyclonedx.exception import CycloneDxException
from cyclonedx.model.bom import Bom
from cyclonedx.schema.schema import SCHEMA_VERSIONS
from license_expression import ExpressionError, LicenseExpression, Licensing, get_spdx_licensing

if TYPE_CHECKING:
    from cyclonedx.model.component import Component
from packageurl import PackageURL
from spdx_tools.spdx.document_utils import create_document_without_duplicates
from spdx_tools.spdx.jsonschema.document_converter import DocumentConverter
from spdx_tools.spdx.model import (  # type: ignore[attr-defined]
    Document,
    ExtractedLicensingInfo,
    Package,
    RelationshipType,
)
from spdx_tools.spdx.parser.parse_anything import parse_file as spdx_parse_file

from .carry_over import carry_over
from .console import get_transformation_tracker
from .logging_config import logger
from .spdx3 import define_spdx3_license_refs


@functools.lru_cache(maxsize=1)
def _spdx_licensing_singleton() -> Licensing:
    """The parser of license expressions. It knows the SPDX license list and nothing else.

    The one that comes with the library, which spdx-tools uses as well, knows
    about 200 LicenseRefs as other names of a license: LicenseRef-Apache becomes
    Apache-2.0. What a LicenseRef stands for is for its document to say.
    """
    ids, _ = _spdx_license_ids()
    return Licensing(sorted(ids)) if ids else get_spdx_licensing()


def parse_license_expression(expression: str) -> LicenseExpression:
    """*expression* for a license field of the SPDX 2 model, saying what it said.

    Args:
        expression: what :func:`sanitize_license_expression` returned
    """
    parsed: LicenseExpression = _spdx_licensing_singleton().parse(expression)
    return parsed


# ============================================================================
# CycloneDX Version Management
# ============================================================================

# Lazy imports to avoid loading all versions upfront
_CYCLONEDX_OUTPUTTERS: dict[str, type[Any] | None] = {
    "1.3": None,  # JsonV1Dot3
    "1.4": None,  # JsonV1Dot4
    "1.5": None,  # JsonV1Dot5
    "1.6": None,  # JsonV1Dot6
    "1.7": None,  # JsonV1Dot7
    # Add new versions here as they become available:
    # "2.0": None,  # JsonV2Dot0
}

# Default version to use when version cannot be detected
DEFAULT_CYCLONEDX_VERSION = "1.6"


def _get_cyclonedx_outputter(spec_version: str) -> type[Any]:
    """
    Get the appropriate CycloneDX outputter class for a given spec version.

    Uses lazy loading to only import the outputter classes that are actually needed.

    Args:
        spec_version: CycloneDX spec version (e.g., "1.5", "1.6", "1.7", "2.0")

    Returns:
        Outputter class for the specified version

    Raises:
        ValueError: If version is not supported
    """
    # Normalize version to major.minor format
    if spec_version:
        major_minor = ".".join(spec_version.split(".")[:2])
    else:
        major_minor = DEFAULT_CYCLONEDX_VERSION

    # Lazy load the outputter class if not already loaded
    if major_minor in _CYCLONEDX_OUTPUTTERS and _CYCLONEDX_OUTPUTTERS[major_minor] is None:
        try:
            if major_minor == "1.3":
                from cyclonedx.output.json import JsonV1Dot3

                _CYCLONEDX_OUTPUTTERS["1.3"] = JsonV1Dot3
            elif major_minor == "1.4":
                from cyclonedx.output.json import JsonV1Dot4

                _CYCLONEDX_OUTPUTTERS["1.4"] = JsonV1Dot4
            elif major_minor == "1.5":
                from cyclonedx.output.json import JsonV1Dot5

                _CYCLONEDX_OUTPUTTERS["1.5"] = JsonV1Dot5
            elif major_minor == "1.6":
                from cyclonedx.output.json import JsonV1Dot6

                _CYCLONEDX_OUTPUTTERS["1.6"] = JsonV1Dot6
            elif major_minor == "1.7":
                from cyclonedx.output.json import JsonV1Dot7

                _CYCLONEDX_OUTPUTTERS["1.7"] = JsonV1Dot7
            # Add future versions here:
            # elif major_minor == "2.0":
            #     from cyclonedx.output.json import JsonV2Dot0
            #     _CYCLONEDX_OUTPUTTERS["2.0"] = JsonV2Dot0
        except ImportError as e:
            logger.warning(f"CycloneDX version {major_minor} not available in installed library: {e}")
            _CYCLONEDX_OUTPUTTERS[major_minor] = None

    outputter_class = _CYCLONEDX_OUTPUTTERS.get(major_minor)

    if outputter_class is None:
        # Build list of supported versions (either loaded or known to be available)
        supported_versions = [
            v for v, cls in _CYCLONEDX_OUTPUTTERS.items() if cls is not None or v in ["1.5", "1.6", "1.7"]
        ]
        raise ValueError(
            f"Unsupported CycloneDX version: {spec_version}. "
            f"Supported versions: {', '.join(sorted(supported_versions))}"
        )

    return outputter_class


# Display value for missing namespace in log messages
_NO_NAMESPACE_DISPLAY = "<none>"

# Default version for stub components when version cannot be determined
_UNKNOWN_VERSION = "unknown"


def _extract_component_info_from_purl(
    purl_string: str,
) -> tuple[Optional[str], Optional[str], Optional[str], Optional[PackageURL]]:
    """
    Extract component information from a PURL string for stub creation.

    Uses the packageurl library for robust parsing.

    Args:
        purl_string: PURL string (e.g., "pkg:npm/vue-chartjs@3.5.1" or "pkg:npm/%40scope/name@1.0.0")

    Returns:
        Tuple of (name, version, namespace, PackageURL) or (None, None, None, None) if parsing fails
    """
    try:
        purl_obj = PackageURL.from_string(purl_string)
        return purl_obj.name, purl_obj.version, purl_obj.namespace, purl_obj
    except ValueError:
        # ValueError: the provided PURL string is malformed
        return None, None, None, None


# Regex patterns for PURL encoding bug fixes
# These fix common encoding issues from various SBOM generators
_DOUBLE_ENCODED_AT_PATTERN = re.compile(r"(%40){2,}")  # %40%40... → %40
_DOUBLE_AT_PATTERN = re.compile(r"@@+")  # @@... → @

# A content digest, "sha256:<hex>", the way OCI writes one. Not a Debian version
# with an epoch, which has a colon too.
_DIGEST_PATTERN = re.compile(r"[a-z][a-z0-9+._-]*:[0-9a-fA-F]{32,}")


def normalize_purl(purl_str: str | None) -> tuple[str | None, bool]:
    """
    Normalize a PURL string, fixing common encoding bugs.

    Fixes:
    - Double @@ symbols (encoding bugs from some generators)
    - Double-encoded @ symbols (%40%40 → %40)

    Note: This function preserves %40 encoding in namespaces, which is the
    canonical form per the PURL spec. For API calls where %40 would be
    double-encoded, use purl_to_string() from _enrichment.utils instead.

    Args:
        purl_str: The PURL string to normalize

    Returns:
        Tuple of (normalized_purl, was_modified) where was_modified indicates
        if any changes were made
    """
    if not purl_str:
        return purl_str, False

    original = purl_str
    normalized = purl_str

    # Fix double-encoded @ symbols: %40%40 → %40
    # This happens when a generator encodes an already-encoded PURL
    normalized = _DOUBLE_ENCODED_AT_PATTERN.sub("%40", normalized)

    # Fix double @@ symbols (e.g., pkg:npm/@scope/pkg@@1.0.0)
    # This is a common encoding bug where @@ appears before the version
    normalized = _DOUBLE_AT_PATTERN.sub("@", normalized)

    was_modified = normalized != original

    if was_modified:
        logger.debug(f"Normalized PURL: {original} → {normalized}")

    return normalized, was_modified


def purl_at_version(purl: PackageURL, version: str) -> PackageURL:
    """*purl* with its version replaced, where a release version can stand there.

    The version of an image PURL is the digest of the image. That is the whole
    identity of the thing described, and a release version in its place names an
    image that does not exist. An image PURL without a digest does not gain a
    version, because it would then appear to have one. The release version has a
    field of its own in every format.
    """
    if _DIGEST_PATTERN.fullmatch(purl.version or "") or (not purl.version and purl.type in ("docker", "oci")):
        return purl
    return PackageURL(**{**purl._asdict(), "version": version})


def _is_invalid_purl(purl_str: str | None) -> tuple[bool, str]:
    """
    Check if a PURL is invalid and cannot be fixed.

    Invalid PURLs include:
    - Empty or None PURLs
    - PURLs with file: references in qualifiers (local workspace packages)
    - PURLs with path-based versions (e.g., @../../packages/foo)
    - PURLs with link: references (npm link)

    Note: Double @@ encoding issues are fixed by normalize_purl() rather than rejected.
    Per the PURL spec (ECMA-427), the version component is optional, so PURLs
    without versions are treated as valid (i.e. not rejected here). They may
    still be normalized by normalize_purl() if they contain encoding bugs.

    Args:
        purl_str: The PURL string to check (may be None or empty)

    Returns:
        Tuple of (is_invalid, reason) where reason explains why it's invalid
    """
    if not purl_str:
        return True, "empty or None PURL"

    # Check for file: references anywhere in the PURL
    if "file:" in purl_str:
        return True, "contains file: reference (local workspace package)"

    # Check for link: references (npm link)
    if "link:" in purl_str:
        return True, "contains link: reference (npm link)"

    # Check for path-based versions (e.g., @../../ or @../ or @./)
    if "@../../" in purl_str or "@../" in purl_str or "@./" in purl_str:
        return True, "contains path-based version"

    # Try to parse the PURL
    try:
        purl = PackageURL.from_string(purl_str)

        # Check for invalid root namespace (common SBOM generator bug)
        # Must check parsed namespace, not string matching, to avoid false positives
        if purl.namespace in {"root", "@root"}:
            return True, "contains invalid root namespace"

        # Check for file: in qualifiers
        if purl.qualifiers:
            for key, value in purl.qualifiers.items():
                if isinstance(value, str) and ("file:" in value or "link:" in value):
                    return True, f"qualifier '{key}' contains file:/link: reference"

    except ValueError as e:
        return True, f"malformed PURL: {e}"

    return False, ""


def _sanitize_component_purl(comp: "Component", comp_type: str) -> tuple[int, int]:
    """
    Sanitize a single component's PURL.

    Args:
        comp: CycloneDX Component object with optional purl attribute
        comp_type: Description of component type for logging (e.g., "component", "metadata component")

    Returns:
        Tuple of (purls_normalized, purls_cleared) counts for this component
    """
    if not comp.purl:
        return 0, 0

    purls_normalized = 0
    purls_cleared = 0
    purl_str = str(comp.purl)

    tracker = get_transformation_tracker()
    original_purl = purl_str

    # First, try to normalize
    normalized_str, was_normalized = normalize_purl(purl_str)
    if was_normalized and normalized_str is not None:
        try:
            comp.purl = PackageURL.from_string(normalized_str)
            purl_str = normalized_str
            purls_normalized = 1
            # Record for attestation
            tracker.record_purl_normalization(comp.name, original_purl, normalized_str)
        except ValueError:
            # Normalization produced invalid PURL, will be caught below
            pass

    # Then check if it's still invalid
    is_invalid, reason = _is_invalid_purl(purl_str)
    if is_invalid:
        # Record for attestation
        tracker.record_purl_cleared(comp.name, purl_str, reason)
        comp.purl = None
        purls_cleared = 1

    return purls_normalized, purls_cleared


def sanitize_purls(bom: Bom) -> tuple[int, int]:
    """
    Normalize and sanitize PURLs in the BOM.

    This function:
    1. Normalizes PURLs (fixes encoding issues like double @@)
    2. Clears invalid PURLs that cannot be fixed (file: references, path-based versions, etc.)

    Components are NOT removed (to preserve dependency graph integrity),
    but their invalid PURLs are set to None.

    Args:
        bom: The CycloneDX BOM object to sanitize (modified in place)

    Returns:
        Tuple of (purls_normalized, purls_cleared)
    """
    purls_normalized = 0
    purls_cleared = 0

    # Process regular components
    for comp in bom.components:
        normalized, cleared = _sanitize_component_purl(comp, "component")
        purls_normalized += normalized
        purls_cleared += cleared

    # Process metadata component
    if bom.metadata and bom.metadata.component:
        normalized, cleared = _sanitize_component_purl(bom.metadata.component, "metadata component")
        purls_normalized += normalized
        purls_cleared += cleared

    # Process tools.components (CycloneDX 1.5+ modern format)
    if bom.metadata and bom.metadata.tools and bom.metadata.tools.components:
        for comp in bom.metadata.tools.components:
            normalized, cleared = _sanitize_component_purl(comp, "tools.component")
            purls_normalized += normalized
            purls_cleared += cleared

    if purls_normalized:
        logger.info(f"PURL sanitization: normalized {purls_normalized} PURL(s)")
    if purls_cleared:
        logger.info(f"PURL sanitization: cleared {purls_cleared} invalid PURL(s)")

    return purls_normalized, purls_cleared


def sanitize_spdx_purls(document: "Document") -> int:
    """
    Normalize PURLs in SPDX external references.

    This function normalizes PURL locators in package external references to ensure
    consistent encoding. For example, it fixes double-encoded @ symbols (%40%40 -> %40).

    Args:
        document: The SPDX Document object to sanitize (modified in place)

    Returns:
        Number of PURLs normalized
    """
    normalized_count = 0

    for package in document.packages:
        for ref in package.external_references:
            if ref.reference_type == "purl":
                normalized, was_normalized = normalize_purl(ref.locator)
                if was_normalized and normalized:
                    logger.info(f"Normalized SPDX PURL: {ref.locator} -> {normalized}")
                    ref.locator = normalized
                    normalized_count += 1

    if normalized_count:
        logger.info(f"SPDX PURL sanitization: normalized {normalized_count} PURL(s)")

    return normalized_count


# Map of invalid SPDX enum values to valid ones (workaround for spdx_tools enum-serialization bug;
# see the upstream spdx/tools-python issue tracker for the bug where enums are serialized using Python
# names with underscores instead of SPDX spec values with hyphens).
SPDX_PACKAGE_PURPOSE_FIXES = {
    "OPERATING_SYSTEM": "OPERATING-SYSTEM",
}


def sanitize_spdx_json_file(file_path: str) -> int:
    """
    Fix invalid enum values in SPDX JSON files.

    The spdx_tools library has a bug where it outputs Python enum names
    (e.g., OPERATING_SYSTEM) instead of SPDX spec values (e.g., OPERATING-SYSTEM).
    This function post-processes the JSON file to fix these values.

    Args:
        file_path: Path to the SPDX JSON file to sanitize (modified in place)

    Returns:
        Number of values fixed
    """
    try:
        with open(file_path, encoding="utf-8") as f:
            data = json.load(f)
    except (OSError, json.JSONDecodeError) as e:
        logger.warning(f"Failed to read SPDX file for sanitization: {e}")
        return 0

    fixed_count = 0

    # Fix primaryPackagePurpose values in packages
    for package in data.get("packages", []):
        purpose = package.get("primaryPackagePurpose")
        if purpose is None:
            continue
        fixed_value = SPDX_PACKAGE_PURPOSE_FIXES.get(purpose, purpose)
        if fixed_value != purpose:
            package["primaryPackagePurpose"] = fixed_value
            logger.debug(f"Fixed SPDX primaryPackagePurpose: {purpose} -> {fixed_value}")
            fixed_count += 1

    if fixed_count > 0:
        try:
            with open(file_path, "w", encoding="utf-8") as f:
                json.dump(data, f, ensure_ascii=False)
            logger.info(f"SPDX JSON sanitization: fixed {fixed_count} invalid enum value(s)")
        except OSError as e:
            logger.warning(f"Failed to write sanitized SPDX file: {e}")
            return 0

    return fixed_count


def restore_spdx_document_describes(file_path: str) -> int:
    """Reconstruct documentDescribes from DESCRIBES relationships in SPDX JSON.

    Many SBOM consumers (sbomify server, Microsoft vcpkg, GitHub) expect the
    documentDescribes shorthand field. The spdx-tools library converts it to
    Relationship objects on parse and never writes it back, so we reconstruct
    it here from DESCRIBES relationships where spdxElementId is SPDXRef-DOCUMENT.

    Args:
        file_path: Path to the SPDX JSON file to patch (modified in place)

    Returns:
        Number of entries added to documentDescribes (0 if none found or on error)
    """
    try:
        with open(file_path, encoding="utf-8") as f:
            data = json.load(f)
    except (OSError, json.JSONDecodeError) as e:
        logger.warning(f"Failed to read SPDX file for documentDescribes restoration: {e}")
        return 0

    # Collect unique DESCRIBES targets, preserving first-seen order
    seen: set[str] = set()
    describes: list[str] = []
    for rel in data.get("relationships", []):
        if rel.get("spdxElementId") == "SPDXRef-DOCUMENT" and rel.get("relationshipType") == "DESCRIBES":
            related = rel.get("relatedSpdxElement")
            if related and related not in seen:
                seen.add(related)
                describes.append(related)

    if not describes:
        return 0

    # Merge with any existing documentDescribes to avoid discarding entries
    existing = data.get("documentDescribes")
    if isinstance(existing, list):
        existing_set = set(existing)
        new_entries = [d for d in describes if d not in existing_set]
        if not new_entries:
            return 0
        existing.extend(new_entries)
        added_count = len(new_entries)
    else:
        data["documentDescribes"] = describes
        added_count = len(describes)

    try:
        with open(file_path, "w", encoding="utf-8") as f:
            json.dump(data, f, ensure_ascii=False)
        logger.debug(f"Restored documentDescribes with {added_count} element(s)")
    except OSError as e:
        logger.warning(f"Failed to write SPDX file with documentDescribes: {e}")
        return 0

    return added_count


def load_spdx_document(file_path: str) -> Document:
    """Read an SPDX 2 file, remembering what the model has no field for.

    Write it back with :func:`write_spdx_document`.
    """
    document: Document = spdx_parse_file(file_path)
    with open(file_path, encoding="utf-8") as f:
        arrived = json.load(f)
    if arrived["spdxVersion"] == "SPDX-2.2":
        # The hyphen is 2.3's. 2.2 does not allow it, and is often given it.
        _respell_categories(arrived, "-", "_")
    document._carried = (arrived, _spdx_as_modelled(document))  # type: ignore[attr-defined]
    return document


def write_spdx_document(document: Document, file_path: str) -> None:
    """Write an SPDX 2 document as JSON.

    One that came from :func:`load_spdx_document` is the document that was read
    with the edits applied to it. Anything else is what the model can write.
    """
    data = _spdx_as_modelled(document)
    carried: tuple[dict[str, Any], dict[str, Any]] | None = getattr(document, "_carried", None)
    if carried:
        data = carry_over(*carried, data)
    with open(file_path, "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False, indent=2)
    sanitize_spdx_json_file(file_path)
    restore_spdx_document_describes(file_path)


def _spdx_as_modelled(document: Document) -> dict[str, Any]:
    data: dict[str, Any] = DocumentConverter().convert(  # type: ignore[no-untyped-call]
        create_document_without_duplicates(document)
    )
    if data["spdxVersion"] != "SPDX-2.2":
        _respell_categories(data, "_", "-")
    return data


def _respell_categories(data: dict[str, Any], old: str, new: str) -> None:
    """Spell PACKAGE-MANAGER and PERSISTENT-ID the way the version of the document does."""
    for package in data.get("packages", []):
        for ref in package.get("externalRefs", []):
            ref["referenceCategory"] = ref["referenceCategory"].replace(old, new)


def is_unset(value: object) -> bool:
    """Whether an SPDX field states nothing.

    NOASSERTION and NONE are what a producer writes when it has no value, and
    spdx-tools reads them into objects that are true. A compound licence
    expression cannot be tested for truth at all.
    """
    return value is None or str(value) in ("", "NOASSERTION", "NONE")


def get_spdx_json_root_package(data: dict[str, Any]) -> dict[str, Any] | None:
    """Return the package an SPDX 2 JSON document describes, or None.

    The root is what a DESCRIBES relationship from the document, or
    ``documentDescribes``, points at. Never ``packages[0]``: syft lists a lock
    file's dependencies first, so the first package is one of them, and the
    component overrides written there renamed it. With several described
    packages the first wins, as in ``get_spdx3_root_package``; dependency
    expansion appends one for every package it discovers, after the
    generator's own. A described file or a dangling reference is no root.

    Relationships are read before ``documentDescribes``, the order spdx-tools
    merges them in, so this agrees with the parsed document.
    """
    document_id = data.get("SPDXID", "SPDXRef-DOCUMENT")
    described = [
        relationship.get("relatedSpdxElement")
        for relationship in data.get("relationships") or []
        if relationship.get("spdxElementId") == document_id and relationship.get("relationshipType") == "DESCRIBES"
    ]
    if isinstance(data.get("documentDescribes"), list):
        described += data["documentDescribes"]
    packages = {package.get("SPDXID"): package for package in data.get("packages") or []}
    return next((packages[ref] for ref in described if isinstance(ref, str) and ref in packages), None)


def get_spdx_root_package(document: Document) -> Package | None:
    """``get_spdx_json_root_package`` for a parsed SPDX 2 document.

    spdx-tools turns ``documentDescribes`` into DESCRIBES relationships on
    parse, so the relationships are all there is to read.
    """
    packages = {package.spdx_id: package for package in document.packages}
    for relationship in document.relationships:
        # NOASSERTION and NONE targets are objects, and unhashable.
        target = relationship.related_spdx_element_id
        if (
            relationship.relationship_type == RelationshipType.DESCRIBES
            and relationship.spdx_element_id == document.creation_info.spdx_id
            and isinstance(target, str)
            and target in packages
        ):
            return packages[target]
    return None


def sanitize_dependency_graph(bom: Bom) -> int:
    """
    Fix orphaned dependency references by adding stub components for missing refs.

    Some SBOM generators (like CycloneDX webpack plugin) may produce SBOMs with
    dependency graph entries that reference components not included in the BOM.
    The cyclonedx-python library's validate() rejects such SBOMs. This function
    creates minimal stub components for missing references to make the tool
    resilient to malformed inputs while preserving the dependency graph structure.

    Args:
        bom: The CycloneDX BOM object to sanitize (modified in place)

    Returns:
        Number of stub components added
    """
    from cyclonedx.model import BomRef  # type: ignore[attr-defined]
    from cyclonedx.model.component import Component, ComponentType

    # Collect all refs used in dependency graph
    dependency_refs: set[str] = set()
    for dep in bom.dependencies:
        if dep.ref and dep.ref.value:
            dependency_refs.add(dep.ref.value)
        for nested_dep in dep.dependencies:
            if nested_dep.ref and nested_dep.ref.value:
                dependency_refs.add(nested_dep.ref.value)

    # Find orphaned refs (in dependencies but not in components). In order, so
    # that two runs over one input write the stubs alike.
    orphaned_refs = sorted(dependency_refs - bom_refs(bom))

    if not orphaned_refs:
        return 0

    tracker = get_transformation_tracker()
    stubs_added = 0

    for ref_value in orphaned_refs:
        # Try to parse as PURL to get component info
        name, version, namespace, purl_obj = _extract_component_info_from_purl(ref_value)

        if name:
            # Create stub component from PURL info
            stub = Component(
                type=ComponentType.LIBRARY,
                name=name,
                version=version or _UNKNOWN_VERSION,
                bom_ref=BomRef(ref_value),
            )
            if namespace:
                stub.group = namespace
            if purl_obj:
                stub.purl = purl_obj

            # Record for attestation
            tracker.record_stub_added(ref_value, name, version or _UNKNOWN_VERSION)
        else:
            # Can't parse as PURL - create minimal stub with ref as name
            stub = Component(
                type=ComponentType.LIBRARY,
                name=ref_value,
                version=_UNKNOWN_VERSION,
                bom_ref=BomRef(ref_value),
            )
            # Record for attestation
            tracker.record_stub_added(ref_value, ref_value, _UNKNOWN_VERSION)

        bom.components.add(stub)
        stubs_added += 1

    logger.info(
        f"Dependency graph sanitization: added {stubs_added} stub component(s) for orphaned references. "
        "These stubs may be enriched in the enrichment step."
    )

    return stubs_added


def bom_refs(bom: Bom) -> set[str]:
    """Every bom-ref a dependency graph can name: components and services, nested ones too."""

    def refs(items: Iterable[Any], nested: str) -> Iterator[str]:
        for item in items:
            if item.bom_ref.value:
                yield item.bom_ref.value
            yield from refs(getattr(item, nested), nested)

    tools = bom.metadata.tools
    root = [bom.metadata.component] if bom.metadata.component else []
    return {
        *refs([*root, *bom.components, *tools.components], "components"),
        *refs([*bom.services, *tools.services], "services"),
    }


def give_bom_ref(component: "Component", taken: set[str]) -> str:
    """The component's bom-ref, after naming it if it had none.

    Named after what it is, so that two runs over one input name it alike. The
    library's own answer is a random number.
    """
    if not component.bom_ref.value:
        name = str(component.purl or "@".join(filter(None, (component.name, component.version))))
        candidates = itertools.chain([name], (f"{name}#{n}" for n in itertools.count(2)))
        component.bom_ref.value = next(ref for ref in candidates if ref not in taken)
    ref = str(component.bom_ref.value)
    taken.add(ref)
    return ref


def link_root_dependencies(bom: Bom) -> int:
    """
    Link top-level components as dependencies of the root component.

    When the root component has no dependencies defined, this function links all
    top-level components (those not already nested dependencies of other components)
    as direct dependencies of the root. This fixes CycloneDX library warnings about
    incomplete dependency graphs while preserving existing hierarchical relationships.

    Args:
        bom: The CycloneDX BOM object to modify (modified in place)

    Returns:
        Number of dependencies linked to root (0 if root already has dependencies
        or no root component exists)
    """
    from cyclonedx.model import BomRef  # type: ignore[attr-defined]
    from cyclonedx.model.dependency import Dependency

    # Check if root component exists
    if not bom.metadata or not bom.metadata.component:
        logger.debug("No root component found, skipping dependency linking")
        return 0

    root_component = bom.metadata.component
    root_dep = next((dep for dep in bom.dependencies if dep.ref == root_component.bom_ref), None)

    # Check if root already has dependencies defined
    if root_dep is not None and root_dep.dependencies:
        logger.debug(
            f"Root component '{root_component.name}' already has {len(root_dep.dependencies)} dependencies, skipping"
        )
        return 0

    # Collect all refs that are nested dependencies of other components
    # These are "transitive" dependencies - not top-level
    nested_refs: set[str] = set()
    for dep in bom.dependencies:
        for nested_dep in dep.dependencies:
            if nested_dep.ref and nested_dep.ref.value:
                nested_refs.add(nested_dep.ref.value)

    # Collect all component bom-refs. The graph can only name what has one.
    taken = bom_refs(bom)
    all_component_refs = {give_bom_ref(comp, taken) for comp in list(bom.components)}

    # Top-level = all component refs - nested refs - root ref
    top_level_refs = all_component_refs - nested_refs - {root_component.bom_ref.value}

    if not top_level_refs:
        logger.debug("No top-level components to link to root")
        return 0

    if root_dep is None:
        root_dep = Dependency(ref=BomRef(give_bom_ref(root_component, taken)))
        bom.dependencies.add(root_dep)

    # Link top-level components as direct dependencies of root
    for ref_value in top_level_refs:
        root_dep.dependencies.add(Dependency(ref=BomRef(ref_value)))

    # Record for attestation
    tracker = get_transformation_tracker()
    tracker.record_root_dependencies_linked(root_component.name, len(top_level_refs))

    logger.info(f"Linked {len(top_level_refs)} top-level component(s) as dependencies of root '{root_component.name}'")

    return len(top_level_refs)


# What says something about a document as a whole, not about one of its parts.
_CYCLONEDX_ROOT = ("$schema", "bomFormat", "specVersion", "serialNumber", "version", "metadata")


def load_cyclonedx_bom(data: dict[str, Any], *, root_only: bool = False) -> Bom:
    """Deserialize a CycloneDX document, repairing first what the parser refuses.

    ``Bom.from_json`` is stricter about licence shapes than the generators
    that write them, and it fails the whole document rather than the one
    component it could not read. cdxgen puts the licence body straight into
    ``license.text``, where the schema wants an attachedText object;
    cyclonedx-python-lib calls ``.items()`` on that string, so one component's
    copyright header ends the run with ``AttributeError: 'str' object has no
    attribute 'items'`` and no indication of which component or which field.

    ``sanitize_cyclonedx_licenses`` repairs that and three sibling cases, and
    it has to run on every document before that document is parsed. Four of
    the six call sites did it by hand, each carrying its own comment about
    why. The two that did not -- hash enrichment and dependency expansion --
    were still dying on it. Pairing the repair with the parse here is what
    keeps a seventh call site from becoming the next one.

    The document stays with the BOM, for :func:`serialize_cyclonedx_bom` to write
    back what the model has no place for.

    ``data`` is repaired in place, as ``sanitize_cyclonedx_licenses`` does, and
    must not be changed afterwards.

    ``root_only`` reads the metadata and nothing below it, for a caller that
    edits the component the document describes. The BOM then has no components,
    which it still writes back as they are. Reading them is nearly all of the
    cost of loading a large document.
    """
    arrived = json.loads(json.dumps(data))
    sanitize_cyclonedx_licenses(data)
    # from_json comes from py_serializable's protocol and is untyped, so it
    # returns Any. Naming the type here rather than widening the ignore is
    # what lets callers be type-checked at all.
    read = {name: data[name] for name in _CYCLONEDX_ROOT if name in data} if root_only else data
    bom: Bom = Bom.from_json(read)  # type: ignore[attr-defined]
    bom._root_only = root_only  # type: ignore[attr-defined]
    try:
        # The repair is an edit too, one that a signature does not survive.
        original = carry_over(arrived, arrived, data)
        bom._carried = (original, _as_modelled(bom, data["specVersion"]))  # type: ignore[attr-defined]
    except (KeyError, ValueError, CycloneDxException) as e:
        # A version or a component type this cannot be written as. Serializing
        # reports it; reading does not depend on it.
        logger.debug(f"CycloneDX document cannot be written back as it is: {e}")
    return bom


def _as_modelled(bom: Bom, spec_version: str) -> dict[str, Any]:
    """What the model holds of a BOM, as JSON.

    Not through the library's outputter, which edits the BOM first: it adds an
    empty dependency entry for every component that has none, and CycloneDX reads
    an empty entry as the statement that the component depends on nothing. The
    search it does for each of them is also most of what writing a large SBOM
    used to cost.
    """
    outputter = _get_cyclonedx_outputter(spec_version)(bom)
    modelled: dict[str, Any] = json.loads(
        bom.as_json(view_=SCHEMA_VERSIONS[outputter.schema_version_enum])  # type: ignore[attr-defined]
    )
    return modelled


def _carry_over_cyclonedx(bom: Bom, spec_version: str) -> str | None:
    """A loaded BOM as the document it came from plus the edits made since.

    None if the BOM was not loaded from a document, or not of this version.

    Raises:
        ValueError: If that is so for a BOM without the components of its document
    """
    carried: tuple[dict[str, Any], dict[str, Any]] | None = getattr(bom, "_carried", None)
    if carried is None or carried[0]["specVersion"] != spec_version:
        if getattr(bom, "_root_only", False):
            raise ValueError(
                f"Only the root of this document was read, so it cannot be written as CycloneDX {spec_version}"
            )
        return None
    original, before = carried
    after = _as_modelled(bom, spec_version)
    document = carry_over(original, before, after)
    if document is not original:
        # The document changed, so this is a new one. What identifies it is
        # required by some versions and by NTIA, and an author who left it out
        # has not said anything that contradicts it.
        for name in ("serialNumber", "version"):
            document.setdefault(name, after[name])
        if "timestamp" not in document.get("metadata", {}):
            document["metadata"] = {"timestamp": after["metadata"]["timestamp"], **document.get("metadata", {})}
    return json.dumps(document)


def serialize_cyclonedx_bom(bom: Bom, spec_version: Optional[str] = None) -> str:
    """
    Serialize a CycloneDX BOM to JSON string using the appropriate version outputter.

    This function automatically selects the correct serializer based on the spec version,
    supporting multiple CycloneDX versions (1.4, 1.5, 1.6, 1.7, and future versions like 2.0).

    Args:
        bom: The CycloneDX BOM object to serialize
        spec_version: The CycloneDX spec version (e.g., "1.5", "1.6", "1.7", "2.0").
                     If None, will try to detect from BOM object. Raises ValueError if not found.

    Returns:
        JSON string representation of the BOM

    Raises:
        ValueError: If spec_version is unsupported or cannot be determined

    Examples:
        >>> bom = load_cyclonedx_bom(data)
        >>> # Serialize as CycloneDX 1.6
        >>> json_str = serialize_cyclonedx_bom(bom, "1.6")
        >>>
        >>> # Auto-detect version from BOM
        >>> json_str = serialize_cyclonedx_bom(bom)
    """
    # Detect version if not provided
    if spec_version is None:
        # Try to get from BOM metadata if available
        if hasattr(bom, "spec_version") and bom.spec_version:
            spec_version = str(bom.spec_version)
        else:
            # Fail fast - do not default to a version
            raise ValueError(
                "spec_version is required for serialization. CycloneDX SBOM must have a valid specVersion field."
            )

    # Get the appropriate outputter class
    outputter_class = _get_cyclonedx_outputter(spec_version)

    logger.debug(f"Serializing CycloneDX BOM using version {spec_version}")

    if (carried := _carry_over_cyclonedx(bom, spec_version)) is not None:
        root = bom.metadata.component
        if root and bom.components and not any(d.ref == root.bom_ref and d.dependencies for d in bom.dependencies):
            _warn_incomplete_dependency_graph(root.name)
        return _fix_purl_encoding_bugs_in_json(carried)

    # Capture CycloneDX library warnings and re-emit with cleaner formatting
    # The library emits UserWarnings for incomplete dependency graphs which can be confusing
    with warnings.catch_warnings(record=True) as caught_warnings:
        warnings.simplefilter("always", UserWarning)
        outputter = outputter_class(bom)
        result = outputter.output_as_string()

    # Process captured warnings and re-emit with user-friendly messages
    for w in caught_warnings:
        warning_msg = str(w.message)
        if "has no defined dependencies" in warning_msg:
            # Re-emit the CycloneDX dependency graph warning with cleaner message
            _warn_incomplete_dependency_graph(bom.metadata.component.name if bom.metadata.component else "unknown")
        else:
            # Re-emit other warnings as-is using our logger
            logger.warning(f"CycloneDX serialization warning: {warning_msg}")

    # Post-process JSON to fix PURL encoding bugs (double %40%40 or double @@)
    # Note: We preserve the canonical %40 encoding per PURL spec
    result = _fix_purl_encoding_bugs_in_json(result)

    return result


def _warn_incomplete_dependency_graph(root_name: str) -> None:
    logger.warning(
        f"SBOM dependency graph is incomplete: root component '{root_name}' has no dependencies defined. "
        f"This is common when the SBOM generator doesn't track dependency relationships."
    )


def _fix_purl_encoding_bugs_in_json(json_str: str) -> str:
    """
    Fix PURL encoding bugs in a serialized JSON string.

    This function fixes common encoding bugs in PURLs:
    - Double-encoded @ symbols: %40%40 → %40
    - Double @@ symbols: @@ → @

    Note: This preserves the canonical %40 encoding for @ in namespaces,
    which is correct per the PURL spec.

    Args:
        json_str: Serialized JSON string

    Returns:
        JSON string with fixed PURLs
    """
    # Fix double-encoded %40 sequences in PURLs
    result = _DOUBLE_ENCODED_AT_PATTERN.sub("%40", json_str)

    # Fix double @@ in PURLs (e.g., before version separator)
    # This regex targets @@ within PURL strings to avoid affecting other JSON content
    def fix_double_at(match: re.Match[str]) -> str:
        purl = match.group(0)
        return _DOUBLE_AT_PATTERN.sub("@", purl)

    # Use a more specific pattern to match valid PURLs and avoid unintended replacements
    result = re.sub(r'"pkg:[a-z0-9+.-]+[:/][^"]*"', fix_double_at, result)

    return result


def _add_compositions_if_missing(json_str: str) -> str:
    """Add CycloneDX compositions with completeness indicator if missing.

    BSI TR-03183-2 §5.2.2 requires dependencies with a completeness indicator.
    The CycloneDX library (v10.x) doesn't support compositions yet, so we
    inject it as JSON post-processing. Sets aggregate to "incomplete" (safe
    default — lockfile-based SBOMs may not capture all transitive deps).
    """
    import json as _json

    try:
        data = _json.loads(json_str)
    except _json.JSONDecodeError:
        return json_str

    if not isinstance(data, dict):
        return json_str

    if data.get("compositions") or "signature" in data:
        return json_str  # already has compositions, or is signed the way it is

    # Only add for CycloneDX 1.5+ (compositions introduced in 1.3,
    # but widely supported from 1.5+)
    spec_version = data.get("specVersion", "")
    if spec_version:
        try:
            major, minor = (int(x) for x in spec_version.split(".")[:2])
            if (major, minor) < (1, 5):
                return json_str
        except (ValueError, TypeError):
            pass  # unparseable version — proceed anyway

    # Add a top-level composition indicating dependency completeness.
    metadata = data.get("metadata") or {}
    main_component = metadata.get("component") or {}
    main_ref = main_component.get("bom-ref") if isinstance(main_component, dict) else None

    composition: dict[str, Any] = {"aggregate": "incomplete"}
    if main_ref:
        composition["assemblies"] = [main_ref]

    data["compositions"] = [composition]

    return _json.dumps(data, indent=2, ensure_ascii=False)


# ============================================================================
# SPDX Version Management
# ============================================================================

# SPDX versions supported (2.x via spdx-tools library, 3.0.x via the custom
# parser/writer in spdx3.py). Wider than _generation.protocol.SPDX_VERSIONS,
# which is what a generator can emit from a lock file: nothing generates an
# SPDX 3 document, but one supplied through SBOM_FILE is read, validated and
# written back at the version it declares.
SUPPORTED_SPDX_VERSIONS = ["2.2", "2.3", "3.0.0", "3.0.1"]

# Default SPDX version
DEFAULT_SPDX_VERSION = "2.3"


def detect_spdx_version(document: Document) -> str:
    """
    Detect SPDX version from a document.

    Args:
        document: SPDX document object

    Returns:
        Version string (e.g., "2.3", "3.0")

    Examples:
        >>> document = spdx_parse_file("sbom.spdx.json")
        >>> version = detect_spdx_version(document)
        >>> print(version)  # "2.3"
    """
    if hasattr(document, "creation_info") and hasattr(document.creation_info, "spdx_version"):
        version_str = document.creation_info.spdx_version
        # Extract version number from "SPDX-2.3" format
        if version_str and version_str.startswith("SPDX-"):
            return str(version_str.replace("SPDX-", ""))

    logger.debug(f"Could not detect SPDX version, defaulting to {DEFAULT_SPDX_VERSION}")
    return DEFAULT_SPDX_VERSION


def validate_spdx_version(version: str) -> bool:
    """
    Check if SPDX version is supported.

    Supported means this package can read and write it, which is wider than
    what it can generate. Nothing generates an SPDX 3 document.

    Args:
        version: SPDX version string (e.g., "2.3", "3.0.1")

    Returns:
        True if supported, False otherwise

    Examples:
        >>> validate_spdx_version("2.3")
        True
        >>> validate_spdx_version("3.0.0")
        True
        >>> validate_spdx_version("3.0")
        False  # The 3.0 line has two releases; name the one you mean
    """
    return version in SUPPORTED_SPDX_VERSIONS


def get_supported_cyclonedx_versions() -> list[str]:
    """
    Get list of supported CycloneDX versions.

    Returns:
        List of version strings (e.g., ["1.4", "1.5", "1.6"])
    """
    return sorted(_CYCLONEDX_OUTPUTTERS.keys())


def get_supported_spdx_versions() -> list[str]:
    """
    Get list of supported SPDX versions.

    Returns:
        List of version strings (e.g., ["2.2", "2.3"])
    """
    return SUPPORTED_SPDX_VERSIONS.copy()


# ============================================================================
# License Sanitization
# ============================================================================


def _is_compound_expression(license_str: str) -> bool:
    """Check if a license string is an SPDX expression (not a bare license ID).

    Uses the license-expression library's parsed AST. Returns True for any
    expression that is not a single license identifier — including OR, AND,
    and WITH clauses. CycloneDX license.id only accepts bare SPDX IDs;
    anything else belongs in the expression field.

    Unparseable strings return False — they'll be caught by
    _is_valid_spdx_license_id and moved to license.name.
    """
    if not license_str or len(license_str) > 1024:
        return False

    # Cheap pre-check: skip parser for simple IDs without operators
    if " OR " not in license_str and " AND " not in license_str and " WITH " not in license_str:
        return False

    from license_expression import AND, OR, LicenseWithExceptionSymbol

    try:
        parsed = _spdx_licensing_singleton().parse(license_str, validate=False)
        return isinstance(parsed, (OR, AND, LicenseWithExceptionSymbol))
    except ExpressionError:
        return False


@functools.lru_cache(maxsize=1)
def _spdx_license_ids() -> tuple[frozenset[str], dict[str, str]]:
    """The official SPDX license IDs valid in CycloneDX ``license.id``.

    Sourced from ``cyclonedx.schema._res.SPDX_JSON`` -- the *same* file
    ``validation._get_schema_registry`` registers to resolve the
    ``spdx.schema.json`` ``$ref``. Reading the one list means the sanitizer
    and the validator cannot disagree about what is acceptable.

    Returns ``(ids, by_casefolded)``; the second maps a casefolded id to its
    canonical spelling so ``apache-2.0`` can be corrected rather than
    demoted. ``casefold`` rather than ``lower`` because the lookup side takes
    arbitrary strings out of an SBOM, and the two agree on the ASCII the SPDX
    list is made of while casefold also handles what a generator might hand us
    from a non-ASCII locale.
    """
    try:
        from cyclonedx.schema._res import SPDX_JSON

        with open(SPDX_JSON, encoding="utf-8") as handle:
            enum = json.load(handle).get("enum") or []
    except Exception:  # noqa: BLE001 - fall back rather than fail the run
        logger.debug("Could not load the SPDX id enum; falling back to expression parsing", exc_info=True)
        return frozenset(), {}
    ids = frozenset(str(entry) for entry in enum if isinstance(entry, str))
    return ids, {value.casefold(): value for value in ids}


def _canonical_spdx_license_id(license_id: str) -> str | None:
    """Return the canonical SPDX spelling of ``license_id``, or None.

    None means "not on the SPDX license list", i.e. not usable as CycloneDX
    ``license.id`` -- the caller moves it to ``license.name``.
    """
    if not license_id:
        return None
    ids, by_casefolded = _spdx_license_ids()
    if not ids:
        # Enum unavailable: keep the previous (permissive) behaviour rather
        # than demoting every license on this SBOM to a bare name.
        from ._enrichment.license_utils import validate_spdx_expression

        return license_id if validate_spdx_expression(license_id) else None
    if license_id in ids:
        return license_id
    return by_casefolded.get(license_id.casefold())


def _is_valid_spdx_license_id(license_id: str) -> bool:
    """
    Check whether a string is usable as CycloneDX ``license.id``.

    Membership of the official SPDX license list -- NOT "does
    license-expression recognise it". That library carries ScanCode's
    superset: 2447 keys against the SPDX list's 811. The 1636 extras parse
    happily and then fail schema validation, which is how a real run died on
    ``{'license': {'id': 'Libselinux-1.0'}}`` -- the sanitizer that exists
    precisely to move bad ids to ``license.name`` was told the id was fine.

    ``LicenseRef-*`` is deliberately excluded too: valid inside an SPDX
    *expression*, but never a member of the id enum, so it belongs in
    ``license.name`` or ``expression``.
    """
    return _canonical_spdx_license_id(license_id) is not None


def _list_instead_of_expression(choice: dict[str, Any]) -> None:
    """Turn a CycloneDX licence expression into a listed licence of that id or else of that name."""
    expression = choice.pop("expression")
    spdx_id = _canonical_spdx_license_id(expression)
    choice["license"] = {
        **({"id": spdx_id} if spdx_id else {"name": expression}),
        **{key: choice.pop(key) for key in ("bom-ref", "acknowledgement", "licensing", "properties") if key in choice},
    }


def sanitize_cyclonedx_licenses(data: dict[str, Any]) -> int:
    """
    Sanitize CycloneDX license data by fixing invalid license IDs and expressions.

    This handles four cases:
    1. Compound expressions in license.id (OR/AND): moved to expression field
    2. Invalid license.id values: moved to license.name field
    3. Invalid expression values: invalid IDs replaced with LicenseRef-* format, or the
       whole of it moved to license.name if there is no SPDX license in it
    4. license.text given as a bare string: wrapped in an attachedText object

    Some SBOM generators incorrectly put compound SPDX expressions or
    non-SPDX license strings in the license.id field, which causes
    schema validation failures.

    Components and services are walked recursively, so sub-components nested
    under a container image or application component are covered too.

    Args:
        data: CycloneDX SBOM data as a dict (modified in place)

    Returns:
        Number of licenses that were sanitized
    """
    sanitized_count = 0
    tracker = get_transformation_tracker()
    defined = license_refs_used_in(data)

    def _separate_mixed_license_types(license_choices: list[Any], component: str | None = None) -> int:
        """List every expression by id or name where it stands next to a listed licence.

        Before 1.7 a component states either a list of licences or one
        expression. Joining them into one expression would need an operator the
        document does not give, and leaves no room for their texts and URLs.
        """
        if data.get("specVersion") == "1.7":
            return 0
        expressions = [c for c in license_choices if isinstance(c, dict) and "expression" in c]
        if not expressions or len(license_choices) == 1:
            return 0
        for choice in expressions:
            expression = choice["expression"]
            _list_instead_of_expression(choice)
            [listed_by] = choice["license"].keys() & {"id", "name"}
            logger.debug("Listing license expression by %s for %s: %r", listed_by, component or "unknown", expression)
            tracker.record_license_sanitized(expression, f"{listed_by}:{expression}", component=component)
        return len(expressions)

    def _sanitize_license_choices(
        license_choices: list[Any], owner: dict[str, Any], component: str | None = None
    ) -> int:
        """Process a list of licenseChoice objects."""
        count = 0
        for choice in license_choices:
            if not isinstance(choice, dict):
                continue

            # Handle license.id field
            license_obj = choice.get("license")
            if isinstance(license_obj, dict):
                # license.text is an attachedText object, but some generators
                # (cdxgen among them) emit the licence body as a bare string.
                # cyclonedx-python-lib calls .items() on it while deserializing,
                # so a str aborts the whole run rather than one component.
                license_text = license_obj.get("text")
                if isinstance(license_text, str):
                    logger.debug("Wrapping bare license.text string in an attachedText object")
                    license_obj["text"] = {"content": license_text}
                    count += 1

                license_id = license_obj.get("id")
                if license_id:
                    # Compound expressions (containing OR/AND) belong in expression, not id
                    if license_obj.keys() - {"id", "bom-ref", "acknowledgement"} and _is_compound_expression(
                        license_id
                    ):
                        # An expression has no room for the text and the URL
                        license_obj["name"] = license_obj.pop("id")
                        tracker.record_license_sanitized(license_id, f"name:{license_id}", component=component)
                        count += 1
                    elif _is_compound_expression(license_id):
                        # Remove the license wrapper — expression is a peer of license, not nested
                        existing_expr = choice.get("expression")
                        choice.pop("license", None)
                        if not existing_expr:
                            choice["expression"] = license_id
                            choice.update({key: value for key, value in license_obj.items() if key != "id"})
                            logger.debug("Moving compound expression from license.id to expression: %r", license_id)
                            tracker.record_license_sanitized(
                                license_id, f"expression:{license_id}", component=component
                            )
                        else:
                            logger.warning(
                                "Both license.id=%r (compound) and expression=%r present "
                                "in same licenseChoice — discarding license.id",
                                license_id,
                                existing_expr,
                            )
                        count += 1
                        # Fall through to expression sanitization below
                    else:
                        canonical = _canonical_spdx_license_id(license_id)
                        if canonical is None:
                            # Not on the SPDX list — CycloneDX only accepts
                            # enum members in license.id, so preserve the value
                            # as a free-text name instead of losing it.
                            logger.debug(f"Sanitizing invalid license ID: {license_id} -> name")
                            del license_obj["id"]
                            license_obj["name"] = license_id
                            tracker.record_license_sanitized(license_id, f"name:{license_id}", component=component)
                            count += 1
                        elif canonical != license_id:
                            # Right license, wrong casing (eg "apache-2.0").
                            # The enum is case-sensitive, so correct it rather
                            # than demoting a perfectly good SPDX id to a name.
                            logger.debug(f"Correcting license ID casing: {license_id} -> {canonical}")
                            license_obj["id"] = canonical
                            tracker.record_license_sanitized(license_id, canonical, component=component)
                            count += 1

            # Handle expression field
            expression = choice.get("expression")
            if expression and isinstance(expression, str):
                sanitized_expr = sanitize_license_expression(expression, defined)
                if sanitized_expr != expression:
                    details = [d for d in choice.get("expressionDetails") or [] if isinstance(d, dict)]
                    if sanitized_expr in defined and not details:
                        # Nothing in it is an SPDX licence, so it is the name of one
                        # licence, and a listed licence has room for a name.
                        _list_instead_of_expression(choice)
                        sanitized_expr = f"name:{expression}"
                    else:
                        choice["expression"] = sanitized_expr
                        refs = license_refs_in(sanitized_expr, defined)
                        for detail in details:
                            identifier = str(detail.get("licenseIdentifier"))
                            ref = sanitize_license_expression(identifier, dict(defined))
                            if ref in refs:
                                detail["licenseIdentifier"] = ref
                                if detail.get("text"):
                                    # The text is here, so what is left to say is the name.
                                    refs[ref] = ExtractedLicensingInfo(ref, license_name=identifier)
                        owner.setdefault("properties", []).extend(
                            {"name": name, "value": value} for name, value in license_ref_properties(refs).items()
                        )
                    logger.debug(f"Sanitizing invalid license expression: {expression} -> {sanitized_expr}")
                    tracker.record_license_sanitized(expression, sanitized_expr, component=component)
                    count += 1

        return count

    def _walk(entries: Any, nest_key: str) -> Iterator[dict[str, Any]]:
        """Yield each entry and its descendants.

        Components and services nest arbitrarily deep — a container image SBOM
        typically hangs every package off the image component — and a licence
        the schema rejects is just as fatal at depth as at the top level.
        """
        if not isinstance(entries, list):
            return
        for entry in entries:
            if not isinstance(entry, dict):
                continue
            yield entry
            yield from _walk(entry.get(nest_key), nest_key)

    def _sanitize_entry(entry: dict[str, Any], fallback_name: str | None = None) -> int:
        name = entry.get("name") or fallback_name
        count = 0
        # `licenses` is the component's own statement; `evidence.licenses` is
        # what a scanner concluded from the files. Both are licenceChoice
        # arrays, both reach the same schema enum and the same deserializer,
        # and cdxgen -- the generator that produced the bare license.text --
        # populates the evidence one.
        for holder in (entry, entry.get("evidence")):
            if not isinstance(holder, dict):
                continue
            licenses = holder.get("licenses")
            if not isinstance(licenses, list):
                continue
            # Before the names in an expression are replaced, and again for the
            # ids that turn out to be one
            count += _separate_mixed_license_types(licenses, component=name)
            count += _sanitize_license_choices(licenses, entry, component=name)
            count += _separate_mixed_license_types(licenses, component=name)
        return count

    # Process metadata licenses, and those of the root component it describes
    metadata = data.get("metadata", {})
    if isinstance(metadata, dict):
        sanitized_count += _sanitize_entry(metadata, fallback_name="metadata")
        root_component = metadata.get("component")
        if isinstance(root_component, dict):
            sanitized_count += _sanitize_entry(root_component)
            for nested in _walk(root_component.get("components"), "components"):
                sanitized_count += _sanitize_entry(nested)

    # Process component licenses, including nested sub-components
    for component in _walk(data.get("components"), "components"):
        sanitized_count += _sanitize_entry(component)

    # Process service licenses (if present), including nested sub-services
    for service in _walk(data.get("services"), "services"):
        sanitized_count += _sanitize_entry(service)

    if sanitized_count > 0:
        logger.info(f"Sanitized {sanitized_count} license issue(s) (invalid IDs and/or compound expressions)")

    return sanitized_count


# "LicenseRef-" prefix (11 chars) + max 65 chars for the identifier
_MAX_LICENSE_REF_LENGTH = 76

#: What each LicenseRef of a document stands for.
LicenseRefs = dict[str, ExtractedLicensingInfo]

#: The text of a LicenseRef when all we got is the reference. SPDX requires one.
NO_LICENSE_TEXT = "License text not provided"

#: What stands for something the SPDX lists do not have, here or in another document.
_REFERENCE = re.compile(r"(?:DocumentRef-[a-zA-Z0-9.-]+:)?(?:LicenseRef|AdditionRef)-")


def _to_license_ref(name: str, defined: LicenseRefs) -> str:
    """The LicenseRef for a licence that has no SPDX id, and what it stands for.

    Args:
        name: what the document calls the licence. It is all there is to know
            about it, so it is the text of the reference as well.
        defined: the references of the document so far. Gets this one, which
            is never one that already stands for another licence.
    """
    readable = re.sub(r"[^a-zA-Z0-9.]+", "-", name.replace("+", "-plus")).strip("-")
    ref = f"LicenseRef-{readable or 'unknown'}"
    if len(ref) > _MAX_LICENSE_REF_LENGTH or (ref in defined and defined[ref].extracted_text != name):
        digest = hashlib.sha256(name.encode()).hexdigest()[:16]
        ref = f"{ref[: _MAX_LICENSE_REF_LENGTH - 17].rstrip('-.')}-{digest}"
    defined.setdefault(ref, ExtractedLicensingInfo(license_id=ref, extracted_text=name, license_name=name))
    return ref


def license_refs_used_in(data: dict[str, Any]) -> LicenseRefs:
    """Every LicenseRef in *data*, so that none of them is given another meaning.

    One that *data* does not explain has no text here either.
    """
    refs = {ref: ExtractedLicensingInfo(ref) for ref in re.findall(r"LicenseRef-[a-zA-Z0-9.-]+", json.dumps(data))}
    for info in data.get("hasExtractedLicensingInfos") or []:
        if isinstance(info, dict) and info.get("licenseId") in refs:
            refs[info["licenseId"]].extracted_text = info.get("extractedText")
    return refs


def license_refs(infos: Iterable[ExtractedLicensingInfo]) -> LicenseRefs:
    """*infos* by the reference each of them explains."""
    return {info.license_id: info for info in infos if info.license_id}


def license_refs_of(document: Document) -> LicenseRefs:
    """Every LicenseRef in an SPDX 2 document, those it does not explain included."""
    arrived, _ = getattr(document, "_carried", ({}, None))
    return license_refs_used_in(arrived) | license_refs(document.extracted_licensing_info)


def license_refs_in(expression: str, defined: LicenseRefs) -> LicenseRefs:
    """The references *expression* makes, as far as *defined* says what they stand for."""
    refs = re.findall(r"LicenseRef-[a-zA-Z0-9.-]+", expression)
    return {ref: defined[ref] for ref in refs if ref in defined and defined[ref].extracted_text is not None}


def license_ref_properties(refs: LicenseRefs) -> dict[str, str]:
    """What *refs* stand for, as the names and values of CycloneDX properties.

    SPDX has a table for this. CycloneDX has a place for the text of a licence
    it lists, and none for one that an expression refers to.
    """
    # ponytail: 1.7 has expressionDetails for it. Use that once it is the oldest version written.
    properties = {}
    for ref, info in refs.items():
        if info.extracted_text is not None:
            properties[f"sbomify:license:{ref}:text"] = info.extracted_text
        if isinstance(info.license_name, str) and info.license_name != info.extracted_text:
            properties[f"sbomify:license:{ref}:name"] = info.license_name
        if info.cross_references:
            properties[f"sbomify:license:{ref}:url"] = info.cross_references[0]
    return properties


def sanitize_license_expression(expression: str, defined: LicenseRefs) -> str:
    """*expression* with a LicenseRef for every licence that is not an SPDX one.

    Uses the license-expression library to parse the expression tree, identify
    unknown license symbols, and substitute them with LicenseRef-* equivalents
    using the library's own subs() method (no regex needed), so the operators
    between them stay what they are.

    Args:
        expression: The license expression to sanitize
        defined: The references of the document so far. Gets the new ones, and
            whoever writes the expression writes what they stand for.
    """
    from license_expression import ExpressionError, LicenseWithExceptionSymbol

    if not expression or expression in ("NOASSERTION", "NONE"):
        return expression

    spdx_licensing = _spdx_licensing_singleton()

    try:
        parsed = spdx_licensing.parse(expression, validate=False)
        unknown = {
            key
            for key in map(str, spdx_licensing.unknown_license_keys(parsed))
            # "+" is the operator for "or later". It is written without a space.
            if not (_REFERENCE.match(key) or (key.endswith("+") and _canonical_spdx_license_id(key[:-1])))
        }
        if not unknown:
            return expression

        subs_map = {}
        for sym in parsed.symbols:
            # LicenseWithExceptionSymbol (e.g. "MIT WITH Exception") has no .key;
            # check its license_symbol and exception_symbol sub-keys instead.
            if isinstance(sym, LicenseWithExceptionSymbol):
                lic_key = sym.license_symbol.key
                exc_key = sym.exception_symbol.key
                if exc_key in unknown:
                    # There is no reference for an exception, only for a licence.
                    replacement = _to_license_ref(f"{lic_key} WITH {exc_key}", defined)
                elif lic_key in unknown:
                    replacement = f"{_to_license_ref(lic_key, defined)} WITH {exc_key}"
                else:
                    continue
            elif sym.key in unknown:
                replacement = _to_license_ref(sym.key, defined)
            else:
                continue
            logger.debug(f"Converting invalid SPDX license '{sym}' to '{replacement}'")
            subs_map[sym] = spdx_licensing.parse(replacement, validate=False)

        return str(parsed.subs(subs_map).render())

    except ExpressionError as e:
        # Expression couldn't be parsed at all - convert entire thing to LicenseRef
        logger.debug(f"Could not parse license expression '{expression}': {e}")
        return _to_license_ref(expression, defined)


def sanitize_spdx_licenses(data: dict[str, Any]) -> int:
    """
    Sanitize SPDX license data by converting invalid license IDs to LicenseRef format.

    Some SBOM generators (like Trivy) output non-SPDX license strings in license fields.
    This function converts invalid licenses to LicenseRef-* format which is valid in SPDX,
    and writes down what every one of those stands for.

    Args:
        data: SPDX SBOM data as a dict (modified in place)

    Returns:
        Number of licenses that were sanitized
    """
    sanitized_count = 0
    tracker = get_transformation_tracker()
    theirs = license_refs_used_in(data)
    defined = dict(theirs)

    def _sanitize_license_field(obj: dict[str, Any], field: str, component: str | None = None) -> int:
        """Sanitize a single license field."""
        value = obj.get(field)
        if not value or not isinstance(value, str):
            return 0

        sanitized = sanitize_license_expression(value, defined)
        if sanitized != value:
            logger.debug(f"Sanitizing invalid SPDX license: {value} -> {sanitized}")
            obj[field] = sanitized
            tracker.record_license_sanitized(value, sanitized, component=component)
            return 1
        return 0

    def _sanitize_license_list(obj: dict[str, Any], field: str, component: str | None = None) -> int:
        """Sanitize a list of license strings."""
        values = obj.get(field)
        if not values or not isinstance(values, list):
            return 0

        count = 0
        for i, value in enumerate(values):
            if not isinstance(value, str):
                continue
            sanitized = sanitize_license_expression(value, defined)
            if sanitized != value:
                logger.debug(f"Sanitizing invalid SPDX license: {value} -> {sanitized}")
                values[i] = sanitized
                tracker.record_license_sanitized(value, sanitized, component=component)
                count += 1
        return count

    # An SPDX 3 document has none of the keys below: it states a licence as a
    # Relationship to a simplelicensing_LicenseExpression element in @graph.
    # Walked the 2.x way it reports zero repairs having looked at nothing,
    # which reads as "nothing to fix" on every call site.
    # A single node object rather than an array: JSON-LD allows it, the SPDX 3
    # schemas pin @graph to an array, so a document shaped that way fails
    # validation whatever happens here. Read anyway, because iterating a dict
    # walks its keys and reports "nothing to fix" about a document nobody
    # looked at.
    graph = data.get("@graph", [])
    if isinstance(graph, dict):
        graph = [graph]
    repaired: list[dict[str, Any]] = []
    for element in graph:
        if not isinstance(element, dict):
            continue
        # JSON-LD states the type as `type` under the SPDX 3 context and as
        # `@type` expanded. spdx3.py reads both, and the component id below
        # already reads both spellings of the id; reading one spelling of the
        # type here skips a conforming document and reports nothing to fix.
        if (element.get("type") or element.get("@type")) != "simplelicensing_LicenseExpression":
            continue
        changed = _sanitize_license_field(
            element,
            "simplelicensing_licenseExpression",
            component=element.get("spdxId") or element.get("@id"),
        )
        if changed and isinstance(data["@graph"], list):
            repaired.append(element)
        sanitized_count += changed
    define_spdx3_license_refs(graph, repaired, {ref: info for ref, info in defined.items() if ref not in theirs})

    # Process packages
    for package in data.get("packages", []):
        pkg_name = package.get("name")
        sanitized_count += _sanitize_license_field(package, "licenseConcluded", component=pkg_name)
        sanitized_count += _sanitize_license_field(package, "licenseDeclared", component=pkg_name)
        sanitized_count += _sanitize_license_list(package, "licenseInfoFromFiles", component=pkg_name)

    # Process files
    for file in data.get("files", []):
        file_name = file.get("fileName") or file.get("SPDXID")
        sanitized_count += _sanitize_license_field(file, "licenseConcluded", component=file_name)
        sanitized_count += _sanitize_license_list(file, "licenseInfoInFiles", component=file_name)

    # Process snippets
    for snippet in data.get("snippets", []):
        snippet_name = snippet.get("name") or snippet.get("SPDXID")
        sanitized_count += _sanitize_license_field(snippet, "licenseConcluded", component=snippet_name)
        sanitized_count += _sanitize_license_list(snippet, "licenseInfoInSnippets", component=snippet_name)

    if "@graph" not in data and (ours := [info for ref, info in defined.items() if ref not in theirs]):
        data["hasExtractedLicensingInfos"] = [
            *(data.get("hasExtractedLicensingInfos") or []),
            *(
                {"licenseId": info.license_id, "extractedText": info.extracted_text, "name": info.license_name}
                for info in ours
            ),
        ]

    if sanitized_count > 0:
        logger.info(f"Sanitized {sanitized_count} invalid SPDX license(s) to LicenseRef format")

    return sanitized_count
