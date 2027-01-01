"""SBOM validation using JSON schemas.

This module provides validation for generated and processed SBOMs against their
respective JSON schemas (CycloneDX and SPDX).

Usage:
    from sbomify_action.validation import validate_sbom_file, validate_sbom_file_auto

    # Validate with known format and version
    result = validate_sbom_file("sbom.json", "cyclonedx", "1.6")
    if result.valid is None:
        print(f"Validation skipped: {result.error_message}")
    elif not result.valid:
        print(f"Validation failed: {result.error_message}")

    # Auto-detect format and version
    result = validate_sbom_file_auto("sbom.json")
"""

import json
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal

import jsonschema
from referencing import Registry, Resource
from referencing.jsonschema import DRAFT7

from sbomify_action import format_display_name
from sbomify_action.logging_config import logger

# SBOM format type - matches _generation.protocol.SBOMFormat
SBOMFormat = Literal["cyclonedx", "spdx"]

# Path to schemas within the package directory
PACKAGE_DIR = Path(__file__).parent
CDX_SCHEMA_DIR = PACKAGE_DIR / "schemas" / "cyclonedx"
SPDX_SCHEMA_DIR = PACKAGE_DIR / "schemas" / "spdx"

# Schema file mappings
CDX_SCHEMAS = {
    "1.3": CDX_SCHEMA_DIR / "cdx-1.3.schema.json",
    "1.4": CDX_SCHEMA_DIR / "cdx-1.4.schema.json",
    "1.5": CDX_SCHEMA_DIR / "cdx-1.5.schema.json",
    "1.6": CDX_SCHEMA_DIR / "cdx-1.6.schema.json",
    "1.7": CDX_SCHEMA_DIR / "cdx-1.7.schema.json",
}

SPDX_SCHEMAS = {
    "2.2": SPDX_SCHEMA_DIR / "spdx-2.2.schema.json",
    "2.3": SPDX_SCHEMA_DIR / "spdx-2.3.schema.json",
    # 3.0 and 3.0.1 are separate documents, not a version label on one. 3.0.1
    # added IndividualElement, and renamed SpdxDocument.imports to import,
    # Build.build_parameters to build_parameter, and File.software_contentType
    # to contentType. Renames are what make the two schemas disagree rather
    # than merely differ: a File carrying software_contentType is valid under
    # 3.0.0 and refused by 3.0.1, and one carrying contentType is refused by
    # 3.0.0. tests/test_validation.py asserts all four cells. Both files are
    # the official shacl2code output from spdx.org/schema/<version>/.
    "3.0.0": SPDX_SCHEMA_DIR / "spdx-3.0.0.schema.json",
    "3.0.1": SPDX_SCHEMA_DIR / "spdx-3.0.1.schema.json",
    # A document that names the 3.0 line and no patch number is held to that
    # line's first release. extract_spdx3_version reads the document's own
    # specVersion before its @context, so this is reached only by a document
    # that states no specVersion, which CreationInfo_props requires and which
    # is therefore already invalid.
    "3.0": SPDX_SCHEMA_DIR / "spdx-3.0.0.schema.json",
}

#: What a caller sending an SPDX 3 version we do not accept is told. Worded to
#: match the backend's own rejection in sbomify/apps/sboms/schemas.py, so a
#: user who hits both hears one answer rather than two.
SPDX3_UNSUPPORTED_MESSAGE = (
    "SPDX {version} is not supported. sbomify accepts SPDX {supported}; "
    "send 3.0.1 to also satisfy the BSI TR-03183-2 floor."
)


def _supported_spdx_versions() -> str:
    """The versions this message may honestly claim, from what is bundled.

    The backend's wording says "3.0.x", which is true there: its schema takes a
    semver pattern, so a later 3.0 patch validates. Here a schema is chosen by
    exact key, so 3.0.2 is refused, and repeating "3.0.x" meant refusing a
    3.0.x while claiming to accept it. Derived rather than written out, so
    bundling a version updates the sentence with it.

    The "3.0" alias key is left out: it exists so an unversioned-context
    document reaches a schema at all, and is not a version anyone can send.
    """
    return ", ".join(v for v in SPDX_SCHEMAS if v != "3.0")


# Cache for loaded schemas
_schema_cache: dict[str, dict[str, Any]] = {}

# Cache for the schema registry (built lazily)
_registry_cache: Registry | None = None


def _get_schema_registry() -> Registry:
    """
    Get or create a schema registry with bundled schemas.

    This registry includes every schema the CycloneDX schemas refer to: the SPDX
    license enumeration, the JSON signature format and, since 1.7, the
    cryptographic algorithm families. cyclonedx-python-lib ships all three.
    The registry prevents jsonschema from trying to fetch remote schemas, and a
    reference it does not hold raises instead of reporting a result.

    Returns:
        A Registry with pre-registered schemas for local resolution
    """
    global _registry_cache
    if _registry_cache is not None:
        return _registry_cache

    # Import here to avoid circular imports and make the dependency explicit
    from cyclonedx.schema._res import CRYPTOGRAPHY_DEFS, JSF, SPDX_JSON

    registry: Registry = Registry()
    for schema_file in (SPDX_JSON, JSF, CRYPTOGRAPHY_DEFS):
        with open(schema_file, encoding="utf-8") as f:
            schema = json.load(f)
        if schema_file == JSF:
            # An algorithm is one of a list of names or, failing that, a URI, and
            # only "format" tells the two apart. jsonschema does not check formats
            # unless asked to, so every listed name matched both and "oneOf"
            # refused it. A URI is what starts with a scheme.
            _names, uri = schema["definitions"]["signer"]["properties"]["algorithm"]["oneOf"]
            uri["pattern"] = r"^[A-Za-z][A-Za-z0-9+.\-]*:"
        # Registered under its own $id, for example
        # "http://cyclonedx.org/schema/spdx.schema.json", which is what the
        # relative $ref in the CycloneDX schemas resolves to.
        registry = registry.with_resource(
            uri=schema["$id"],
            resource=Resource.from_contents(schema, default_specification=DRAFT7),
        )
    _registry_cache = registry

    return _registry_cache


@dataclass
class ValidationResult:
    """Result of SBOM validation.

    The `valid` field has three states:
    - True: Validation passed
    - False: Validation failed
    - None: Validation was skipped (e.g., no schema available)
    """

    valid: bool | None
    sbom_format: SBOMFormat
    spec_version: str
    error_message: str | None = None
    error_path: str | None = None

    @classmethod
    def success(cls, sbom_format: SBOMFormat, spec_version: str) -> "ValidationResult":
        """Create a successful validation result."""
        return cls(valid=True, sbom_format=sbom_format, spec_version=spec_version)

    @classmethod
    def failure(
        cls,
        sbom_format: SBOMFormat,
        spec_version: str,
        error_message: str,
        error_path: str | None = None,
    ) -> "ValidationResult":
        """Create a failed validation result."""
        return cls(
            valid=False,
            sbom_format=sbom_format,
            spec_version=spec_version,
            error_message=error_message,
            error_path=error_path,
        )

    @classmethod
    def skipped(cls, sbom_format: SBOMFormat, spec_version: str, reason: str) -> "ValidationResult":
        """Create a result indicating validation was skipped (schema not available)."""
        return cls(
            valid=None,
            sbom_format=sbom_format,
            spec_version=spec_version,
            error_message=reason,
        )


def _load_schema(schema_path: Path) -> dict[str, Any] | None:
    """Load a JSON schema from disk with caching."""
    cache_key = str(schema_path)
    if cache_key in _schema_cache:
        return _schema_cache[cache_key]

    if not schema_path.exists():
        logger.warning(f"Schema file not found: {schema_path}")
        return None

    with open(schema_path, encoding="utf-8") as f:
        schema: dict[str, Any] = json.load(f)
        _schema_cache[cache_key] = schema
        return schema


def get_schema_for_format(sbom_format: SBOMFormat, spec_version: str) -> dict[str, Any] | None:
    """
    Get the JSON schema for a specific format and version.

    Args:
        sbom_format: The SBOM format ("cyclonedx" or "spdx")
        spec_version: The spec version (e.g., "1.6" or "2.3")

    Returns:
        The JSON schema dict, or None if not found
    """
    if sbom_format == "cyclonedx":
        schema_path = CDX_SCHEMAS.get(spec_version)
    elif sbom_format == "spdx":
        schema_path = SPDX_SCHEMAS.get(spec_version)
    else:
        return None

    if schema_path is None:
        return None

    return _load_schema(schema_path)


def _hashable(value: Any) -> Any:
    """A hashable copy of a JSON value. Values jsonschema calls equal have equal copies."""
    if isinstance(value, dict):
        return frozenset((key, _hashable(item)) for key, item in value.items())
    if isinstance(value, list):
        return tuple(_hashable(item) for item in value)
    return value


def _unique_items(validator: Any, unique: Any, instance: Any, schema: Any) -> Iterator[jsonschema.ValidationError]:
    """The "uniqueItems" keyword, without comparing every pair of items.

    jsonschema compares every pair when it cannot sort the items, and it can
    never sort objects, so the time grew with the square of the component count.

    Distinct copies prove the items unique. Everything else goes to jsonschema,
    which keeps its verdict and its message: Python calls 1 and True equal, for
    instance, and jsonschema does not.
    """
    if unique and isinstance(instance, list):
        try:
            if len({_hashable(item) for item in instance}) == len(instance):
                return
        except (TypeError, RecursionError):
            pass  # not hashable, or nested too deep to copy
    yield from jsonschema.Draft7Validator.VALIDATORS["uniqueItems"](validator, unique, instance, schema)


_Draft7Validator = jsonschema.validators.extend(jsonschema.Draft7Validator, {"uniqueItems": _unique_items})


def _spdx3_validator(schema: dict[str, Any], registry: Registry) -> Any:
    """A Draft 2020-12 validator for one SPDX 3 document, with fewer repeated checks.

    The schema allows an element to be any of about 80 classes. jsonschema tries
    each in turn, for the element and for every reference to one, though a
    reference is only an IRI. Then "unevaluatedProperties" checks the element
    again at each level of the class hierarchy.

    The keywords below only skip work for a value the schema accepts. For
    anything else jsonschema runs as usual, so the errors are its own.
    """
    stock = jsonschema.Draft202012Validator
    classes = schema["$defs"]["AnyClass"]["anyOf"]
    # By id(), which is safe while the document is alive: one validator, one document.
    accepted: set[tuple[int, str]] = set()

    def ref(validator: Any, target: str, instance: Any, parent: Any) -> Iterator[jsonschema.ValidationError]:
        if (id(instance), target) in accepted:
            return
        valid = True
        for error in stock.VALIDATORS["$ref"](validator, target, instance, parent):
            valid = False
            yield error
        if valid:
            accepted.add((id(instance), target))

    def accepts(validator: Any, subschema: dict[str, Any], instance: Any) -> bool:
        return next(validator.descend(instance, subschema), None) is None

    def items(validator: Any, subschema: Any, instance: Any, parent: Any) -> Iterator[jsonschema.ValidationError]:
        if subschema.get("$ref") != "#/$defs/AnyClass" or not isinstance(instance, list):
            yield from stock.VALIDATORS["items"](validator, subschema, instance, parent)
            return
        # An element its own class accepts passes AnyClass too: the class is one
        # of its branches, and what a branch evaluates counts for the whole.
        for index, element in enumerate(instance):
            own_class = {"$ref": f"#/$defs/{element.get('type')}"} if isinstance(element, dict) else {}
            if own_class in classes and accepts(validator, {**subschema, **own_class}, element):
                continue
            yield from validator.descend(element, subschema, path=index)

    def any_of(validator: Any, branches: Any, instance: Any, parent: Any) -> Iterator[jsonschema.ValidationError]:
        if isinstance(instance, str):
            for branch in branches:
                if branch.get("type") != "object" and accepts(validator, branch, instance):
                    return
        yield from stock.VALIDATORS["anyOf"](validator, branches, instance, parent)

    keywords = {"$ref": ref, "items": items, "anyOf": any_of}
    return jsonschema.validators.extend(stock, keywords)(schema, registry=registry)


def validate_sbom_data(
    sbom_data: dict[str, Any],
    sbom_format: SBOMFormat,
    spec_version: str,
) -> ValidationResult:
    """
    Validate SBOM data against its JSON schema.

    Args:
        sbom_data: The parsed SBOM JSON data
        sbom_format: The SBOM format ("cyclonedx" or "spdx")
        spec_version: The spec version (e.g., "1.6" or "2.3")

    Returns:
        ValidationResult with validation status and any errors
    """
    schema = get_schema_for_format(sbom_format, spec_version)

    if schema is None:
        if sbom_format == "spdx" and spec_version.startswith("3"):
            # A skip here is how every SPDX 3 document reached the upload
            # unchecked while the README said otherwise. Refusing instead means
            # a version we have never seen is a loud failure rather than a
            # silent pass, which is the safer default for a format still
            # adding versions. 3.1 is the live case: it is at RC1, BSI accepts
            # released versions only, and the backend refuses it too.
            message = SPDX3_UNSUPPORTED_MESSAGE.format(version=spec_version, supported=_supported_spdx_versions())
            logger.error(message)
            return ValidationResult.failure(
                sbom_format=sbom_format,
                spec_version=spec_version,
                error_message=message,
            )
        # No schema available - skip validation but log warning
        reason = f"No schema available for {sbom_format} {spec_version}"
        logger.warning(f"{reason}, unable to validate SBOM")
        return ValidationResult.skipped(sbom_format, spec_version, reason)

    try:
        # Use a registry with bundled schemas to avoid fetching remote references
        # This is especially important for CycloneDX schemas that reference spdx.schema.json
        registry = _get_schema_registry()

        # Create a validator with the registry for local schema resolution
        # SPDX 3.x schemas use Draft 2020-12; others use Draft 7
        if sbom_format == "spdx" and spec_version and spec_version.startswith("3"):
            validator = _spdx3_validator(schema, registry)
        else:
            validator = _Draft7Validator(schema, registry=registry)

        # Validate and collect errors
        errors = list(validator.iter_errors(sbom_data))
        if errors:
            # Return the first error (most relevant)
            e = errors[0]
            error_path = ".".join(str(p) for p in e.absolute_path) if e.absolute_path else None
            logger.error(f"SBOM validation failed: {e.message}")
            if error_path:
                logger.error(f"Error at path: {error_path}")
            return ValidationResult.failure(
                sbom_format=sbom_format,
                spec_version=spec_version,
                error_message=e.message,
                error_path=error_path,
            )

        logger.info(f"SBOM validated successfully against {format_display_name(sbom_format)} {spec_version} schema")
        return ValidationResult.success(sbom_format, spec_version)
    except jsonschema.SchemaError as e:
        logger.error(f"Invalid schema: {e.message}")
        return ValidationResult.failure(
            sbom_format=sbom_format,
            spec_version=spec_version,
            error_message=f"Invalid schema: {e.message}",
        )


def validate_sbom_file(
    file_path: str,
    sbom_format: SBOMFormat,
    spec_version: str,
) -> ValidationResult:
    """
    Validate an SBOM file against its JSON schema.

    Args:
        file_path: Path to the SBOM JSON file
        sbom_format: The SBOM format ("cyclonedx" or "spdx")
        spec_version: The spec version (e.g., "1.6" or "2.3")

    Returns:
        ValidationResult with validation status and any errors
    """
    path = Path(file_path)
    if not path.exists():
        return ValidationResult.failure(
            sbom_format=sbom_format,
            spec_version=spec_version,
            error_message=f"File not found: {file_path}",
        )

    try:
        with open(path, encoding="utf-8") as f:
            sbom_data = json.load(f)
    except json.JSONDecodeError as e:
        return ValidationResult.failure(
            sbom_format=sbom_format,
            spec_version=spec_version,
            error_message=f"Invalid JSON: {e}",
        )

    return validate_sbom_data(sbom_data, sbom_format, spec_version)


def detect_sbom_format_and_version(sbom_data: dict[str, Any]) -> tuple[SBOMFormat | None, str | None]:
    """
    Detect the format and version of an SBOM from its data.

    Args:
        sbom_data: The parsed SBOM JSON data

    Returns:
        Tuple of (format, version) or (None, None) if unrecognized
    """
    # CycloneDX detection
    if "bomFormat" in sbom_data and sbom_data.get("bomFormat") == "CycloneDX":
        spec_version = sbom_data.get("specVersion")
        if spec_version:
            return "cyclonedx", spec_version
        return "cyclonedx", None

    # SPDX 3 detection (must come before SPDX 2.x since SPDX 3 has no spdxVersion field)
    from .spdx3 import extract_spdx3_version, is_spdx3

    if is_spdx3(sbom_data):
        version = extract_spdx3_version(sbom_data)
        return "spdx", version

    # SPDX 2.x detection
    if "spdxVersion" in sbom_data:
        spdx_version = sbom_data.get("spdxVersion", "")
        # Extract version from "SPDX-2.3" format
        if spdx_version.startswith("SPDX-"):
            version = spdx_version[5:]  # Remove "SPDX-" prefix
            return "spdx", version
        return "spdx", None

    return None, None


def validate_sbom_file_auto(file_path: str) -> ValidationResult:
    """
    Validate an SBOM file, auto-detecting its format and version.

    Args:
        file_path: Path to the SBOM JSON file

    Returns:
        ValidationResult with validation status and any errors
    """
    path = Path(file_path)
    if not path.exists():
        return ValidationResult.failure(
            sbom_format="cyclonedx",  # Default for error reporting
            spec_version="unknown",
            error_message=f"File not found: {file_path}",
        )

    try:
        with open(path, encoding="utf-8") as f:
            sbom_data = json.load(f)
    except json.JSONDecodeError as e:
        return ValidationResult.failure(
            sbom_format="cyclonedx",
            spec_version="unknown",
            error_message=f"Invalid JSON: {e}",
        )

    sbom_format, spec_version = detect_sbom_format_and_version(sbom_data)

    if sbom_format is None:
        return ValidationResult.failure(
            sbom_format="cyclonedx",
            spec_version="unknown",
            error_message="Could not detect SBOM format (not CycloneDX or SPDX)",
        )

    if spec_version is None:
        return ValidationResult.failure(
            sbom_format=sbom_format,
            spec_version="unknown",
            error_message=f"Could not detect {sbom_format} spec version",
        )

    return validate_sbom_data(sbom_data, sbom_format, spec_version)
