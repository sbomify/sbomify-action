"""Which cryptography has been found in a dependency, from opencbom.com.

Post-quantum migration plans start with an inventory: which components contain
RSA, elliptic curves and other algorithms a quantum computer is expected to
break. opencbom publishes static scan results for open-source packages (data:
CC BY 4.0) and answers for a whole SBOM in one request.

Why this is not a ``DataSource``:

* The registry stops asking as soon as description, licenses and supplier are
  known, so a source that supplies none of them would be skipped for exactly
  the packages with good metadata.
* It asks once per package. This lookup takes many at a time.

What is sent, and when:

* Nothing unless ``SBOMIFY_ENRICH_CRYPTOGRAPHY`` is switched on.
* Then only type, name and version of packages that a public registry source
  already returned metadata for in this run (see :func:`is_public`). An
  internal package is not known there, so its name is not sent.

A failed lookup adds nothing and never fails the run.
"""

import os
from collections.abc import Iterable
from dataclasses import dataclass
from typing import Any

import requests
from packageurl import PackageURL

from sbomify_action.logging_config import logger

from .metadata import NormalizedMetadata
from .sanitization import sanitize_url

ENABLE_ENV = "SBOMIFY_ENRICH_CRYPTOGRAPHY"
SOURCE_NAME = "opencbom.com"
PROPERTY_PREFIX = "opencbom:"

LOOKUP_URL = "https://opencbom.com/api/v1/lookup"
BATCH_SIZE = 200  # the service accepts 1,000, but takes over 15 seconds for that many
CONNECT_TIMEOUT = 5
READ_TIMEOUT = 30

SUPPORTED_TYPES = frozenset({"cargo", "golang", "maven", "npm", "nuget", "pypi"})

# Sources that only know packages published in a public registry. A name that
# one of them answered for is public already.
_PUBLIC_SOURCES = frozenset({"pypi.org", "crates.io", "deps.dev", "ecosyste.ms"})

# Qualifiers that say the package did not come from the default public
# registry. The name may match a public package by accident.
_ORIGIN_QUALIFIERS = frozenset({"repository_url", "download_url", "vcs_url"})

# The answers that say something about the package. The others (not scanned,
# scan failed, lookup failed, not supported) are left out of the SBOM.
_ANALYSES = frozenset({"evidence-found", "none-found", "not-analysed"})

_MAX_VALUE_LENGTH = 2000


def is_enabled() -> bool:
    """Whether the user has opted in to sending package names to opencbom.com."""
    raw = os.environ.get(ENABLE_ENV, "").strip().lower()
    if raw in ("1", "true", "yes", "on"):
        return True
    if raw not in ("", "0", "false", "no", "off"):
        logger.warning(f"Ignoring {ENABLE_ENV}={raw!r}: use true or false. Cryptography lookup stays off.")
    return False


def is_public(metadata: NormalizedMetadata | None) -> bool:
    """Whether a public package registry returned metadata for this package."""
    if metadata is None or not metadata.has_data():
        return False
    contributors = {metadata.source, *metadata.field_sources.values()}
    return any(name in _PUBLIC_SOURCES for value in contributors for name in value.split(", "))


@dataclass(frozen=True)
class CryptographyEvidence:
    """What opencbom reports for one package.

    ``exact_version`` is False when only another version has been scanned. The
    result is then a lead to check, not evidence about the version in use.
    """

    analysis: str
    assessed_version: str
    exact_version: bool
    assessed_at: str | None = None
    quantum_vulnerable: tuple[str, ...] = ()
    post_quantum: tuple[str, ...] = ()
    cbom_url: str | None = None

    def properties(self) -> list[tuple[str, str]]:
        """Name and value pairs, named as ``npx opencbom enrich`` names them."""
        values = [("analysis", self.analysis), ("assessedVersion", self.assessed_version)]
        if not self.exact_version:
            values.append(("versionMatch", "nearest"))
        if self.assessed_at:
            values.append(("assessedAt", self.assessed_at))
        if self.quantum_vulnerable:
            values.append(("quantumVulnerable", ", ".join(self.quantum_vulnerable)))
        if self.post_quantum:
            values.append(("postQuantum", ", ".join(self.post_quantum)))
        if self.cbom_url:
            values.append(("cbom", self.cbom_url))
        return [(f"{PROPERTY_PREFIX}{name}", value[:_MAX_VALUE_LENGTH]) for name, value in values]


def lookup(purls: Iterable[str], session: requests.Session) -> dict[str, CryptographyEvidence]:
    """Look up many packages at once.

    Args:
        purls: Package URLs as they appear in the SBOM
        session: requests.Session with configured headers

    Returns:
        Evidence keyed by the purl that was passed in. A package that has not
        been scanned, or that the lookup failed for, is absent.
    """
    asked: dict[str, list[str]] = {}
    for purl in purls:
        if query := _query_for(purl):
            asked.setdefault(query, []).append(purl)

    found: dict[str, CryptographyEvidence] = {}
    queries = list(asked)
    for start in range(0, len(queries), BATCH_SIZE):
        try:
            results = _post(queries[start : start + BATCH_SIZE], session)
        except (requests.RequestException, ValueError) as e:
            # One failure ends it: a service that is down would otherwise cost
            # the full timeout for every remaining batch.
            logger.warning(f"Cryptography lookup at {SOURCE_NAME} failed, continuing without it: {e}")
            break
        for result in results:
            if not isinstance(result, dict) or not (evidence := _parse(result)):
                continue
            for purl in asked.get(str(result.get("purl")), []):
                found[purl] = evidence
    return found


def _query_for(purl: str) -> str | None:
    """The purl to send: no qualifiers or subpath, or None when it must not be sent."""
    try:
        parsed = PackageURL.from_string(purl)
    except ValueError:
        return None
    if parsed.type not in SUPPORTED_TYPES or not parsed.version:
        return None
    if isinstance(parsed.qualifiers, dict) and _ORIGIN_QUALIFIERS & parsed.qualifiers.keys():
        return None
    return PackageURL(parsed.type, parsed.namespace, parsed.name, parsed.version).to_string()


def _post(purls: list[str], session: requests.Session) -> list[Any]:
    """Send one batch. Raises RequestException or ValueError on any failure."""
    response = session.post(LOOKUP_URL, json={"purls": purls}, timeout=(CONNECT_TIMEOUT, READ_TIMEOUT))
    response.raise_for_status()
    data = response.json()
    results = data.get("results") if isinstance(data, dict) else None
    if not isinstance(results, list):
        raise ValueError("unexpected response")
    return results


def _parse(result: dict[str, Any]) -> CryptographyEvidence | None:
    """Read one result, or None when it says nothing about the package."""
    analysis = result.get("analysis")
    version = result.get("scannedVersion")
    if result.get("found") is not True or analysis not in _ANALYSES or not isinstance(version, str):
        return None
    scanned_at = result.get("scannedAt")
    cbom = result.get("cbom")
    return CryptographyEvidence(
        analysis=analysis,
        assessed_version=version,
        # Anything but an explicit true counts as another version.
        exact_version=result.get("exactVersion") is True,
        assessed_at=scanned_at if isinstance(scanned_at, str) else None,
        quantum_vulnerable=_names(result.get("quantumVulnerable")),
        post_quantum=_names(result.get("postQuantum")),
        # A package whose source could not be read has an empty CBOM, which
        # would look like a clean result.
        cbom_url=sanitize_url(cbom, "cbom") if isinstance(cbom, str) and analysis != "not-analysed" else None,
    )


def _names(value: Any) -> tuple[str, ...]:
    """Algorithm names from a JSON list, without duplicates."""
    if not isinstance(value, list):
        return ()
    return tuple(sorted({name for name in value if isinstance(name, str) and name}))
