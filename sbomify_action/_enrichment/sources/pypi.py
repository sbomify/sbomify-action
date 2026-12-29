"""PyPI data source for Python package metadata.

The module-level `_cache` is intentionally a plain dict: enrichment runs
single-threaded today (one call per component, sequentially). If this ever
moves behind a ThreadPoolExecutor, wrap the cache in a `threading.Lock`
before doing so — the 404-fallback path writes both the version-specific
key and the `::latest` sentinel key in two separate statements.
"""

import json
from dataclasses import replace
from typing import Any, Dict, Optional
from urllib.parse import quote, urlsplit

import requests
from packageurl import PackageURL

from sbomify_action.logging_config import logger

from ..exceptions import TransientSourceError
from ..license_utils import normalize_license_list
from ..metadata import NormalizedMetadata
from ..sanitization import normalize_vcs_url
from ..utils import parse_author_string
from .purl import PURL_TYPE_TO_SUPPLIER

PYPI_API_BASE = "https://pypi.org/pypi"
DEFAULT_TIMEOUT = 10  # seconds - PyPI is fast
# Sentinel for the name-only cache slot. PEP 440 forbids ":" in versions,
# so this cannot collide with a literal `pkg:pypi/foo@anything` version.
_LATEST_CACHE_SUFFIX = "::latest"

# Simple in-memory cache; see module docstring for thread-safety contract.
_cache: Dict[str, Optional[NormalizedMetadata]] = {}

# Hosts that serve PyPI's own index and files.
_PYPI_HOSTS = {"pypi.org", "files.pythonhosted.org"}


def _names_another_origin(purl: PackageURL) -> bool:
    """True when the PURL's qualifiers say the artifact is not PyPI's file.

    cyclonedx-py sets ``vcs_url`` for a git checkout, ``download_url`` for a
    direct download and ``repository_url`` for another index, and leaves all
    three out when the file came from PyPI. A same-named release on pypi.org
    is then a different artifact, with its own hashes and dates.
    """
    qualifiers = purl.qualifiers
    if qualifiers.get("vcs_url"):
        return True
    try:
        return any(
            urlsplit(url).hostname not in _PYPI_HOSTS
            for url in (qualifiers.get("download_url"), qualifiers.get("repository_url"))
            if url
        )
    except ValueError:
        # Not a URL at all, so not one of PyPI's.
        return True


def is_pep691_yanked(value: Any) -> bool:
    """Return True if `value` indicates a PEP 691 "yanked" state.

    Branches:
      1. bool    — True means yanked, False means not yanked.
      2. str     — non-empty (after strip) is a yank reason, treated as
                   yanked; empty/whitespace-only is not.
      3. default — any other type (dict, list, numeric, None) is not
                   yanked, so a malformed or malicious response can't
                   inject a fake yank.

    `isinstance(bool)` runs before any potential numeric branch because
    `isinstance(True, int)` is True — checking bool first keeps real
    bools out of any future is-numeric branch.
    """
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        return bool(value.strip())
    if value is not None:
        logger.debug(f"PyPI yanked field has unexpected type {type(value).__name__}; treating as not yanked")
    return False


def clear_cache() -> None:
    """Clear the PyPI metadata cache."""
    _cache.clear()


class PyPISource:
    """
    Data source for PyPI (Python Package Index) packages.

    This is the authoritative source for Python packages and should
    be tried first before generic sources like ecosyste.ms.

    Priority: 10 (high - native source)
    Supports: pkg:pypi/* packages
    """

    @property
    def name(self) -> str:
        return "pypi.org"

    @property
    def priority(self) -> int:
        # Tier 1: Native sources (10-19) - Direct from official package registries
        return 10

    def supports(self, purl: PackageURL) -> bool:
        """Check if this source supports the given PURL."""
        return bool(purl.type == "pypi")

    def fetch(self, purl: PackageURL, session: requests.Session) -> Optional[NormalizedMetadata]:
        """
        Fetch metadata from PyPI JSON API.

        Args:
            purl: Parsed PackageURL for a PyPI package
            session: requests.Session with configured headers

        Returns:
            NormalizedMetadata if successful, None otherwise
        """
        # Validate the raw PURL components BEFORE building any cache key.
        #
        # If we built ``cache_key`` first, a crafted version like ``":latest"``
        # would produce ``pypi:<name>::latest`` — exactly the internal
        # ``_LATEST_CACHE_SUFFIX`` sentinel — and the subsequent unsafe-token
        # rejection would cache ``None`` there, poisoning legitimate
        # versionless fetches for the same name. So the ordering is:
        #
        #   1. Extract raw name/version.
        #   2. Reject unsafe tokens (log only, do NOT write to cache).
        #   3. Build the cache key from the now-validated name/version.
        #
        # Path-traversal rules:
        #   - Names: PEP 503 allows "." and "_" inside a normalized project
        #     name (so "a..b" is a legal-but-unusual name). Reject only
        #     actual path separators ("/", "\\") and the whole-name
        #     dot-segments ("." / ".."). The ":" character is refused too
        #     because an inbound ":" in the name could construct the
        #     ``::latest`` cache sentinel.
        #   - Versions: PEP 440 forbids "/", "\\", "..", and ":" in a
        #     canonical version, so enforce all of them directly.
        raw_name = purl.name or ""
        raw_version = purl.version or ""

        def _is_dot_segment(value: str) -> bool:
            return value in {".", ".."}

        if "/" in raw_name or "\\" in raw_name or ":" in raw_name or _is_dot_segment(raw_name):
            logger.warning(
                f"Refusing PyPI fetch for PURL with unsafe tokens in name: {raw_name!r} "
                f"(rejected because the name contains '/', '\\', ':' or is a whole "
                f"dot-segment, which could rewrite the request URL or collide with an "
                f"internal cache key)"
            )
            return None
        if "/" in raw_version or "\\" in raw_version or ".." in raw_version or ":" in raw_version:
            logger.warning(
                f"Refusing PyPI fetch for PURL with unsafe tokens in version: {raw_version!r} "
                f"(rejected because the version contains '/', '\\', '..' or ':' which "
                f"could rewrite the request URL or collide with an internal cache key)"
            )
            return None

        # Versionless fetches share the same slot as the 404-fallback latest
        # lookup so a version-first request that 404s can reuse a prior
        # versionless hit (and vice versa), saving one redundant GET. Both
        # write to ``pypi:<name>::latest`` (the ``_LATEST_CACHE_SUFFIX``
        # sentinel) rather than diverging into ``pypi:<name>:latest`` and
        # ``pypi:<name>::latest`` respectively. The ``:`` character is
        # forbidden in PURL name/version above, so the sentinel can't be
        # forged from an inbound PURL.
        if raw_version:
            cache_key = f"pypi:{raw_name}:{raw_version}"
        else:
            cache_key = f"pypi:{raw_name}{_LATEST_CACHE_SUFFIX}"

        # pypi.org's release files describe the component only when the PURL
        # names a version and does not say the artifact came from elsewhere.
        # A PURL that does say so is answered without them, in a slot of its
        # own: the plain PURL for the same version carries hashes it must
        # not pick up, and must not lose them to it either.
        release_data = bool(raw_version) and not _names_another_origin(purl)
        if raw_version and not release_data:
            cache_key += "::elsewhere"

        # Check cache
        if cache_key in _cache:
            logger.debug(f"Cache hit (PyPI): {purl.name}")
            return _cache[cache_key]

        try:
            safe_name = quote(raw_name, safe="")
            safe_version = quote(raw_version, safe="") if raw_version else ""

            # Prefer the version-specific endpoint when a version is present:
            # it surfaces per-release fields (yanked, upload_time, file hashes)
            # that the latest-only endpoint flattens out. If the versioned URL
            # returns 404 (package exists, version doesn't), fall back to the
            # latest-only endpoint so we still get base-package metadata.
            latest_url = f"{PYPI_API_BASE}/{safe_name}/json"
            primary_url = f"{PYPI_API_BASE}/{safe_name}/{safe_version}/json" if safe_version else latest_url
            logger.debug(f"Fetching PyPI metadata for: {purl.name}")
            response = session.get(primary_url, timeout=DEFAULT_TIMEOUT)

            if response.status_code == 404 and primary_url != latest_url:
                # Reuse a name-only cache entry if we've already fetched the
                # latest endpoint for this package. Without this an attacker
                # submitting N distinct fake versions for a real package
                # would force 2N requests — the N 404s plus N redundant
                # latest-only GETs. The name-only cache key is distinct
                # from the version-keyed cache so real version hits are
                # unaffected.
                latest_cache_key = f"pypi:{purl.name}{_LATEST_CACHE_SUFFIX}"
                if latest_cache_key in _cache:
                    logger.debug(f"Cache hit (PyPI latest) for 404 fallback: {purl.name}")
                    metadata = _cache[latest_cache_key]
                    if metadata is not None:
                        metadata = replace(metadata, version_fallback=True)
                    _cache[cache_key] = metadata
                    return metadata
                logger.debug(
                    f"PyPI version-specific 404 for {purl.name}@{purl.version}; "
                    "retrying the latest-only endpoint for base metadata."
                )
                response = session.get(latest_url, timeout=DEFAULT_TIMEOUT)
                metadata = None
                if response.status_code == 200:
                    # The unversioned record describes PyPI's latest release.
                    # Its release files are never taken, not even when it
                    # names the version asked for: every version that 404s
                    # shares the name-only slot, so honouring that match
                    # would depend on which component came first. The
                    # versioned endpoint supplies them on a later run.
                    metadata = self._normalize_response(purl.name, response.json(), version_specific=False)
                    _cache[latest_cache_key] = metadata
                    metadata = replace(metadata, version_fallback=True)
                    _cache[cache_key] = metadata
                elif response.status_code == 404:
                    # Genuine "package gone" — permanent, safe to cache.
                    _cache[latest_cache_key] = None
                    _cache[cache_key] = None
                else:
                    # Transient failure (5xx / rate limit). Do NOT cache:
                    # a retry on a later component may succeed.
                    logger.warning(
                        f"Transient PyPI error on latest fallback for {purl.name}: HTTP {response.status_code}"
                    )
                    raise TransientSourceError(f"HTTP {response.status_code} from {self.name}")
                return metadata

            metadata = None
            if response.status_code == 200:
                # A PURL without a version was answered by the unversioned
                # endpoint, whose release files are the latest release's.
                metadata = self._normalize_response(purl.name, response.json(), version_specific=release_data)
                _cache[cache_key] = metadata
            elif response.status_code == 404:
                # Package genuinely missing — permanent, safe to cache so
                # repeat components for the same missing name skip the
                # network round-trip.
                logger.debug(f"Package not found on PyPI: {purl.name}")
                _cache[cache_key] = None
            else:
                # Transient failure (5xx / rate limit). Do NOT cache:
                # a retry on a later component may succeed once PyPI
                # recovers. Include package + HTTP status so ops logs
                # show what to correlate against PyPI status pages.
                logger.warning(
                    f"Transient PyPI error for {purl.name}@{purl.version or 'latest'}: "
                    f"HTTP {response.status_code} (not caching — later components will retry)"
                )
                # Returning None here would reach the registry as "PyPI has
                # no such package" and be stored as a miss.
                raise TransientSourceError(f"HTTP {response.status_code} from {self.name}")
            return metadata

        except requests.exceptions.Timeout:
            # Timeout is always transient — network / slow-server.
            # Do not cache so a later component can re-try.
            logger.warning(
                f"Timeout fetching PyPI metadata for {purl.name}@{purl.version or 'latest'} "
                f"(not caching — later components will retry)"
            )
            raise TransientSourceError(f"Timeout from {self.name}") from None
        except requests.exceptions.RequestException as e:
            # Network-layer exceptions (ConnectionError, SSLError,
            # TooManyRedirects, etc.) are almost always transient.
            logger.warning(
                f"Network error fetching PyPI metadata for {purl.name}@{purl.version or 'latest'}: "
                f"{e.__class__.__name__}: {e} (not caching — later components will retry)"
            )
            raise TransientSourceError(f"RequestException from {self.name}") from None
        except json.JSONDecodeError as e:
            # Malformed response is almost always a deterministic
            # upstream issue (HTML error page, corrupt encoding) — cache
            # None so we don't re-hit it N times in the same run.
            logger.warning(
                f"JSON decode error for PyPI {purl.name}@{purl.version or 'latest'}: {e} "
                f"(caching None to avoid repeated failures)"
            )
            _cache[cache_key] = None
            return None

    def _normalize_response(
        self, package_name: str, data: Dict[str, Any], version_specific: bool = True
    ) -> NormalizedMetadata:
        """
        Normalize PyPI API response to NormalizedMetadata.

        Args:
            package_name: Name of the package
            data: Raw PyPI JSON API response
            version_specific: False when `data` is not known to describe the
                release being enriched. The fields read from its release
                files (filename, hashes, release date, yanked state) are
                then left out, because they belong to another release.

        Returns:
            NormalizedMetadata with extracted fields
        """
        info = data.get("info", {})

        # Extract and normalize license
        raw_licenses = []
        if info.get("license"):
            raw_licenses = [info["license"]]

        # Normalize to SPDX and extract any license text
        licenses, license_texts = normalize_license_list(raw_licenses)

        # Extract maintainer info
        # Priority: author field > maintainer field > parsed from email fields
        maintainer_name = None
        maintainer_email = None
        if info.get("author"):
            maintainer_name = info["author"]
            maintainer_email = info.get("author_email")
        elif info.get("maintainer"):
            maintainer_name = info["maintainer"]
            maintainer_email = info.get("maintainer_email")

        # If no direct name, try parsing from email field ("Name <email>" format)
        # This handles packages where author/maintainer is empty but author_email contains the name
        if not maintainer_name:
            email_field = info.get("author_email") or info.get("maintainer_email")
            if email_field:
                parsed_name, parsed_email = parse_author_string(email_field)
                if parsed_name:
                    maintainer_name = parsed_name
                    logger.debug(f"Extracted author name from email field: {parsed_name}")
                if parsed_email and not maintainer_email:
                    maintainer_email = parsed_email

        # Extract URLs from project_urls
        project_urls = info.get("project_urls") or {}
        repository_url = None
        documentation_url = None
        issue_tracker_url = None
        homepage = info.get("home_page")

        for key, url_value in project_urls.items():
            key_lower = key.lower()
            if "source" in key_lower or "repository" in key_lower or "github" in key_lower:
                repository_url = normalize_vcs_url(url_value)
            elif "issue" in key_lower or "bug" in key_lower or "tracker" in key_lower:
                issue_tracker_url = url_value
            elif "documentation" in key_lower or "docs" in key_lower:
                documentation_url = url_value
            elif "homepage" in key_lower and not homepage:
                homepage = url_value

        # Extract distribution filename + hashes from release files
        # (BSI TR-03183-2 §5.2.2 filename + hash / NTIA / CISA hash element).
        # Prefer wheel (.whl) over sdist (.tar.gz); take the hashes of the
        # distribution whose filename we record so the two fields describe
        # the same artifact.
        distribution_filename = None
        distribution_hashes: Dict[str, str] = {}
        urls = data.get("urls", []) if version_specific else []
        selected_dist: Optional[Dict[str, Any]] = None
        for dist in urls:
            fn = dist.get("filename", "")
            # PEP 427 wheels conventionally use lowercase ".whl", but some
            # toolchains upload mixed-case suffixes; match case-insensitively
            # so wheel preference is consistent with the BSI derivation path.
            if fn.lower().endswith(".whl"):
                distribution_filename = fn
                selected_dist = dist
                break
            elif fn and not distribution_filename:
                distribution_filename = fn
                selected_dist = dist
        if selected_dist is not None:
            raw_digests = selected_dist.get("digests") or {}
            if isinstance(raw_digests, dict):
                for alg_name, hex_value in raw_digests.items():
                    if isinstance(alg_name, str) and isinstance(hex_value, str) and hex_value.strip():
                        distribution_hashes[alg_name.strip().lower()] = hex_value.strip().lower()

        # Release date + lifecycle-status inference (ECMA-428 CLE).
        # - release_date: upload_time_iso_8601 of the chosen distribution file.
        # - end_of_life: version-level yanked flag. A yanked release has been
        #   withdrawn by its maintainer and should no longer be consumed; we
        #   map that to an EOL date at the upload time. When the upload
        #   timestamp is unavailable we deliberately leave cle_eol unset
        #   rather than synthesise "today" — downstream output must stay
        #   deterministic across repeated enrichment runs.
        cle_release_date: Optional[str] = None
        cle_eol: Optional[str] = None
        upload_date = None
        if selected_dist is not None:
            upload_time = selected_dist.get("upload_time_iso_8601") or selected_dist.get("upload_time") or ""
            if isinstance(upload_time, str) and upload_time.strip():
                upload_date = upload_time.strip().split("T", 1)[0]
                cle_release_date = upload_date

        is_yanked = version_specific and is_pep691_yanked(info.get("yanked"))
        if not is_yanked and selected_dist is not None:
            is_yanked = is_pep691_yanked(selected_dist.get("yanked"))
        if is_yanked and upload_date:
            # Only emit an EOL date when we have a real upload timestamp.
            # Falling back to "today" would make the output non-deterministic
            # and produce a false "yanked just now" signal downstream.
            cle_eol = upload_date

        logger.debug(f"Successfully fetched PyPI metadata for: {package_name}")

        # Build field_sources for attribution
        field_sources = {}
        if info.get("summary"):
            field_sources["description"] = self.name
        if licenses:
            field_sources["licenses"] = self.name
        # Supplier is always the distribution platform
        field_sources["supplier"] = self.name
        if homepage:
            field_sources["homepage"] = self.name
        if repository_url:
            field_sources["repository_url"] = self.name
        if documentation_url:
            field_sources["documentation_url"] = self.name
        if issue_tracker_url:
            field_sources["issue_tracker_url"] = self.name
        if distribution_filename:
            field_sources["distribution_filename"] = self.name
        if distribution_hashes:
            field_sources["hashes"] = self.name
        if cle_release_date:
            field_sources["cle_release_date"] = self.name
        if cle_eol:
            field_sources["cle_eol"] = self.name

        return NormalizedMetadata(
            description=info.get("summary"),
            licenses=licenses,
            license_texts=license_texts,
            supplier=PURL_TYPE_TO_SUPPLIER["pypi"],
            homepage=homepage,
            repository_url=repository_url,
            documentation_url=documentation_url,
            registry_url=f"https://pypi.org/project/{package_name}/",
            issue_tracker_url=issue_tracker_url,
            maintainer_name=maintainer_name,
            maintainer_email=maintainer_email,
            distribution_filename=distribution_filename,
            hashes=distribution_hashes,
            cle_release_date=cle_release_date,
            cle_eol=cle_eol,
            source=self.name,
            field_sources=field_sources,
        )
