"""Conan Center data source for C/C++ package metadata.

Reads the metadata out of a recipe without running it. A Conan recipe is a
Python program, and so is what Conan's own library loads on the way to one:
``.conanrc`` and ``conanws.py`` from the working directory, profile plugins,
and the recipes of all dependencies. In our case that would be code from the
scanned project and from strangers, in a process that holds the user's tokens.

So this asks Conan Center for the text of ``conanfile.py`` and takes the
attributes that are written as plain values. One that is computed is left out,
and the generic sources that come after this one may still have it.
"""

import ast
import re
from typing import Any, Dict, Optional

import requests
from packageurl import PackageURL

from sbomify_action.logging_config import logger

from ..exceptions import TransientSourceError
from ..metadata import NormalizedMetadata
from ..sanitization import normalize_vcs_url
from .purl import PURL_TYPE_TO_SUPPLIER

CONAN_CENTER_API = "https://center2.conan.io/v2/conans"
DEFAULT_TIMEOUT = 10  # seconds

#: The longest recipe on Conan Center is far below this.
MAX_RECIPE_BYTES = 1_000_000

#: What Conan allows in a name and in a version. It leaves out "/", "#" and
#: "@", which would make the request ask for something else.
_REFERENCE_PART = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_+.-]*")

_METADATA_ATTRIBUTES = frozenset({"license", "description", "homepage", "url", "author"})

# Simple in-memory cache
_cache: Dict[str, Optional[NormalizedMetadata]] = {}


def clear_cache() -> None:
    """Clear the Conan metadata cache."""
    _cache.clear()


def read_recipe(source: str) -> dict[str, Any]:
    """The metadata attributes a ``conanfile.py`` writes as plain values.

    The text is parsed, never executed.
    """
    try:
        module = ast.parse(source)
    except (SyntaxError, ValueError, MemoryError, RecursionError) as e:
        logger.debug(f"Could not parse a Conan recipe: {type(e).__name__}")
        return {}

    recipe = next(
        (
            node
            for node in module.body
            if isinstance(node, ast.ClassDef)
            and any(ast.unparse(base).rpartition(".")[2] == "ConanFile" for base in node.bases)
        ),
        None,
    )
    attributes: dict[str, Any] = {}
    for statement in recipe.body if recipe else []:
        match statement:
            case ast.Assign(targets=[ast.Name(id=name)], value=value) if name in _METADATA_ATTRIBUTES:
                try:
                    literal = ast.literal_eval(value)
                except (ValueError, TypeError, MemoryError, RecursionError):
                    logger.debug(f"The Conan recipe computes its {name}; leaving it out")
                    continue
                # Only a license may be a list.
                items = literal if name == "license" and isinstance(literal, (list, tuple)) else [literal]
                if all(isinstance(item, str) for item in items):
                    attributes[name] = literal
    return attributes


class ConanSource:
    """
    Data source for Conan Center (C/C++ package registry) packages.

    This source reads the package's recipe on Conan Center.
    It's the authoritative source for Conan packages and should be tried first
    before generic sources like ecosyste.ms.

    Priority: 10 (high - native source)
    Supports: pkg:conan/* packages
    """

    @property
    def name(self) -> str:
        return "conan.io"

    @property
    def priority(self) -> int:
        # Tier 1: Native sources (10-19) - Direct from official package registries
        return 10

    def supports(self, purl: PackageURL) -> bool:
        """Check if this source supports the given PURL."""
        return bool(purl.type == "conan")

    def fetch(self, purl: PackageURL, session: requests.Session) -> Optional[NormalizedMetadata]:
        """
        Fetch metadata from the package's recipe on Conan Center.

        Args:
            purl: Parsed PackageURL for a Conan package
            session: requests.Session with configured headers

        Returns:
            NormalizedMetadata if successful, None otherwise
        """
        # A recipe belongs to one version, so without one there is nothing to look up.
        if not purl.version or not all(_REFERENCE_PART.fullmatch(part) for part in (purl.name, purl.version)):
            logger.debug(f"Not a Conan Center reference: {purl.name}/{purl.version}")
            return None

        # Conan Center has only packages without a user and channel ("_" stands for
        # none). One that has them is somebody's own, with the same name at best.
        # The namespace is where some tools put the user.
        owners = (purl.namespace, purl.qualifiers.get("user"), purl.qualifiers.get("channel"))
        if any(owner not in (None, "", "_") for owner in owners):
            logger.debug(f"Not a Conan Center package: {purl.name}/{purl.version} has a user or channel")
            return None

        # Build cache key
        cache_key = f"conan:{purl.name}:{purl.version}"

        # Check cache
        if cache_key in _cache:
            logger.debug(f"Cache hit (Conan): {purl.name}")
            return _cache[cache_key]

        try:
            logger.debug(f"Fetching Conan metadata for: {purl.name}/{purl.version}")
            recipe = self._fetch_recipe(f"{CONAN_CENTER_API}/{purl.name}/{purl.version}/_/_", session)
        except requests.exceptions.Timeout:
            logger.warning(f"Timeout fetching Conan metadata for {purl.name}")
            raise TransientSourceError(f"Timeout from {self.name}") from None
        except (requests.exceptions.RequestException, ValueError) as e:
            logger.warning(f"Error fetching Conan metadata for {purl.name}: {e}")
            raise TransientSourceError(f"{type(e).__name__} from {self.name}") from None

        metadata = self._normalize_recipe(purl.name, read_recipe(recipe)) if recipe else None
        if metadata is None:
            logger.debug(f"No metadata on Conan Center for: {purl.name}/{purl.version}")

        # Cache result
        _cache[cache_key] = metadata
        return metadata

    def _fetch_recipe(self, reference_url: str, session: requests.Session) -> str | None:
        """The text of the latest revision's ``conanfile.py``, or None if there is none."""
        latest = session.get(f"{reference_url}/latest", timeout=DEFAULT_TIMEOUT)
        if latest.status_code == 404:
            return None
        latest.raise_for_status()
        revision = str(latest.json().get("revision"))
        if not _REFERENCE_PART.fullmatch(revision):
            return None

        response = session.get(f"{reference_url}/revisions/{revision}/files/conanfile.py", timeout=DEFAULT_TIMEOUT)
        if response.status_code == 404 or len(response.content) > MAX_RECIPE_BYTES:
            return None
        response.raise_for_status()
        return response.content.decode("utf-8", errors="replace")

    def _normalize_recipe(self, package_name: str, recipe: dict[str, Any]) -> Optional[NormalizedMetadata]:
        """
        Turn the attributes of a recipe into NormalizedMetadata.

        Args:
            package_name: Name of the package
            recipe: The attributes, as :func:`read_recipe` returns them

        Returns:
            NormalizedMetadata with extracted fields, or None if there are none
        """
        # Extract license
        license_val = recipe.get("license")
        licenses = []
        if license_val:
            # License can be a string or tuple
            if isinstance(license_val, (list, tuple)):
                licenses = list(license_val)
            else:
                licenses = [str(license_val)]

        # Extract other fields
        description = recipe.get("description")
        homepage = recipe.get("homepage")
        url = recipe.get("url")  # Usually the conan-center-index repo
        author = recipe.get("author")

        # Normalize repository URL
        repository_url = normalize_vcs_url(url) if url else None

        # Build field_sources for attribution
        field_sources: Dict[str, str] = {}
        if description:
            field_sources["description"] = self.name
        if licenses:
            field_sources["licenses"] = self.name
        if homepage:
            field_sources["homepage"] = self.name
        if repository_url:
            field_sources["repository_url"] = self.name

        # Supplier is always the distribution platform
        field_sources["supplier"] = self.name

        # Preserve author info as maintainer_name
        maintainer_name = author if author else None

        metadata = NormalizedMetadata(
            description=description,
            licenses=licenses,
            supplier=PURL_TYPE_TO_SUPPLIER["conan"],
            maintainer_name=maintainer_name,
            homepage=homepage,
            repository_url=repository_url,
            registry_url=f"https://conan.io/center/recipes/{package_name}",
            source=self.name,
            field_sources=field_sources,
        )

        if metadata.has_data():
            logger.debug(f"Successfully fetched Conan metadata for: {package_name}")
            return metadata
        return None
