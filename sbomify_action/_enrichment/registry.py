"""Source registry for managing data source plugins."""

import os
import re
import time
from collections import Counter, deque
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from fnmatch import fnmatchcase
from functools import partial
from typing import Any, Dict, List, Optional
from urllib.parse import unquote

import requests
from packageurl import PackageURL

from sbomify_action.logging_config import logger

from . import cache
from .exceptions import OutOfTimeError, ThrottledError, TransientSourceError, UnansweredError
from .metadata import NormalizedMetadata
from .protocol import DataSource
from .sanitization import normalize_vcs_url
from .session import TIME_LIMIT_ENV_VAR, enriching, pause_after, time_limit

#: Fields the early-stop treats as the point of enrichment. A source that can
#: fill none of the ones still missing is not worth a network round trip.
_CORE_FIELDS = ("description", "licenses", "supplier")

#: Failures in a row before a source is not asked again. A service that is down
#: costs a timeout for each package otherwise, a cold one up to half a minute.
#: There is a pause after each of them (see pause_after), 7.5 seconds together,
#: so that a short outage does not cost the source for the whole run.
#: What is skipped is not stored, so the next run asks for it.
FAILURE_LIMIT = 5

#: Names the packages no service is asked about, by any part of their PURL.
EXCLUDE_ENV_VAR = "SBOMIFY_ENRICHMENT_EXCLUDE"

#: How often to say how far a source is. One that answers quickly says nothing.
PROGRESS_SECONDS = 30

# Failures in a row of each source. They last as long as the process and not the
# registry: a Yocto build makes a registry for every package it enriches.
_failures: Counter[str] = Counter()

# Sources that said they are asked too often. For as long they get one request
# after the other, which is what they got before there were several at a time.
_throttled: set[str] = set()


def clear_failures() -> None:
    """Ask every source again, whatever it did before."""
    _failures.clear()
    _throttled.clear()


def _plain(text: str) -> str:
    """The text as it is compared. A PURL writes a Python name with "-" for "_", and a Dart name the other way round."""
    return re.sub("[-_.]+", "-", unquote(text).lower())


def _excluded(purls: List[PackageURL]) -> set[int]:
    """Which of the packages no service may be asked about."""
    entries = filter(None, re.split(r"[\s,]+", os.environ.get(EXCLUDE_ENV_VAR, "")))
    texts = [_plain(purl.to_string()) for purl in purls]
    matches = {
        entry: {i for i, text in enumerate(texts) if fnmatchcase(text, f"*{_plain(entry)}*")} for entry in entries
    }
    excluded = set().union(*matches.values())
    if excluded:
        logger.info(f"{len(excluded)} package(s) match {EXCLUDE_ENV_VAR} and are not looked up in any service")
    # No warning: one setting can serve many projects, and a Yocto build enriches each package on its own
    if unused := [entry for entry, matched in matches.items() if not matched]:
        logger.info(f"No package here matches {', '.join(unused)} in {EXCLUDE_ENV_VAR}")
    return excluded


def _still_missing(result: Optional[NormalizedMetadata]) -> set[str]:
    """Which NormalizedMetadata fields are not yet populated."""
    if result is None:
        return set(_CORE_FIELDS) | {"homepage", "repository_url"}
    missing = set()
    # Not license_texts: a license with an SPDX id has none, and for one that is
    # known by its text alone "licenses" stays missing.
    for field_name in (*_CORE_FIELDS, "homepage", "repository_url"):
        if not getattr(result, field_name, None):
            missing.add(field_name)
    if not result.names_a_license:
        missing.add("licenses")
    return missing


def _can_contribute(source: object, missing: set[str]) -> bool:
    """Whether this source can fill anything still absent.

    A source that does not declare `provides` is assumed to be able to fill
    anything, which is how every source behaved before the field existed.
    """
    provides = getattr(source, "provides", None)
    if not provides:
        return True
    return bool(set(provides) & missing)


class SourceRegistry:
    """
    Registry for managing and querying data source plugins.

    The registry maintains a list of data sources and provides methods
    to find applicable sources for a given PURL, sorted by priority.

    Example:
        registry = SourceRegistry()
        registry.register(PyPISource())
        registry.register(EcosystemsSource())
        registry.register(RepologySource())

        # Get sources for a PyPI package (returns [PyPISource, EcosystemsSource])
        sources = registry.get_sources_for(purl)

        # Fetch metadata using priority chain
        metadata = registry.fetch_metadata(purl, session)
    """

    def __init__(self) -> None:
        """Initialize an empty registry."""
        self._sources: List[DataSource] = []

    def register(self, source: DataSource) -> None:
        """
        Register a data source.

        Sources are stored and later sorted by priority when queried.

        Args:
            source: DataSource implementation to register
        """
        self._sources.append(source)
        logger.debug(f"Registered data source: {source.name} (priority={source.priority})")

    def get_sources_for(self, purl: PackageURL) -> List[DataSource]:
        """
        Get all applicable sources for a PURL, sorted by priority.

        Args:
            purl: Parsed PackageURL object

        Returns:
            List of DataSource instances that support this PURL type,
            sorted by priority (lowest/highest priority first)
        """
        applicable = [s for s in self._sources if s.supports(purl)]
        return sorted(applicable, key=lambda s: s.priority)

    def fetch_metadata(
        self,
        purl: PackageURL,
        session: requests.Session,
        merge_results: bool = True,
    ) -> Optional[NormalizedMetadata]:
        """
        Fetch metadata using the priority chain of sources.

        Tries sources in priority order, stopping early when we have
        sufficient data (description, licenses, supplier). Only continues
        to lower-priority sources if critical fields are missing.

        Args:
            purl: Parsed PackageURL object
            session: requests.Session with configured headers
            merge_results: If True, merge results from multiple sources

        Returns:
            NormalizedMetadata if any source returned data, None otherwise
        """
        return self.fetch_all([purl], session, merge_results)[0]

    def fetch_all(
        self,
        purls: List[PackageURL],
        session: requests.Session,
        merge_results: bool = True,
    ) -> List[Optional[NormalizedMetadata]]:
        """
        Fetch metadata for several packages, each as fetch_metadata does.

        One source is asked about all the packages before the next one is, so
        that it can be asked about several at a time. When the time for that is
        used up, the packages keep what was found until then and what is stored.

        Args:
            purls: Parsed PackageURL objects
            session: requests.Session with configured headers
            merge_results: If True, merge results from multiple sources

        Returns:
            For each package NormalizedMetadata, or None if no source returned data
        """
        results: List[Optional[NormalizedMetadata]] = [None] * len(purls)
        late: set[int] = set()
        excluded = _excluded(purls)

        for source in sorted(self._sources, key=lambda s: s.priority):
            due = []
            for i, purl in enumerate(purls):
                result = results[i]
                if not source.supports(purl) or (result and not merge_results):
                    continue
                if i in excluded and not getattr(source, "local", False):
                    continue

                # Stop early if we already have all core NTIA fields
                if not _still_missing(result).intersection(_CORE_FIELDS):
                    logger.debug(f"Skipping {source.name} - already have sufficient data for {purl.name}")
                    continue

                # And skip a source whose whole contribution is already present.
                # The stop above needs *all three* core fields, so a source that
                # fills only one of them was consulted whenever any of the others
                # was missing, and what it returned arrived redundant. A source
                # that declares nothing is unaffected: it is assumed to be able to
                # fill anything, which is how every source behaved before
                # `provides` existed.
                #
                # A skipped call is not merely a saved round trip. Sources cost
                # real time on a cold coordinate and several give up on
                # themselves after consecutive failures, so consulting one that
                # cannot help spends a budget that should still be there when it
                # can -- see ProvidesFields for the case this was measured on.
                if not _can_contribute(source, _still_missing(result)):
                    logger.debug(f"Skipping {source.name} for {purl.name}: it supplies only fields we already have")
                    continue

                due.append(i)

            with enriching():
                answers = self._look_up(source, [purls[i] for i in due], session)
            for i, metadata in zip(due, answers):
                if isinstance(metadata, OutOfTimeError):
                    late.add(i)
                elif metadata and metadata.has_data():
                    logger.debug(f"Fetched metadata from {source.name} for {purls[i].name}")
                    result = results[i]
                    # Merge new data into existing result
                    results[i] = result.merge(metadata) if result else metadata

        if late:
            logger.warning(
                f"The {time_limit()} seconds for enrichment are used up: {len(late)} of {len(purls)} package(s) were "
                f"not looked up in every source. Set {TIME_LIMIT_ENV_VAR} to give it more time."
            )
        return results

    def _look_up(
        self, source: DataSource, purls: List[PackageURL], session: requests.Session
    ) -> List[NormalizedMetadata | OutOfTimeError | None]:
        """What a source has on each package, from the persistent cache or by asking it.

        A source that sets ``local`` has its answers from the action itself. They
        change with its version, and are not stored to outlive it.

        A source that sets ``max_parallel`` is asked about that many packages at
        a time. Its answers are used in the order of the packages, whichever
        comes first, so when it is given up on does not depend on their timing.

        After a failure it is asked about one package at a time, each after a
        longer pause, until it answers. The packages that failed are asked for
        once more at the end.
        """
        answers: List[NormalizedMetadata | OutOfTimeError | None] = []
        unknown: deque[int] = deque()
        local = getattr(source, "local", False)
        for i, purl in enumerate(purls):
            hit, metadata = (False, None) if local else cache.get(source.name, purl.to_string())
            answers.append(metadata)
            if hit:
                logger.debug(f"Cache hit ({source.name}) for {purl.name}")
            else:
                unknown.append(i)

        total = len(unknown)
        most = max(1, min(getattr(source, "max_parallel", 1), total))
        # Each package that is being asked about, and how many failures there were before.
        asked: deque[tuple[int, int, Callable[[], Optional[NormalizedMetadata]]]] = deque()
        failed: set[int] = set()
        unanswered: dict[str, list[str]] = {}
        shown = time.monotonic()
        with ThreadPoolExecutor(most) as pool:
            while True:
                failures = _failures[source.name]
                parallel = 1 if failures or source.name in _throttled else most
                while unknown and len(asked) < parallel and failures < FAILURE_LIMIT:
                    if failures:
                        pause_after(failures)
                    i = unknown.popleft()
                    fetch = partial(source.fetch, purls[i], session)
                    asked.append((i, failures, pool.submit(fetch).result if most > 1 else fetch))
                if not asked:
                    break
                i, before, answer = asked.popleft()
                try:
                    answers[i] = self._answer(source, purls[i], answer)
                except UnansweredError as e:
                    # Coordinates nobody examined yet used to count as failures, and
                    # five of them in a row cost a run the whole source.
                    _failures[source.name] = 0
                    unanswered.setdefault(str(e), []).append(purls[i].name)
                except TransientSourceError as e:
                    throttled = isinstance(e, ThrottledError)
                    if throttled:
                        _throttled.add(source.name)
                    # One outage fails everything that is under way, and that is one failure. And a
                    # package that fails again while the source answers for others is at fault itself.
                    if before == failures and (before or throttled or i not in failed):
                        _failures[source.name] += 1
                    if throttled or i not in failed:
                        failed.add(i)
                        unknown.append(i)
                        logger.info(f"No answer from {source.name} for {purls[i].name} yet: {e}")
                    else:
                        # Deliberately not cached. A timeout or a 429 says nothing
                        # about the package, and persisting it as a miss would
                        # suppress this package's enrichment on every run until the
                        # entry expired.
                        logger.warning(f"Transient failure from {source.name} for {purls[i].name}: {e} (not cached)")
                if time.monotonic() - shown > PROGRESS_SECONDS:
                    shown = time.monotonic()
                    logger.info(f"  {source.name}: {total - len(unknown) - len(asked)}/{total} packages looked up...")

        for reason, names in unanswered.items():
            others = f" and {len(names) - 1} other package(s)" if len(names) > 1 else ""
            logger.warning(f"No answer from {source.name} for {names[0]}{others}: {reason} (not cached)")
        if unknown:
            logger.warning(
                f"{source.name} is skipped for the rest of this run after {FAILURE_LIMIT} failures in a row: "
                f"{len(unknown)} of {len(purls)} package(s) not looked up there. Other enrichment sources are unaffected."
            )
        return answers

    def _answer(
        self, source: DataSource, purl: PackageURL, answer: Callable[[], Optional[NormalizedMetadata]]
    ) -> NormalizedMetadata | OutOfTimeError | None:
        """Take the answer about one package and store it.

        Raises:
            TransientSourceError: If there is none
        """
        try:
            # Persistent cache sits here rather than in each source: this is
            # the one place every source is called, and it keys on the same
            # (source, coordinate) pair they all cache on in memory.
            #
            # Only a completed fetch is stored. Anything that raises falls
            # through to the handlers below and is never persisted, which
            # is why sources signal a timeout, connection error, 429 or 5xx
            # with TransientSourceError rather than returning None: a None
            # reaching this line is a definitive "upstream has no data for
            # this package" and is cached as such. Blurring the two would
            # let one throttled run suppress a package's enrichment until
            # the entry expired.
            metadata = answer()
            # Here and not in the sources, which may run in other threads: the audit trail
            # belongs to this one, and here it is written in the order of the packages.
            if metadata and metadata.repository_url:
                metadata.repository_url = normalize_vcs_url(metadata.repository_url)
            _failures[source.name] = 0
            if not getattr(source, "local", False):
                cache.set(source.name, purl.to_string(), metadata)
            return metadata
        except OutOfTimeError as e:
            return e
        except TransientSourceError:
            raise
        except Exception as e:
            logger.warning(f"Error fetching from {source.name} for {purl.name}: {e}")
        return None

    def list_sources(self) -> List[Dict[str, Any]]:
        """
        List all registered sources with their priorities.

        Returns:
            List of dicts with 'name' and 'priority' keys
        """
        return [{"name": s.name, "priority": s.priority} for s in sorted(self._sources, key=lambda s: s.priority)]

    def clear(self) -> None:
        """Remove all registered sources."""
        self._sources.clear()
