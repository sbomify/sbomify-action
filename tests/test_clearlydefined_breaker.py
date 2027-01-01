"""An unharvested coordinate is an answer, not a sign the service is unwell.

ClearlyDefined never 404s. A coordinate it has not examined comes back as an
empty definition, which clearly-cached reports as ``harvested: false``. That
used to raise a TransientSourceError *and* count towards the circuit breaker,
so five sparsely-covered packages in a row disabled the source for the whole
run -- including for every well-covered package that came after.

Measured across 251 projects, twice: clearlydefined contributed zero fields,
while `dotnet/runtime` alone logged 278 "skipped after 5 consecutive" lines.
The service was healthy throughout -- probed directly, clearly-cached returns
a declared MIT licence for `nuget/Newtonsoft.Json@13.0.3` in under a second,
which is one of the packages that run failed to enrich.

The breaker still exists, and still trips on the things it is for: 5xx, 429,
timeouts, and bodies that cannot be read.
"""

import itertools
from unittest.mock import Mock

import pytest
from packageurl import PackageURL

from sbomify_action._enrichment.registry import FAILURE_LIMIT, SourceRegistry
from sbomify_action._enrichment.sources.clearlydefined import ClearlyDefinedSource, clear_cache

UNHARVESTED = {"declared": None, "parties": [], "homepage": None, "source_url": None, "harvested": False}
HARVESTED = {
    "declared": "MIT",
    "parties": [],
    "homepage": None,
    "source_url": None,
    "harvested": True,
}


@pytest.fixture
def ask():
    """Look *times* packages up, and give how often the service was asked and the last result."""
    clear_cache()
    registry = SourceRegistry()
    registry.register(ClearlyDefinedSource())
    numbers = itertools.count()

    def ask(payload, status=200, times=1):
        session = Mock()
        session.get.return_value = Mock(status_code=status, **{"json.return_value": payload})
        for _ in range(times):
            result = registry.fetch_metadata(PackageURL.from_string(f"pkg:nuget/Package{next(numbers)}@1.0.0"), session)
        return session.get.call_count, result

    yield ask
    clear_cache()


def test_unharvested_coordinates_do_not_open_the_breaker(ask):
    """Well past the limit, and the source is still willing to be asked."""
    assert ask(UNHARVESTED, times=FAILURE_LIMIT * 3) == (FAILURE_LIMIT * 3, None)


def test_a_harvested_package_after_many_unharvested_ones_still_answers(ask):
    """The case that cost a whole run.

    A .NET repository is mostly coordinates ClearlyDefined has never examined,
    with the occasional well-known package among them. Under the old counting
    the well-known one arrived after the breaker had already latched.
    """
    ask(UNHARVESTED, times=FAILURE_LIMIT * 2)
    asked, result = ask(HARVESTED)
    assert asked == 1
    assert result.licenses == ["MIT"]


@pytest.mark.parametrize("status", [429, 500, 503])
def test_the_breaker_still_trips_on_service_failures(ask, status):
    """What the breaker is actually for is unchanged."""
    assert ask({}, status=status, times=FAILURE_LIMIT * 2) == (FAILURE_LIMIT, None)
    # For the rest of the run, also if the service would answer again.
    assert ask(HARVESTED) == (0, None)


def test_a_body_that_cannot_be_read_still_counts(ask):
    """A service answering with nonsense is worth backing off from.

    Distinct from an unharvested coordinate, which is a coherent answer that
    happens to say "not yet".
    """
    assert ask({"declared": {"unexpected": "shape"}, "harvested": True}, times=FAILURE_LIMIT * 2)[0] == FAILURE_LIMIT


@pytest.mark.parametrize(
    "answer",
    [{"payload": None, "status": 404}, {"payload": UNHARVESTED}, {"payload": {}, "status": 400}],
    ids=["not found", "unharvested", "not understood"],
)
def test_an_answer_clears_an_earlier_failure_streak(ask, answer):
    """Responding is evidence of health, whatever the package is worth.

    Otherwise a run of real failures stays armed while the service is
    demonstrably answering again, and the next single failure trips a breaker
    that should have been reset.
    """
    # Each is asked for twice, so this is one failure short of the limit.
    ask({}, status=503, times=(FAILURE_LIMIT - 1) // 2)
    ask(**answer)
    assert ask({}, status=503, times=FAILURE_LIMIT * 2)[0] == FAILURE_LIMIT


@pytest.mark.parametrize("bad", ["false", 0, 1, None, []])
def test_a_non_boolean_harvested_flag_is_malformed_not_unharvested(ask, bad, caplog):
    """It says the body is unreadable, which is a service problem.

    Classifying it as "not yet harvested" would exempt it from the breaker now
    that unharvested coordinates do not count, and would report a garbled
    response as a coverage gap.
    """
    assert ask(dict(HARVESTED, harvested=bad), times=FAILURE_LIMIT * 2)[0] == FAILURE_LIMIT
    assert "not yet harvested" not in caplog.text
