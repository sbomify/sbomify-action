"""The sources are public services, and one that asks for a pause gets it."""

import io
from email.utils import formatdate

import pytest
import requests

from sbomify_action._enrichment import session as session_module
from sbomify_action._enrichment.enricher import Enricher
from sbomify_action._enrichment.exceptions import TransientSourceError
from sbomify_action._enrichment.session import LONGEST_PAUSE_SECONDS, SourceSession
from sbomify_action.http_client import USER_AGENT


class _Clock:
    """Time that passes only while somebody sleeps."""

    now = 1000.0

    def monotonic(self):
        return self.now

    def sleep(self, seconds):
        self.now += seconds


@pytest.fixture
def clock(monkeypatch):
    clock = _Clock()
    monkeypatch.setattr(session_module, "time", clock)
    return clock


class _Host(requests.adapters.BaseAdapter):
    """Gives the answers in turn, each a status and headers, and keeps when it was asked."""

    def __init__(self, clock, *answers):
        super().__init__()
        self.clock, self.answers, self.asked = clock, list(answers), []

    def send(self, request, **kwargs):
        self.asked.append(self.clock.now)
        response = requests.Response()
        response.status_code, headers = self.answers.pop(0)
        response.headers.update(headers)
        response.raw, response.url, response.request = io.BytesIO(b"{}"), request.url, request
        return response

    def close(self):
        pass


def _session(host):
    session = SourceSession()
    session.mount("https://", host)
    return session


@pytest.mark.parametrize("status", [429, 503])
def test_a_host_that_asks_for_a_pause_is_asked_again_after_it(clock, status):
    host = _Host(clock, (status, {"Retry-After": "7"}), (200, {}))
    assert _session(host).get("https://a.test/1").status_code == 200
    assert host.asked == [1000, 1007]


def test_the_pause_holds_for_everything_asked_of_that_host_and_no_other(clock):
    host = _Host(clock, (429, {"Retry-After": "7"}), (429, {"Retry-After": "9"}), (200, {}), (200, {}))
    session = _session(host)
    assert session.get("https://a.test/1").status_code == 429
    assert session.get("https://b.test/1").status_code == 200
    assert session.get("https://a.test/2").status_code == 200
    assert host.asked == [1000, 1007, 1007, 1016]


def test_a_long_pause_is_kept_without_waiting_for_it(clock):
    host = _Host(clock, (429, {"Retry-After": str(LONGEST_PAUSE_SECONDS + 10)}), (200, {}))
    session = _session(host)
    assert session.get("https://a.test/1").status_code == 429
    with pytest.raises(TransientSourceError, match="left alone"):
        session.get("https://a.test/2")
    assert host.asked == [1000]
    clock.sleep(LONGEST_PAUSE_SECONDS)
    assert session.get("https://a.test/3").status_code == 200


@pytest.mark.parametrize("headers", [{}, {"Retry-After": "soon"}, {"Retry-After": formatdate(0)}])
def test_a_pause_that_is_not_stated_is_not_waited_for(clock, headers):
    host = _Host(clock, (429, headers), (200, {}))
    _session(host).get("https://a.test/1")
    assert clock.now == 1000


def test_the_sources_are_asked_with_it():
    with Enricher() as enricher:
        session = enricher._get_session()
    assert isinstance(session, SourceSession)
    assert session.headers["User-Agent"] == USER_AGENT
