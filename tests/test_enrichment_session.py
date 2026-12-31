"""The sources are public services: one that asks for a pause gets it, and one that is slow ends the wait."""

import gzip
import io
import json
import logging
import threading
import time
from email.utils import formatdate
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest
import requests
from urllib3 import HTTPResponse

from sbomify_action._enrichment import cache
from sbomify_action._enrichment import session as session_module
from sbomify_action._enrichment.enricher import Enricher
from sbomify_action._enrichment.exceptions import OutOfTimeError, TransientSourceError
from sbomify_action._enrichment.registry import SourceRegistry
from sbomify_action._enrichment.session import (
    DEFAULT_TIME_LIMIT_SECONDS,
    LONGEST_PAUSE_SECONDS,
    TIME_LIMIT_ENV_VAR,
    SourceSession,
    enriching,
)
from sbomify_action._enrichment.sources import DepsDevSource, LicenseDBSource, PURLSource
from sbomify_action.enrichment import enrich_sbom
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


def _body(content):
    return HTTPResponse(io.BytesIO(content), preload_content=False)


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
        response.raw, response.url, response.request = _body(b"{}"), request.url, request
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


# --- the time for all of it ------------------------------------------------


class _SlowHost(_Host):
    """Has something to say about every package, and takes a while for it."""

    def __init__(self, clock, seconds):
        super().__init__(clock)
        self.seconds = seconds

    def send(self, request, **kwargs):
        self.answers.append((200, {}))
        response = super().send(request, **kwargs)
        self.clock.sleep(self.seconds)
        response.raw = _body(b'{"licenses": ["MIT"]}')
        return response


@pytest.fixture
def enrich(tmp_path, monkeypatch, caplog):
    """Enrich a document of *names*. Gives the licence of each and the warnings about time."""
    monkeypatch.setenv("SBOMIFY_CACHE_DIR", str(tmp_path))
    monkeypatch.delenv("SBOMIFY_ENRICHMENT_CACHE")
    # One at a time, so that every request has its own place on the clock.
    monkeypatch.setattr(DepsDevSource, "max_parallel", 1)
    cache.close()

    def enrich(host, *names, type="npm"):
        registry = SourceRegistry()
        for source in (LicenseDBSource(cache_dir=tmp_path), DepsDevSource(), PURLSource()):
            registry.register(source)
        monkeypatch.setattr("sbomify_action._enrichment.enricher.create_default_registry", lambda: registry)
        monkeypatch.setattr("sbomify_action._enrichment.enricher.SourceSession", lambda: _session(host))
        components = [{"type": "library", "name": name, "purl": f"pkg:{type}/{name}@1"} for name in names]
        document = {"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1, "components": components}
        path = tmp_path / "sbom.json"
        path.write_text(json.dumps(document), encoding="utf-8")
        caplog.clear()
        with caplog.at_level(logging.WARNING):
            enrich_sbom(str(path), str(path))
        written = json.loads(path.read_text(encoding="utf-8"))["components"]
        found = {component["name"]: bool(component.get("licenses")) for component in written}
        return found, [record.message for record in caplog.records if "seconds for enrichment" in record.message]

    yield enrich
    cache.close()


def test_a_run_ends_with_what_it_has_when_the_time_is_used_up(enrich, clock, monkeypatch):
    monkeypatch.setenv(TIME_LIMIT_ENV_VAR, "25")
    host = _SlowHost(clock, 10)
    found, warnings = enrich(host, "a", "b", "c", "d", "e")

    # The third answer came too late, and there was no time to ask for the others.
    assert len(host.asked) == 3
    assert found == {"a": True, "b": True, "c": False, "d": False, "e": False}
    assert warnings == [
        "The 25 seconds for enrichment are used up: 3 of 5 package(s) were not looked up in every source. "
        "Set SBOMIFY_ENRICHMENT_TIME_LIMIT to give it more time."
    ]
    assert cache.get("deps.dev", "pkg:npm/b@1")[0]
    assert not any(cache.get("deps.dev", f"pkg:npm/{name}@1")[0] for name in "cde")

    # It is one limit for all documents of a run, and what is stored needs no time.
    found, warnings = enrich(host, "b", "f")
    assert len(host.asked) == 3
    assert found == {"b": True, "f": False}
    assert "1 of 2 package(s)" in warnings[0]


def test_no_time_at_all_asks_nobody(enrich, clock, monkeypatch):
    monkeypatch.setenv(TIME_LIMIT_ENV_VAR, "0")
    host = _SlowHost(clock, 1)
    found, warnings = enrich(host, "alpine/a", "alpine/b", type="apk")
    assert host.asked == []
    assert found == {"alpine/a": False, "alpine/b": False}
    assert "2 of 2 package(s)" in warnings[0]


def test_a_run_within_the_time_says_nothing_about_it(enrich, clock):
    host = _SlowHost(clock, 10)
    found, warnings = enrich(host, "a", "b", "c")
    assert found == {"a": True, "b": True, "c": True}
    assert warnings == []


@pytest.mark.parametrize("raw", ["", "soon", "-1"])
def test_a_limit_that_is_none_is_the_usual_one(monkeypatch, raw):
    monkeypatch.setenv(TIME_LIMIT_ENV_VAR, raw)
    assert session_module.time_left() == DEFAULT_TIME_LIMIT_SECONDS


@pytest.mark.parametrize("path", ["/plain", "/gzip", "/moved"])
def test_an_answer_that_comes_slowly_is_not_read_to_the_end(monkeypatch, path):
    """Each piece comes before the timeout of the request, so that does not end it."""
    body = gzip.compress(bytes(range(100))) if path == "/gzip" else b" " * 100
    sent = []

    class _Slow(BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(302 if self.path == "/moved" else 200)
            self.send_header("Location", "/plain")
            self.send_header("Content-Encoding", "gzip" if self.path == "/gzip" else "identity")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            try:
                for i in range(len(body)):
                    self.wfile.write(body[i : i + 1])
                    sent.append(self.path)
                    time.sleep(0.05)
            except OSError:
                pass  # Nobody listens any more, which is the point.

        def log_message(self, *args):
            pass

    monkeypatch.setenv(TIME_LIMIT_ENV_VAR, "1")
    with ThreadingHTTPServer(("127.0.0.1", 0), _Slow) as server:
        threading.Thread(target=server.serve_forever, daemon=True).start()
        with enriching(), SourceSession() as session, pytest.raises(OutOfTimeError):
            session.get(f"http://127.0.0.1:{server.server_port}{path}", timeout=5)
        received = list(sent)
        server.shutdown()
    assert 0 < len(received) < len(body)
    assert set(received) == {path}


def test_a_pause_is_not_longer_than_the_time_that_is_left(clock, monkeypatch):
    monkeypatch.setenv(TIME_LIMIT_ENV_VAR, "20")
    host = _Host(clock, (429, {"Retry-After": "50"}))
    with enriching(), pytest.raises(OutOfTimeError):
        _session(host).get("https://a.test/1")
    assert clock.now == 1020
