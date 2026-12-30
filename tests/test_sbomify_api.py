"""Tests for sbomify_action.sbomify_api.SbomifyApiClient."""

from __future__ import annotations

import gzip
import json
import logging
import random
import threading
import time
from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from email.utils import format_datetime
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock

import pytest
import requests

from sbomify_action._upload.destinations.sbomify import SbomifyDestination
from sbomify_action._upload.documents import DocumentUploadInput, upload_document
from sbomify_action._upload.protocol import UploadInput
from sbomify_action.exceptions import APIError, AuthError, PlanLimitError
from sbomify_action.sbomify_api import SbomifyApiClient


class _FakeResponse:
    """Minimal stand-in for requests.Response."""

    def __init__(
        self,
        status_code: int = 200,
        json_data: Any = None,
        text: str = "",
        headers: dict[str, str] | None = None,
    ) -> None:
        self.status_code = status_code
        self._json = json_data
        self.text = text
        self.headers = headers or {}
        self.history: list[Any] = []

    @property
    def ok(self) -> bool:
        return 200 <= self.status_code < 300

    def json(self) -> Any:
        if isinstance(self._json, Exception):
            raise self._json
        if self._json is None:
            raise ValueError("no JSON body")
        return self._json


def _client_with(responses: list[_FakeResponse]) -> tuple[SbomifyApiClient, MagicMock]:
    """Build a SbomifyApiClient whose Session yields the given responses in order."""
    session = MagicMock(spec=requests.Session)
    session.request = MagicMock(side_effect=responses)
    client = SbomifyApiClient("https://api.test", "token", session=session)
    return client, session


# ----------------------------------------------------------------------
# plumbing


def test_request_strips_trailing_slash() -> None:
    session = MagicMock(spec=requests.Session)
    session.request = MagicMock(return_value=_FakeResponse(200, {}))
    client = SbomifyApiClient("https://api.test/", "tok", session=session)
    client._request("GET", "/x")
    args, kwargs = session.request.call_args
    # session.request is called as (method, url, ...kwargs) — check both positions.
    url = kwargs.get("url", args[1] if len(args) > 1 else None)
    assert url == "https://api.test/x"


def test_request_401_raises_auth_error() -> None:
    client, _ = _client_with([_FakeResponse(401, {"detail": "bad token"})])
    with pytest.raises(AuthError):
        client._request("GET", "/anything")


def test_request_connection_error_raises_api_error() -> None:
    session = MagicMock(spec=requests.Session)
    session.request = MagicMock(side_effect=requests.exceptions.ConnectionError("boom"))
    client = SbomifyApiClient("https://api.test", "tok", session=session)
    with pytest.raises(APIError, match="connect"):
        client._request("GET", "/x")


def test_request_timeout_raises_api_error() -> None:
    session = MagicMock(spec=requests.Session)
    session.request = MagicMock(side_effect=requests.exceptions.Timeout("slow"))
    client = SbomifyApiClient("https://api.test", "tok", session=session)
    with pytest.raises(APIError, match="timed out"):
        client._request("GET", "/x")


# ----------------------------------------------------------------------
# a busy server: 429 and 503


@pytest.fixture
def waits(monkeypatch: pytest.MonkeyPatch) -> list[float]:
    """Record the waits instead of sleeping them, with the jitter at zero."""
    slept: list[float] = []
    monkeypatch.setattr(time, "sleep", slept.append)
    monkeypatch.setattr(random, "uniform", lambda low, high: low)
    return slept


def _busy(status: int = 503, retry_after: str | None = "5") -> _FakeResponse:
    headers = {} if retry_after is None else {"Retry-After": retry_after}
    return _FakeResponse(status, {"detail": "The server is busy."}, headers=headers)


@pytest.mark.parametrize("status", [429, 503])
def test_busy_answer_is_retried_after_the_time_asked_for(status: int, waits: list[float]) -> None:
    client, session = _client_with([_busy(status), _busy(status, "7"), _FakeResponse(201, {"id": "s1"})])
    response = client.upload_sbom("c1", b"{}")
    assert response.json() == {"id": "s1"}
    assert waits == [5, 7]
    first, *others = session.request.call_args_list
    assert others == [first, first]


def test_retry_after_as_a_date(waits: list[float]) -> None:
    when = format_datetime(datetime.now(UTC) + timedelta(seconds=30), usegmt=True)
    client, _ = _client_with([_busy(retry_after=when), _FakeResponse(201, {})])
    assert client.upload_sbom("c1", b"{}").ok
    assert len(waits) == 1
    assert 25 < waits[0] <= 30


def test_retry_after_in_the_past_means_now(waits: list[float]) -> None:
    client, _ = _client_with([_busy(retry_after="Wed, 21 Oct 2015 07:28:00 GMT"), _FakeResponse(201, {})])
    assert client.upload_sbom("c1", b"{}").ok
    assert waits == [0]


@pytest.mark.parametrize("header", [None, "", "soon", "1.5", "Thu, 01 Jan 2099 00:00:00 +999999999999999999999"])
def test_without_a_usable_retry_after_the_wait_doubles(header: str | None, waits: list[float]) -> None:
    client, _ = _client_with([_busy(retry_after=header)] * 3 + [_FakeResponse(201, {})])
    assert client.upload_sbom("c1", b"{}").ok
    assert waits == [5, 10, 20]


def test_jitter_is_added_to_retry_after_and_grows(waits: list[float], monkeypatch: pytest.MonkeyPatch) -> None:
    """Every job is told the same Retry-After, so the spread has to come from here."""
    monkeypatch.setattr(random, "uniform", lambda low, high: high)
    client, _ = _client_with([_busy()] * 3 + [_FakeResponse(201, {})])
    assert client.upload_sbom("c1", b"{}").ok
    assert waits == [5 + 5, 5 + 10, 5 + 20]


def test_a_server_that_stays_busy_is_reported_after_four_retries(waits: list[float]) -> None:
    client, session = _client_with([_busy()] * 10)
    assert client.upload_sbom("c1", b"{}").status_code == 503
    assert session.request.call_count == 5
    assert waits == [5, 5, 5, 5]


def test_a_long_retry_after_is_capped_and_so_is_the_total(
    waits: list[float], monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """With any jitter at all, a third minute no longer fits. The log says why there is no third retry."""
    monkeypatch.setattr(random, "uniform", lambda low, high: high / 5)
    client, _ = _client_with([_busy(429, "86400")] * 10)
    with caplog.at_level(logging.WARNING, logger="sbomify_action"):
        assert client.upload_sbom("c1", b"{}").status_code == 429
    assert waits == [60 + 1, 60 + 2]
    assert caplog.messages[-1] == (
        "sbomify is still busy (HTTP 429). Not retrying: 123s of waiting are used up, "
        "and 64s more would pass the limit of 180s."
    )


def test_requests_in_one_outage_share_the_total_wait(waits: list[float]) -> None:
    """A run can make a request or more per package, and carry on past a failure."""
    client, session = _client_with([_busy(429, "60")] * 9 + [_FakeResponse(200, {}), _busy(), _FakeResponse(200, {})])
    for _ in range(6):
        assert client._request("GET", "/x").status_code == 429
    assert waits == [60, 60, 60]
    assert session.request.call_count == 9

    # Another answer ends the outage, and the next one gets the whole wait again.
    assert client._request("GET", "/x").ok
    assert client._request("GET", "/x").ok
    assert waits == [60, 60, 60, 5]


def test_refused_uploads_share_the_total_wait_although_other_calls_succeed(waits: list[float]) -> None:
    """A Yocto run over the upload limit: the metadata call before each upload is answered."""
    client, session = _client_with([])
    session.request.side_effect = lambda method, url, **_: (
        _FakeResponse(200, {}) if method == "GET" else _busy(429, "3600")
    )
    for _ in range(20):
        client.get_augmentation_meta("c1")
        assert client.upload_sbom("c1", b"{}").status_code == 429
    assert waits == [60, 60, 60]


def test_an_upload_can_wait_although_another_call_gave_up(waits: list[float]) -> None:
    """Augmentation carries on without the metadata, and the upload must still get its retries."""
    client, _ = _client_with([_busy(429, "60")] * 5 + [_FakeResponse(201, {})])
    with pytest.raises(APIError):
        client.get_augmentation_meta("c1")
    assert client.upload_sbom("c1", b"{}").ok
    assert waits == [60, 60, 60, 60]


def test_waits_in_another_thread_do_not_count(waits: list[float]) -> None:
    """The wizard registers its components side by side, so the waits overlap and do not add up."""
    client, _ = _client_with([_busy(429, "60")] * 5 + [_FakeResponse(200, {})])
    assert client._request("GET", "/x").status_code == 429
    with ThreadPoolExecutor(1) as pool:
        assert pool.submit(client._request, "GET", "/x").result().ok
    assert waits == [60, 60, 60, 60]


@pytest.mark.parametrize("status", [400, 403, 404, 408, 409, 413, 500, 502, 504])
def test_other_statuses_are_not_retried(status: int, waits: list[float]) -> None:
    client, session = _client_with([_FakeResponse(status, {}, headers={"Retry-After": "5"})])
    assert client.upload_sbom("c1", b"{}").status_code == status
    assert session.request.call_count == 1
    assert waits == []


def test_a_lost_connection_is_not_retried(waits: list[float]) -> None:
    """The server may have stored the file before the connection went."""
    client, session = _client_with([_busy(), requests.exceptions.ConnectionError("boom"), _FakeResponse(201, {})])
    with pytest.raises(APIError, match="connect"):
        client.upload_sbom("c1", b"{}")
    assert session.request.call_count == 2


def test_each_wait_is_one_log_line(waits: list[float], caplog: pytest.LogCaptureFixture) -> None:
    client, _ = _client_with([_busy(503, "5"), _busy(429, "12"), _FakeResponse(201, {})])
    with caplog.at_level(logging.INFO, logger="sbomify_action"):
        client.upload_sbom("c1", b"{}")
    assert [r.getMessage() for r in caplog.records] == [
        "sbomify is busy (HTTP 503). Waiting 5s before retry 1 of 4.",
        "sbomify is busy (HTTP 429). Waiting 12s before retry 2 of 4.",
    ]


@pytest.mark.parametrize(("status", "warned"), [(503, True), (429, False), (None, False)])
def test_a_duplicate_after_a_503_says_it_may_be_our_own(
    status: int | None, warned: bool, waits: list[float], caplog: pytest.LogCaptureFixture, tmp_path: Path
) -> None:
    """It stays a duplicate, since nothing tells whose copy the server holds."""
    sbom = tmp_path / "sbom.json"
    sbom.write_text("{}")
    duplicate = _FakeResponse(409, {"error_code": "DUPLICATE_ARTIFACT", "detail": "already exists"})
    client, session = _client_with([*([_busy(status)] if status else []), duplicate])
    with pytest.MonkeyPatch.context() as patch, caplog.at_level(logging.WARNING, logger="sbomify_action"):
        patch.setattr(requests, "Session", lambda: session)
        result = SbomifyDestination("tok", "c1", "https://api.test").upload(UploadInput(str(sbom), "cyclonedx"))
    assert session.request.call_count == (2 if status else 1)
    assert not result.success
    assert result.error_code == "DUPLICATE_ARTIFACT"
    assert ("That try may have stored it" in caplog.text) is warned


def test_a_release_tag_that_exists_after_a_503_is_no_warning(
    waits: list[float], caplog: pytest.LogCaptureFixture
) -> None:
    client, _ = _client_with([_busy(), _FakeResponse(409, {"error_code": "DUPLICATE_ARTIFACT"})])
    with caplog.at_level(logging.WARNING, logger="sbomify_action"):
        client.tag_sbom_with_release("s1", "r1")
    assert caplog.messages == ["sbomify is busy (HTTP 503). Waiting 5s before retry 1 of 4."]


@pytest.fixture
def busy_once_server() -> Iterator[tuple[str, list[bytes]]]:
    """A server that reads every body whole, answers the first with 503 and the rest with 201."""
    bodies: list[bytes] = []

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self) -> None:
            bodies.append(self.rfile.read(int(self.headers["Content-Length"])))
            answer = b'{"id": "stored"}'
            self.send_response(503 if len(bodies) == 1 else 201)
            self.send_header("Retry-After", "5")
            self.send_header("Content-Length", str(len(answer)))
            self.end_headers()
            self.wfile.write(answer)

        def log_message(self, *args: Any) -> None:
            pass

    server = HTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield f"http://127.0.0.1:{server.server_port}", bodies
    server.shutdown()
    thread.join()
    server.server_close()


def test_an_sbom_is_sent_again_in_full(
    busy_once_server: tuple[str, list[bytes]], waits: list[float], tmp_path: Path
) -> None:
    url, bodies = busy_once_server
    sbom = tmp_path / "sbom.json"
    sbom.write_text(json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.6", "x": "a" * 2_000_000}))
    result = SbomifyDestination("tok", "c1", url).upload(UploadInput(str(sbom), "cyclonedx"))
    assert result.sbom_id == "stored"
    assert waits == [5]
    assert [gzip.decompress(body) for body in bodies] == [sbom.read_bytes()] * 2


def test_a_document_is_sent_again_in_full(
    busy_once_server: tuple[str, list[bytes]], waits: list[float], tmp_path: Path
) -> None:
    url, bodies = busy_once_server
    document = tmp_path / "report.pdf"
    document.write_bytes(random.randbytes(3_000_000))
    result = upload_document(DocumentUploadInput(str(document)), token="tok", component_id="c1", api_base_url=url)
    assert result.document_id == "stored"
    assert waits == [5]
    assert [document.read_bytes() in body for body in bodies] == [True, True]


# ----------------------------------------------------------------------
# whoami


def test_whoami_success() -> None:
    client, _ = _client_with([_FakeResponse(200, {"items": []})])
    client.whoami()


def test_whoami_401() -> None:
    client, _ = _client_with([_FakeResponse(401)])
    with pytest.raises(AuthError):
        client.whoami()


def test_whoami_500_raises_api_error() -> None:
    client, _ = _client_with([_FakeResponse(500, text="boom")])
    with pytest.raises(APIError, match="authenticate"):
        client.whoami()


# ----------------------------------------------------------------------
# pagination


def test_paginate_stops_on_pagination_has_next_false() -> None:
    client, session = _client_with(
        [
            _FakeResponse(
                200,
                {
                    "items": [{"id": "a"}, {"id": "b"}],
                    "pagination": {"has_next": False},
                },
            ),
        ]
    )
    items = list(client._paginate("/x"))
    assert [i["id"] for i in items] == ["a", "b"]
    assert session.request.call_count == 1


def test_paginate_walks_multiple_pages() -> None:
    client, session = _client_with(
        [
            _FakeResponse(200, {"items": [{"id": "a"}], "next": "page2"}),
            _FakeResponse(200, {"items": [{"id": "b"}], "next": None}),
        ]
    )
    items = list(client._paginate("/x"))
    assert [i["id"] for i in items] == ["a", "b"]
    assert session.request.call_count == 2


def test_paginate_stops_on_empty_page() -> None:
    client, _ = _client_with(
        [
            _FakeResponse(200, {"items": [{"id": "a"}]}),
            _FakeResponse(200, {"items": []}),
        ]
    )
    items = list(client._paginate("/x"))
    assert [i["id"] for i in items] == ["a"]


def test_paginate_handles_bare_list_response() -> None:
    client, _ = _client_with(
        [
            _FakeResponse(200, [{"id": "a"}]),
            _FakeResponse(200, []),
        ]
    )
    items = list(client._paginate("/x"))
    assert [i["id"] for i in items] == ["a"]


def test_paginate_invalid_json_raises() -> None:
    client, _ = _client_with([_FakeResponse(200, json_data=ValueError("bad"))])
    with pytest.raises(APIError, match="invalid JSON"):
        list(client._paginate("/x", error_context="list components"))


# ----------------------------------------------------------------------
# components


def test_iter_components_yields_each_item() -> None:
    client, _ = _client_with(
        [_FakeResponse(200, {"items": [{"id": "1"}, {"id": "2"}], "pagination": {"has_next": False}})]
    )
    items = list(client.iter_components())
    assert [i["id"] for i in items] == ["1", "2"]


def test_list_components_by_name() -> None:
    client, _ = _client_with(
        [
            _FakeResponse(
                200,
                {
                    "items": [{"id": "1", "name": "alpha"}, {"id": "2", "name": "beta"}],
                    "pagination": {"has_next": False},
                },
            )
        ]
    )
    assert client.list_components_by_name() == {"alpha": "1", "beta": "2"}


def test_get_component_id_by_name_finds_match() -> None:
    client, _ = _client_with(
        [
            _FakeResponse(
                200,
                {
                    "items": [{"id": "1", "name": "alpha"}, {"id": "2", "name": "beta"}],
                    "pagination": {"has_next": False},
                },
            )
        ]
    )
    assert client.get_component_id_by_name("beta") == "2"


def test_get_component_id_by_name_returns_none_when_missing() -> None:
    client, _ = _client_with(
        [_FakeResponse(200, {"items": [{"id": "1", "name": "alpha"}], "pagination": {"has_next": False}})]
    )
    assert client.get_component_id_by_name("missing") is None


def test_create_component_success() -> None:
    client, _ = _client_with([_FakeResponse(201, {"id": "new-id", "name": "foo"})])
    comp_id, was_created = client.create_component("foo", component_type="bom")
    assert comp_id == "new-id"
    assert was_created is True


def test_create_component_rejects_invalid_type_without_request() -> None:
    """A component_type the backend doesn't accept (e.g. the old "sbom"
    literal) must fail fast client-side with a clear ValueError, never
    reaching the network to come back as an opaque 422."""
    client, session = _client_with([])
    with pytest.raises(ValueError, match="Invalid component_type 'sbom'"):
        client.create_component("foo", component_type="sbom")
    session.request.assert_not_called()


def test_create_component_recovers_from_duplicate_name() -> None:
    client, _ = _client_with(
        [
            _FakeResponse(400, {"error_code": "DUPLICATE_NAME", "detail": "exists"}),
            _FakeResponse(
                200,
                {"items": [{"id": "existing-id", "name": "foo"}], "pagination": {"has_next": False}},
            ),
        ]
    )
    comp_id, was_created = client.create_component("foo", component_type="bom")
    assert comp_id == "existing-id"
    assert was_created is False


def test_create_component_plan_limit() -> None:
    client, _ = _client_with([_FakeResponse(403, {"detail": "maximum components reached"})])
    with pytest.raises(PlanLimitError):
        client.create_component("foo", component_type="bom")


def test_create_component_403_validation_list_is_not_plan_limit() -> None:
    """A 403 whose detail is a pydantic *list* (not the plain plan-limit
    string) must raise APIError — even when the collapsed message contains
    the word 'maximum' (eg a max-length validation error). Plan-limit
    detection keys off the raw string detail, not the cleaned text, so this
    can't be misclassified as a PlanLimitError."""
    client, _ = _client_with(
        [
            _FakeResponse(
                403,
                {
                    "detail": [
                        {
                            "type": "string_too_long",
                            "loc": ["body", "payload", "name"],
                            "msg": "String should have at most 255 characters (maximum length)",
                        }
                    ]
                },
            )
        ]
    )
    with pytest.raises(APIError) as exc:
        client.create_component("foo", component_type="bom")
    assert not isinstance(exc.value, PlanLimitError)
    # The readable message is still surfaced.
    assert "name:" in str(exc.value)


def test_clean_validation_error_collapses_pydantic_list() -> None:
    """A pydantic/django-ninja 422 'detail' (list of per-field error dicts)
    collapses to readable '<field>: <msg>' text instead of a raw repr dump."""
    detail = [
        {
            "type": "enum",
            "loc": ["body", "payload", "component_type"],
            "msg": "Input should be 'document' or 'bom'",
            "ctx": {"expected": "'document' or 'bom'"},
        }
    ]
    cleaned = SbomifyApiClient._clean_validation_error(detail)
    assert cleaned == "component_type: Input should be 'document' or 'bom'"


def test_clean_validation_error_passthrough_and_none() -> None:
    assert SbomifyApiClient._clean_validation_error("plain message") == "plain message"
    assert SbomifyApiClient._clean_validation_error(None) is None
    assert SbomifyApiClient._clean_validation_error([]) is None


def test_create_component_422_renders_clean_detail() -> None:
    """An unexpected 422 (non-DUPLICATE_NAME) surfaces readable text in the
    raised APIError — not a raw Python dict repr."""
    client, _ = _client_with(
        [
            _FakeResponse(
                422,
                {
                    "detail": [
                        {
                            "type": "enum",
                            "loc": ["body", "payload", "component_type"],
                            "msg": "Input should be 'document' or 'bom'",
                        }
                    ]
                },
            )
        ]
    )
    with pytest.raises(APIError) as exc:
        client.create_component("foo", component_type="bom")
    message = str(exc.value)
    assert "component_type: Input should be 'document' or 'bom'" in message
    assert "{'type'" not in message  # no raw dict repr leaked to the user


def test_get_or_create_component_uses_cache() -> None:
    client, session = _client_with([])
    cache = {"foo": "cached-id"}
    comp_id, created = client.get_or_create_component("foo", cache, component_type="bom")
    assert comp_id == "cached-id"
    assert created is False
    session.request.assert_not_called()


def test_patch_component() -> None:
    client, _ = _client_with([_FakeResponse(200, {"id": "x", "visibility": "public"})])
    result = client.patch_component("x", visibility="public")
    assert result["visibility"] == "public"


def test_patch_component_visibility_swallows_errors() -> None:
    client, _ = _client_with([_FakeResponse(500)])
    # Should not raise — visibility is best-effort.
    client.patch_component_visibility("x", "public")


def test_get_augmentation_meta() -> None:
    client, _ = _client_with([_FakeResponse(200, {"supplier": {"name": "Acme"}})])
    meta = client.get_augmentation_meta("comp-1")
    assert meta == {"supplier": {"name": "Acme"}}


def test_get_augmentation_meta_404_raises() -> None:
    client, _ = _client_with([_FakeResponse(404, {"detail": "no such component"})])
    with pytest.raises(APIError):
        client.get_augmentation_meta("comp-1")


# ----------------------------------------------------------------------
# products


def test_list_products_paginates() -> None:
    client, _ = _client_with(
        [
            _FakeResponse(
                200,
                {"items": [{"id": "p1", "name": "First"}], "pagination": {"has_next": False}},
            )
        ]
    )
    products = client.list_products()
    assert products[0]["id"] == "p1"


def test_create_product() -> None:
    """The thin wrapper stays backward-compatible: returns the product dict."""
    client, _ = _client_with([_FakeResponse(201, {"id": "p1", "name": "X"})])
    product = client.create_product("X")
    assert product["id"] == "p1"


def test_get_or_create_product_creates() -> None:
    client, _ = _client_with([_FakeResponse(201, {"id": "p1", "name": "X"})])
    product, was_created = client.get_or_create_product("X")
    assert product["id"] == "p1"
    assert was_created is True


def test_get_or_create_product_recovers_from_duplicate_name() -> None:
    """A DUPLICATE_NAME rejection resolves to the existing product — the
    retry-after-partial-apply path (product created, later step failed)
    must reuse the product instead of dead-ending on the duplicate."""
    client, _ = _client_with(
        [
            _FakeResponse(400, {"error_code": "DUPLICATE_NAME", "detail": "exists"}),
            _FakeResponse(
                200,
                {"items": [{"id": "p-existing", "name": "X"}], "pagination": {"has_next": False}},
            ),
        ]
    )
    product, was_created = client.get_or_create_product("X")
    assert product["id"] == "p-existing"
    assert was_created is False


def test_get_or_create_product_reraises_when_not_found() -> None:
    """A non-duplicate create failure with no matching existing product
    must re-raise, not silently swallow the error."""
    client, _ = _client_with(
        [
            _FakeResponse(500, {"detail": "boom"}),
            _FakeResponse(200, {"items": [], "pagination": {"has_next": False}}),
        ]
    )
    with pytest.raises(APIError):
        client.get_or_create_product("X")


def test_get_or_create_product_propagates_plan_limit() -> None:
    """A plan-limit failure is not a name collision — it must propagate as
    PlanLimitError, not get masked by a name lookup."""
    client, _ = _client_with(
        [_FakeResponse(403, {"detail": "maximum products reached", "error_code": "BILLING_LIMIT_EXCEEDED"})]
    )
    with pytest.raises(PlanLimitError) as exc:
        client.get_or_create_product("X")
    assert exc.value.resource == "product"


def test_create_product_plan_limit_is_clean_and_typed() -> None:
    """The plan-limit 403 raises PlanLimitError tagged with the resource,
    and the message carries the human detail without the status code."""
    detail = "You have reached the maximum 1 products allowed by your plan. You currently have 1 products."
    client, _ = _client_with([_FakeResponse(403, {"detail": detail, "error_code": "BILLING_LIMIT_EXCEEDED"})])
    with pytest.raises(PlanLimitError) as exc:
        client.create_product("Notipus")
    assert exc.value.resource == "product"
    message = str(exc.value)
    assert detail in message
    assert "[403]" not in message


def test_create_component_plan_limit_is_clean_and_typed() -> None:
    client, _ = _client_with([_FakeResponse(403, {"detail": "maximum components reached"})])
    with pytest.raises(PlanLimitError) as exc:
        client.create_component("foo", component_type="bom")
    assert exc.value.resource == "component"
    assert "[403]" not in str(exc.value)


def test_create_component_plan_limit_non_string_detail_stays_clean() -> None:
    """A BILLING_LIMIT_EXCEEDED 403 whose detail is a structured list (not a
    plain string) must not leak the raw repr or the status code into the
    user-facing message — it falls back to a generic human sentence."""
    client, _ = _client_with(
        [
            _FakeResponse(
                403,
                {"detail": [{"msg": "limit"}], "error_code": "BILLING_LIMIT_EXCEEDED"},
            )
        ]
    )
    with pytest.raises(PlanLimitError) as exc:
        client.create_component("foo", component_type="bom")
    message = str(exc.value)
    assert exc.value.resource == "component"
    assert "[403]" not in message
    assert "{'msg'" not in message and "[{" not in message
    assert "your plan's component limit has been reached" in message


def test_attach_components_unions_existing() -> None:
    client, session = _client_with(
        [
            _FakeResponse(200, {"id": "p1", "component_ids": ["c1"]}),
            _FakeResponse(200, {"id": "p1"}),
        ]
    )
    client.attach_components_to_product("p1", ["c2", "c1"])
    patch_call = session.request.call_args_list[1]
    assert patch_call.kwargs["json"] == {"component_ids": ["c1", "c2"]}


def test_attach_components_noop_when_already_attached() -> None:
    client, session = _client_with([_FakeResponse(200, {"id": "p1", "component_ids": ["c1"]})])
    client.attach_components_to_product("p1", ["c1"])
    # Only the GET should have fired — the PATCH must be skipped.
    assert session.request.call_count == 1


def test_attach_components_empty_input_is_noop() -> None:
    client, session = _client_with([])
    client.attach_components_to_product("p1", [])
    session.request.assert_not_called()


# ----------------------------------------------------------------------
# contact profiles


def test_list_contact_profiles_404_returns_empty() -> None:
    client, _ = _client_with([_FakeResponse(404)])
    assert client.list_contact_profiles("acme-team") == []


def test_list_contact_profiles_403_raises_forbidden() -> None:
    """A 403 raises the typed ForbiddenError (a subclass of APIError) so the
    wizard's workspace resolver can tell scope denial apart from a transient
    failure and only switch workspaces on the former."""
    from sbomify_action.exceptions import ForbiddenError

    client, _ = _client_with([_FakeResponse(403, {"detail": "Forbidden"})])
    with pytest.raises(ForbiddenError):
        client.list_contact_profiles("acme-team")


def test_list_contact_profiles_success() -> None:
    # Real endpoint returns a bare list — `[{...}, {...}]` — not a
    # paginated envelope. Filtered out non-dict entries defensively.
    client, _ = _client_with([_FakeResponse(200, [{"id": "cp1", "name": "Team"}])])
    profiles = client.list_contact_profiles("acme-team")
    assert profiles[0]["id"] == "cp1"


def test_list_contact_profiles_accepts_paginated_envelope() -> None:
    """A future backend migration to the `{items: [...]}` envelope must not
    silently hide every existing profile."""
    client, _ = _client_with([_FakeResponse(200, {"items": [{"id": "cp1", "name": "Team"}]})])
    profiles = client.list_contact_profiles("acme-team")
    assert profiles[0]["id"] == "cp1"


def test_create_contact_profile_recovers_from_duplicate_name() -> None:
    """A DUPLICATE_NAME rejection resolves to the existing profile — a
    resubmit whose first POST created the profile but lost the response
    must succeed instead of dead-ending on the constraint error."""
    client, _ = _client_with(
        [
            _FakeResponse(
                400,
                {
                    "detail": "Could not save contact profile due to a database constraint (possibly a duplicate name)",
                    "error_code": "DUPLICATE_NAME",
                },
            ),
            _FakeResponse(200, [{"id": "cp-existing", "name": "Default"}]),
        ]
    )
    profile = client.create_contact_profile("acme-team", {"name": "Default", "entities": []})
    assert profile["id"] == "cp-existing"


def test_create_contact_profile_duplicate_not_found_points_at_dashboard() -> None:
    """When the duplicate exists but the token can't see it in the list,
    the error points the user at the dashboard instead of the raw
    constraint text."""
    client, _ = _client_with(
        [
            _FakeResponse(400, {"detail": "constraint", "error_code": "DUPLICATE_NAME"}),
            _FakeResponse(200, []),
        ]
    )
    with pytest.raises(APIError) as exc:
        client.create_contact_profile("acme-team", {"name": "Default", "entities": []})
    assert "already exists" in str(exc.value)
    assert "dashboard" in str(exc.value)


def test_list_workspaces_returns_workspace_keys() -> None:
    client, _ = _client_with([_FakeResponse(200, [{"key": "acme", "name": "Acme Inc"}])])
    workspaces = client.list_workspaces()
    assert workspaces[0]["key"] == "acme"


def test_list_workspaces_handles_non_list_body() -> None:
    client, _ = _client_with([_FakeResponse(200, {"detail": "wrong shape"})])
    assert client.list_workspaces() == []


# ----------------------------------------------------------------------
# releases


def test_create_release_success() -> None:
    client, _ = _client_with([_FakeResponse(201, {"id": "r1"})])
    rid = client.create_release("p1", "1.0.0")
    assert rid == "r1"


def test_create_release_recovers_from_duplicate_name() -> None:
    client, _ = _client_with(
        [
            _FakeResponse(400, {"error_code": "DUPLICATE_NAME"}),
            _FakeResponse(200, {"items": [{"id": "existing-rid", "name": "1.0.0"}]}),
        ]
    )
    rid = client.create_release("p1", "1.0.0")
    assert rid == "existing-rid"


def test_check_release_exists() -> None:
    client, _ = _client_with([_FakeResponse(200, {"items": [{"id": "r1", "version": "1.0.0"}]})])
    assert client.check_release_exists("p1", "1.0.0") is True


def test_tag_sbom_with_release_idempotent_on_duplicate() -> None:
    client, _ = _client_with([_FakeResponse(409, {"error_code": "DUPLICATE_ARTIFACT"})])
    # Must NOT raise.
    client.tag_sbom_with_release("s1", "r1")


def test_tag_sbom_with_release_raises_other_errors() -> None:
    client, _ = _client_with([_FakeResponse(500, {"detail": "boom"})])
    with pytest.raises(APIError):
        client.tag_sbom_with_release("s1", "r1")


# ----------------------------------------------------------------------
# upload


def test_upload_sbom_returns_raw_response() -> None:
    client, session = _client_with([_FakeResponse(200, {"sbom_id": "s1"})])
    response = client.upload_sbom("c1", b"{}", sbom_format="cyclonedx")
    assert response.ok is True
    call = session.request.call_args
    assert call.kwargs["data"] == b"{}"


def test_upload_sbom_sets_content_encoding_when_provided() -> None:
    client, session = _client_with([_FakeResponse(200, {"sbom_id": "s1"})])
    client.upload_sbom("c1", b"x", content_encoding="gzip")
    call = session.request.call_args
    assert call.kwargs["headers"]["Content-Encoding"] == "gzip"


def test_upload_sbom_does_not_raise_on_non_2xx() -> None:
    # Destination layer needs the raw response to map errors itself; the
    # client must not raise on 409/404/etc here.
    client, _ = _client_with([_FakeResponse(409, {"error_code": "DUPLICATE_ARTIFACT"})])
    response = client.upload_sbom("c1", b"{}")
    assert response.status_code == 409


def test_upload_sbom_sends_bom_type_param() -> None:
    client, session = _client_with([_FakeResponse(200, {"sbom_id": "s1"})])
    client.upload_sbom("c1", b"{}", sbom_format="cyclonedx", bom_type="vex")
    call = session.request.call_args
    assert call.kwargs["params"] == {"bom_type": "vex"}


def test_upload_sbom_routes_external_vex_formats_to_vex_endpoint() -> None:
    # OpenVEX/CSAF have no format-specific artifact endpoint; the backend's
    # /artifact/vex/ detects the format from content.
    for fmt in ("openvex", "csaf"):
        client, session = _client_with([_FakeResponse(200, {"sbom_id": "s1"})])
        client.upload_sbom("c1", b"{}", sbom_format=fmt, bom_type="vex")
        call = session.request.call_args
        assert call.args[1].endswith("/api/v1/sboms/artifact/vex/c1"), call.args


def test_upload_sbom_external_vex_requires_vex_bom_type() -> None:
    """OpenVEX/CSAF are only valid as a VEX; the client rejects them without
    bom_type='vex' instead of misrouting to /artifact/vex/."""
    for fmt in ("openvex", "csaf"):
        client, _ = _client_with([_FakeResponse(200, {"sbom_id": "s1"})])
        with pytest.raises(ValueError, match="requires bom_type='vex'"):
            client.upload_sbom("c1", b"{}", sbom_format=fmt, bom_type="sbom")
        client2, _ = _client_with([_FakeResponse(200, {"sbom_id": "s1"})])
        with pytest.raises(ValueError, match="requires bom_type='vex'"):
            client2.upload_sbom("c1", b"{}", sbom_format=fmt)


def test_upload_sbom_cyclonedx_vex_keeps_cyclonedx_endpoint() -> None:
    # CycloneDX VEX stays on the endpoint every deployed backend supports.
    client, session = _client_with([_FakeResponse(200, {"sbom_id": "s1"})])
    client.upload_sbom("c1", b"{}", sbom_format="cyclonedx", bom_type="vex")
    call = session.request.call_args
    assert call.args[1].endswith("/api/v1/sboms/artifact/cyclonedx/c1"), call.args


def test_upload_sbom_non_string_bom_type_raises_value_error() -> None:
    """The public client fails a non-string bom_type as ValueError, matching
    UploadInput, instead of an AttributeError on .lower()."""
    client, _ = _client_with([_FakeResponse(200, {"sbom_id": "s1"})])
    with pytest.raises(ValueError, match="Invalid bom_type"):
        client.upload_sbom("c1", b"{}", sbom_format="cyclonedx", bom_type=123)  # type: ignore[arg-type]


def test_upload_sbom_invalid_bom_type_raises_value_error() -> None:
    """The client rejects unknown bom_type values instead of forwarding
    ?bom_type=nope to the backend."""
    client, _ = _client_with([_FakeResponse(200, {"sbom_id": "s1"})])
    with pytest.raises(ValueError, match="Invalid bom_type"):
        client.upload_sbom("c1", b"{}", sbom_format="cyclonedx", bom_type="nope")


def test_upload_sbom_normalizes_bom_type_case() -> None:
    """The public client API lower-cases bom_type like the rest of the stack;
    the backend enum is lowercase and would reject ?bom_type=VEX."""
    client, session = _client_with([_FakeResponse(200, {"sbom_id": "s1"})])
    client.upload_sbom("c1", b"{}", sbom_format="cyclonedx", bom_type="VEX")
    call = session.request.call_args
    assert call.kwargs["params"] == {"bom_type": "vex"}


def test_upload_sbom_omits_bom_type_param_by_default() -> None:
    client, session = _client_with([_FakeResponse(200, {"sbom_id": "s1"})])
    client.upload_sbom("c1", b"{}", sbom_format="cyclonedx")
    call = session.request.call_args
    assert call.kwargs["params"] is None


# ----------------------------------------------------------------------
# OIDC trusted publishing


def test_create_oidc_binding_201_returns_true_and_posts_name_only() -> None:
    client, session = _client_with([_FakeResponse(201, {"id": "b1", "repository": "acme/widget"})])
    created = client.create_oidc_binding("comp-1", "acme/widget")
    assert created is True
    call = session.request.call_args
    assert call.args[0] == "POST"
    assert call.args[1].endswith("/api/v1/auth/oidc/github/bindings")
    # Name only — no GitHub IDs (the backend resolves public / defers private).
    # No `provider` field: GitHub is the only provider the wizard supports today and
    # the URL itself is provider-specific (a second provider gets its own method).
    assert call.kwargs["json"] == {"component_id": "comp-1", "repository": "acme/widget"}


def test_create_oidc_binding_409_already_bound_returns_false() -> None:
    """A 409 (repository already bound) is idempotent success, not an error —
    so re-running the wizard doesn't surface a scary failure."""
    client, _ = _client_with([_FakeResponse(409, {"detail": "This repository is already bound to this component."})])
    created = client.create_oidc_binding("comp-1", "acme/widget")
    assert created is False


@pytest.mark.parametrize("status", [400, 404, 500])
def test_create_oidc_binding_other_errors_raise(status: int) -> None:
    """400 (unresolvable/private repo), 404 (not owner/admin or no component),
    5xx → APIError, so the wizard logs a warning and falls back to manual
    instructions."""
    client, _ = _client_with([_FakeResponse(status, {"detail": "nope"})])
    with pytest.raises(APIError):
        client.create_oidc_binding("comp-1", "acme/widget")


def test_upload_sbom_explicit_sbom_sends_no_bom_type_param() -> None:
    """bom_type='sbom' is the default artifact kind; the request matches an unset bom_type."""
    from unittest.mock import MagicMock, patch

    from sbomify_action.sbomify_api import SbomifyApiClient

    client = SbomifyApiClient("https://api.example.com", "tok")
    with patch.object(client, "_request", return_value=MagicMock()) as req:
        client.upload_sbom(component_id="c1", sbom_payload=b"{}", sbom_format="cyclonedx", bom_type="sbom")
    assert req.call_args.kwargs["params"] is None


# ----------------------------------------------------------------------
# component SBOM lookup (submodule attach-or-backfill)


def test_list_component_sboms_passes_exact_match_filters() -> None:
    client, session = _client_with(
        [_FakeResponse(200, {"items": [{"sbom": {"id": "s1", "version": "v1.2.3", "format": "cyclonedx"}}]})]
    )
    items = client.list_component_sboms("c1", version="v1.2.3", sbom_format="cyclonedx")
    assert [i["sbom"]["id"] for i in items] == ["s1"]
    params = session.request.call_args.kwargs["params"]
    assert params["version"] == "v1.2.3"
    assert params["format"] == "cyclonedx"
    assert "/api/v1/components/c1/sboms" in session.request.call_args.args[1]


def test_find_component_sbom_returns_newest_match() -> None:
    client, _ = _client_with(
        [
            _FakeResponse(
                200,
                {
                    "items": [
                        {"sbom": {"id": "newest", "version": "v1.2.3", "format": "cyclonedx"}},
                        {"sbom": {"id": "older", "version": "v1.2.3", "format": "cyclonedx"}},
                    ]
                },
            )
        ]
    )
    assert client.find_component_sbom("c1", "v1.2.3", "cyclonedx") == "newest"


def test_find_component_sbom_returns_none_on_miss() -> None:
    client, _ = _client_with([_FakeResponse(200, {"items": []})])
    assert client.find_component_sbom("c1", "v9.9.9", "cyclonedx") is None


def test_find_component_sbom_rechecks_filters_client_side() -> None:
    """A backend without the server-side filters (pre sbomify#1176)
    ignores the params and returns the full unfiltered listing — the
    client must not match the wrong version/format."""
    client, _ = _client_with(
        [
            _FakeResponse(
                200,
                {
                    "items": [
                        {"sbom": {"id": "wrong-version", "version": "8fae865", "format": "cyclonedx"}},
                        {"sbom": {"id": "wrong-format", "version": "v1.2.3", "format": "spdx"}},
                        {"sbom": {"id": "match", "version": "v1.2.3", "format": "cyclonedx"}},
                        {"not-sbom-shaped": True},
                    ]
                },
            )
        ]
    )
    assert client.find_component_sbom("c1", "v1.2.3", "cyclonedx") == "match"
