"""A run is green only when what it was asked to publish is published.

These run the pipeline against a server on localhost, because what matters is
the answer as it comes off the wire: a redirect that turns the upload into a
GET, a login page with status 200, a body that names nothing.
"""

from __future__ import annotations

import json
import threading
from collections.abc import Callable, Iterator
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit

import pytest

from sbomify_action.cli.main import build_config, run_pipeline

SBOM = {
    "bomFormat": "CycloneDX",
    "specVersion": "1.6",
    "version": 1,
    "metadata": {"component": {"type": "application", "name": "app", "version": "1.0.0"}},
    "components": [{"type": "library", "name": "left-pad", "version": "1.3.0", "purl": "pkg:npm/left-pad@1.3.0"}],
}

SBOM_UPLOAD = "POST /api/v1/sboms/artifact/cyclonedx/comp-1"
DOCUMENT_UPLOAD = "POST /api/v1/documents/"
DTRACK_UPLOAD = "PUT /dtrack/v1/bom"

Answer = tuple[int, dict[str, str], bytes]


def answer(status: int, body: object = None, **headers: str) -> Answer:
    return status, headers, body if isinstance(body, bytes) else json.dumps(body).encode()


LOGIN_PAGE = answer(200, b"<html>Please sign in</html>")


class Server:
    """Answers from ``routes``, keyed by "METHOD /path", and records the calls."""

    def __init__(self) -> None:
        self.routes: dict[str, Answer | Callable[[], Answer]] = {}
        self.calls: list[str] = []
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def handle_any(self) -> None:
                self.rfile.read(int(self.headers.get("Content-Length") or 0))
                call = f"{self.command} {urlsplit(self.path).path}"
                outer.calls.append(call)
                route = outer.routes.get(call, answer(404, {"detail": "Not Found"}))
                status, headers, body = route() if callable(route) else route
                self.send_response(status)
                for name, value in {"Content-Length": str(len(body)), **headers}.items():
                    self.send_header(name, value)
                self.end_headers()
                self.wfile.write(body)

            do_GET = do_POST = do_PUT = do_PATCH = handle_any

            def log_message(self, *_args: object) -> None:
                pass

        self.http = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.http.server_port}"


@pytest.fixture
def server(tmp_path, monkeypatch) -> Iterator[Server]:
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("NO_PROXY", "127.0.0.1")
    server = Server()
    thread = threading.Thread(target=server.http.serve_forever, args=(0.01,), daemon=True)
    thread.start()
    yield server
    server.http.shutdown()
    server.http.server_close()
    thread.join()


def run(server: Server, **options) -> int:
    """Run the pipeline and return its exit code."""
    Path("in.cdx.json").write_text(json.dumps(SBOM))
    Path("report.pdf").write_bytes(b"%PDF-1.7 the report")
    if "document_file" not in options:
        options = {"sbom_file": "in.cdx.json", "output_file": "out.cdx.json", "augment": False, **options}
    try:
        run_pipeline(build_config(token="token", component_id="comp-1", api_base_url=server.url, **options))
    except SystemExit as stopped:
        return stopped.code
    return 0


@pytest.fixture
def dtrack(server, monkeypatch) -> None:
    monkeypatch.setenv("DTRACK_API_KEY", "key")
    monkeypatch.setenv("DTRACK_API_URL", f"{server.url}/dtrack")
    monkeypatch.setenv("DTRACK_PROJECT_ID", "11111111-1111-1111-1111-111111111111")


# ---------------------------------------------------------------------------
# An upload counts only if the server says what it created.

TARGETS = {
    "sbom": (SBOM_UPLOAD, "id", {}),
    "document": (DOCUMENT_UPLOAD, "id", {"document_file": "report.pdf"}),
    "dependency-track": (DTRACK_UPLOAD, "token", {"upload_destinations": ["dependency-track"]}),
}


@pytest.mark.parametrize("target", TARGETS)
@pytest.mark.parametrize(
    "reply",
    [
        pytest.param(answer(302, b"", Location="/login"), id="redirect-to-a-login-page"),
        pytest.param(LOGIN_PAGE, id="login-page"),
        pytest.param(answer(201, {}), id="no-id"),
        pytest.param(answer(201, {"id": None, "token": None}), id="null-id"),
        pytest.param(answer(201, ["id"]), id="a-list"),
    ],
)
def test_an_answer_that_names_no_artifact_is_a_failed_upload(server, dtrack, target, reply):
    upload, _key, options = TARGETS[target]
    server.routes = {upload: reply, "GET /login": LOGIN_PAGE, "PUT /login": LOGIN_PAGE}

    assert run(server, **options) == 1
    assert upload in server.calls


@pytest.mark.parametrize("target", TARGETS)
def test_an_answer_that_names_the_artifact_is_a_successful_upload(server, dtrack, target):
    upload, key, options = TARGETS[target]
    server.routes = {upload: answer(201, {key: "artifact-1"})}

    assert run(server, **options) == 0


# ---------------------------------------------------------------------------
# PRODUCT_RELEASE

RELEASE = '["prod-1:v1.0.0"]'


def test_a_release_without_an_upload_to_sbomify_is_a_configuration_error(server, dtrack):
    """Only what is stored in sbomify can be in a release. It was a warning."""
    assert run(server, product_releases=RELEASE, upload_destinations=["dependency-track"]) == 1
    assert server.calls == []


def test_a_release_with_the_upload_switched_off_still_passes(server):
    """What a workflow does that uploads from the default branch only."""
    assert run(server, product_releases=RELEASE, upload=False) == 0
    assert server.calls == []


def test_a_crash_before_the_release_is_tagged_fails_the_run(server, monkeypatch):
    server.routes = {SBOM_UPLOAD: answer(201, {"id": "sbom-1"})}

    def crash(*_args, **_kwargs):
        raise RuntimeError("no processors")

    monkeypatch.setattr("sbomify_action._processors.ProcessorOrchestrator", crash)

    assert run(server, product_releases=RELEASE) == 1
