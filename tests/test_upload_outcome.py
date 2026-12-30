"""A run is green only when what it was asked to publish is published.

These run the pipeline against a server on localhost, because what matters is
the answer as it comes off the wire: a redirect that turns the upload into a
GET, a login page with status 200, a body that names nothing.
"""

from __future__ import annotations

import json
import threading
from collections.abc import Callable, Iterator
from hashlib import sha256
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit

import pytest

from sbomify_action._upload.published import find_published_sbom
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
        self.bodies: dict[str, object] = {}
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def handle_any(self) -> None:
                sent = self.rfile.read(int(self.headers.get("Content-Length") or 0))
                call = f"{self.command} {urlsplit(self.path).path}"
                outer.calls.append(call)
                if self.headers.get("Content-Type") == "application/json":
                    outer.bodies[call] = json.loads(sent)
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


# ---------------------------------------------------------------------------
# Running a job again. The first run stored the artifact and then failed.

DUPLICATE = answer(409, {"detail": "already exists for this component", "error_code": "DUPLICATE_ARTIFACT"})
FORBIDDEN = answer(403, {"detail": "Access denied"})
TAG = "POST /api/v1/releases/rel-1/artifacts"


def release_routes() -> dict:
    return {
        "GET /api/v1/releases": answer(
            200, {"items": [{"id": "rel-1", "version": "v1.0.0", "name": "v1.0.0", "product": {"id": "prod-1"}}]}
        ),
        TAG: answer(201, {"id": "release-artifact-1"}),
    }


def published_sboms(*documents: dict) -> dict:
    """The routes of a component that already holds these SBOMs."""
    ids = [f"sbom-{number}" for number, _ in enumerate(documents, 1)]
    return {
        SBOM_UPLOAD: DUPLICATE,
        "GET /api/v1/components/comp-1/sboms": answer(
            200, {"items": [{"sbom": {"id": i, "version": "1.0.0", "format": "cyclonedx"}} for i in ids]}
        ),
        **{f"GET /api/v1/sboms/{i}/download": answer(200, d) for i, d in zip(ids, documents)},
    }


#: What the first run stored: the packages of this run, and everything around them different.
EARLIER = {
    **SBOM,
    "serialNumber": "urn:uuid:3e671687-395b-41f5-a30f-a58921a69b79",
    "metadata": {**SBOM["metadata"], "timestamp": "2026-01-01T00:00:00Z"},
}
OTHER_PACKAGES = {
    **SBOM,
    "components": [{**SBOM["components"][0], "version": "1.2.0", "purl": "pkg:npm/left-pad@1.2.0"}],
}


def test_running_again_tags_the_sbom_that_is_already_published(server):
    server.routes = published_sboms(OTHER_PACKAGES, EARLIER) | release_routes()

    assert run(server, product_releases=RELEASE, enrich=False) == 0
    assert server.bodies[TAG] == {"sbom_id": "sbom-2"}


@pytest.mark.parametrize(
    "routes",
    [
        pytest.param(published_sboms(OTHER_PACKAGES), id="other-packages"),
        pytest.param(published_sboms(), id="not-listed"),
        pytest.param(
            {SBOM_UPLOAD: DUPLICATE, "GET /api/v1/components/comp-1/sboms": FORBIDDEN}, id="may-not-list-the-sboms"
        ),
    ],
)
def test_running_again_never_tags_another_sbom(server, routes):
    """An old SBOM in a new release, reported as success, is worse than a red job."""
    server.routes = routes | release_routes()

    assert run(server, product_releases=RELEASE, enrich=False) == 1
    assert TAG not in server.calls


def test_running_again_completes_the_other_destination(server, dtrack):
    server.routes = published_sboms(EARLIER) | {DTRACK_UPLOAD: answer(200, {"token": "t"})}

    assert run(server, upload_destinations=["sbomify", "dependency-track"], enrich=False) == 0
    assert DTRACK_UPLOAD in server.calls


def test_a_repeated_version_with_nothing_left_to_do_still_fails(server):
    """This run published nothing new, and the user should know."""
    server.routes = published_sboms(EARLIER)

    assert run(server, enrich=False) == 1


@pytest.mark.parametrize(
    ("stored", "exit_code"), [(b"%PDF-1.7 the report", 0), (b"%PDF-1.7 an older report", 1)], ids=["same", "other"]
)
def test_running_again_tags_the_document_that_is_already_published(server, stored, exit_code):
    server.routes = release_routes() | {
        DOCUMENT_UPLOAD: DUPLICATE,
        "GET /api/v1/components/comp-1/documents": answer(
            200,
            {
                "items": [
                    {"document": {"id": "doc-9", "name": "report", "version": "2.0"}},
                    {"document": {"id": "doc-1", "name": "report", "version": "1.0"}},
                ]
            },
        ),
        "GET /api/v1/documents/doc-1": answer(200, {"id": "doc-1", "sha256_hash": sha256(stored).hexdigest()}),
    }

    assert run(server, document_file="report.pdf", product_releases=RELEASE) == exit_code
    assert (TAG in server.calls) == (exit_code == 0)


def spdx2(version: str) -> dict:
    return {
        "spdxVersion": "SPDX-2.3",
        "documentDescribes": ["SPDXRef-Root"],
        "packages": [
            {"SPDXID": "SPDXRef-Root", "name": "app", "versionInfo": "1.0.0"},
            {
                "SPDXID": "SPDXRef-Dep",
                "name": "left-pad",
                "versionInfo": version,
                "externalRefs": [{"referenceType": "purl", "referenceLocator": f"pkg:npm/left-pad@{version}"}],
            },
        ],
    }


def spdx3(version: str) -> dict:
    document = json.loads((Path(__file__).parent / "test-data" / "spdx3_minimal.json").read_text())
    for element in document["@graph"]:
        if element.get("type") == "software_Package":
            element["software_packageVersion"] = version
    return document


@pytest.mark.parametrize(("make", "version"), [(spdx2, "1.0.0"), (spdx3, "1.3.0")], ids=["spdx-2", "spdx-3"])
def test_an_spdx_sbom_is_found_by_its_packages_too(server, make, version):
    Path("ours.json").write_text(json.dumps(make("1.3.0")))
    listing = {"items": [{"sbom": {"id": "sbom-1", "version": version, "format": "spdx"}}]}

    def lookup(published: dict) -> str | None:
        server.routes = {
            "GET /api/v1/components/comp-1/sboms": answer(200, listing),
            "GET /api/v1/sboms/sbom-1/download": answer(200, published),
        }
        return find_published_sbom(server.url, "token", "comp-1", "ours.json", "spdx")

    assert lookup(make("1.3.0")) == "sbom-1"
    assert lookup(make("1.2.0")) is None
