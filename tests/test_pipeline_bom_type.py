"""End-to-end pipeline behavior for non-SBOM artifacts (BOM_TYPE=vex/cbom/hbom).

These run the real pipeline (UPLOAD=false) in a temp working directory and pin
the verbatim contract at the level users experience it: the bytes written to
OUTPUT_FILE are exactly the authored bytes.
"""

from __future__ import annotations

import logging

import pytest

from sbomify_action.cli.main import build_config, run_pipeline

AUTHORED_VEX = (
    b'{"bomFormat": "CycloneDX",\r\n'
    b'  "specVersion": "1.6",\n'
    b'  "serialNumber": "urn:uuid:3e671687-395b-41f5-a30f-a58921a69b79",\n'
    b'  "version": 7,\n'
    b'  "vulnerabilities": [{"id": "CVE-2026-0001"}]}\n'
)


def _vex_config(tmp_path, monkeypatch, **overrides):
    monkeypatch.chdir(tmp_path)
    src = tmp_path / "authored.vex.cdx.json"
    src.write_bytes(AUTHORED_VEX)
    kwargs = dict(
        sbom_file=str(src),
        upload=False,
        bom_type="vex",
        output_file="out.vex.json",
    )
    kwargs.update(overrides)
    return build_config(**kwargs), src


def test_pipeline_vex_verbatim_end_to_end(tmp_path, monkeypatch):
    """The full pipeline must not alter a single byte of an authored VEX —
    CRLF, key order, indentation and the document's own version survive,
    even with additional-package injection configured."""
    monkeypatch.setenv("ADDITIONAL_PACKAGES", "extra-package==1.0.0")
    config, _ = _vex_config(tmp_path, monkeypatch)
    run_pipeline(config)
    assert (tmp_path / "out.vex.json").read_bytes() == AUTHORED_VEX


def test_pipeline_non_sbom_rejects_spdx_content(tmp_path, monkeypatch):
    """An SPDX-content file with a non-SBOM BOM_TYPE must fail loud in step 1:
    the declared-format guard in Config.validate() cannot see file content, and
    the SPDX license sanitization would rewrite the authored bytes."""
    monkeypatch.chdir(tmp_path)
    src = tmp_path / "doc.json"
    src.write_bytes(b'{"spdxVersion": "SPDX-2.3", "name": "x", "packages": []}')
    config = build_config(
        sbom_file=str(src),
        upload=False,
        bom_type="vex",
        output_file="out.json",
    )
    with pytest.raises(SystemExit) as exc:
        run_pipeline(config)
    assert exc.value.code == 1


def test_pipeline_output_file_colliding_with_step_file_survives_cleanup(tmp_path, monkeypatch):
    """OUTPUT_FILE resolving to the internal step file must not be deleted by
    the temp-file cleanup: the write is a copy-to-self no-op and the cleanup
    loop must never unlink the final output."""
    config, _ = _vex_config(tmp_path, monkeypatch, output_file="step_1.json")
    run_pipeline(config)
    assert (tmp_path / "step_1.json").read_bytes() == AUTHORED_VEX


def test_pipeline_ignores_step_files_left_in_working_directory(tmp_path, monkeypatch):
    """A step_3.json another run left in the checkout must not become this
    run's output. Finalize picks the newest step file, and when those lived in
    the working directory a stale one was shipped in place of the real SBOM."""
    stale = b'{"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1}'
    for name in ("step_1.json", "step_2.json", "step_3.json"):
        (tmp_path / name).write_bytes(stale)
    config, _ = _vex_config(tmp_path, monkeypatch)
    run_pipeline(config)
    assert (tmp_path / "out.vex.json").read_bytes() == AUTHORED_VEX
    # Nor are another run's files this run's to delete.
    assert (tmp_path / "step_3.json").read_bytes() == stale


def test_pipeline_leaves_no_step_files_behind(tmp_path, monkeypatch):
    """The intermediate files live in a directory of the run's own, which is
    gone once the output is written; nothing is left in the working directory."""
    steps_root = tmp_path / "tmp"
    steps_root.mkdir()
    monkeypatch.setattr("tempfile.tempdir", str(steps_root))
    config, _ = _vex_config(tmp_path, monkeypatch)
    run_pipeline(config)
    assert list(tmp_path.glob("step_*.json")) == []
    assert list(steps_root.iterdir()) == []


AUTHORED_OPENVEX = (
    b'{"@context": "https://openvex.dev/ns/v0.2.0",\r\n'
    b'  "@id": "https://example.com/vex-1",\n'
    b'  "author": "Author",\n'
    b'  "timestamp": "2026-07-15T00:00:00Z",\n'
    b'  "version": 1,\n'
    b'  "statements": [{"vulnerability": {"name": "CVE-2026-0001"},\n'
    b'    "products": [{"@id": "pkg:npm/a@1.0.0"}], "status": "not_affected",\n'
    b'    "justification": "component_not_present"}]}\n'
)

AUTHORED_CSAF = (
    b'{"document": {"category": "csaf_vex", "csaf_version": "2.0",\n'
    b'  "publisher": {"category": "vendor", "name": "Ex", "namespace": "https://example.com"},\n'
    b'  "title": "Example", "tracking": {"id": "EX-1", "status": "final", "version": "1",\n'
    b'    "initial_release_date": "2026-07-15T00:00:00.000Z",\n'
    b'    "current_release_date": "2026-07-15T00:00:00.000Z",\n'
    b'    "revision_history": [{"date": "2026-07-15T00:00:00.000Z", "number": "1", "summary": "i"}]}},\n'
    b'  "product_tree": {"full_product_names": [{"product_id": "P-1", "name": "Example 1.0"}]},\n'
    b'  "vulnerabilities": [{"cve": "CVE-2026-0001",\n'
    b'    "product_status": {"known_not_affected": ["P-1"]}}]}\n'
)


@pytest.mark.parametrize(
    "authored,name",
    [(AUTHORED_OPENVEX, "authored.openvex.json"), (AUTHORED_CSAF, "authored.csaf.json")],
    ids=["openvex", "csaf"],
)
def test_pipeline_external_vex_verbatim(tmp_path, monkeypatch, authored, name):
    """OpenVEX and CSAF VEX documents pass the pipeline byte-for-byte, exactly
    like CycloneDX VEX: CRLF, key order, and indentation survive."""
    monkeypatch.chdir(tmp_path)
    src = tmp_path / name
    src.write_bytes(authored)
    config = build_config(
        sbom_file=str(src),
        upload=False,
        bom_type="vex",
        output_file="out.vex.json",
    )
    run_pipeline(config)
    assert (tmp_path / "out.vex.json").read_bytes() == authored


def test_detect_external_vex_format_non_utf8_falls_back(tmp_path):
    """A file with undecodable (non-UTF-8) bytes must return None so validate_sbom
    reports it normally, not raise UnicodeDecodeError and crash the pipeline."""
    from sbomify_action.cli.main import _detect_external_vex_format

    bad = tmp_path / "bad.json"
    bad.write_bytes(b'\xff\xfe{"@context": "https://openvex.dev/ns"}')
    assert _detect_external_vex_format(str(bad)) is None


def test_validate_sbom_non_utf8_raises_validation_error(tmp_path):
    """A non-UTF-8 SBOM fails as SBOMValidationError (handled by step 1), not an
    uncaught UnicodeDecodeError that crashes the pipeline."""
    from sbomify_action.cli.main import validate_sbom
    from sbomify_action.exceptions import SBOMValidationError

    bad = tmp_path / "bad.json"
    bad.write_bytes(b'\xff\xfe{"bomFormat": "CycloneDX"}')
    with pytest.raises(SBOMValidationError):
        validate_sbom(str(bad))


def test_validate_sbom_accepts_utf8_bom(tmp_path):
    """A UTF-8 BOM (common on Windows) must not be mistaken for invalid JSON."""
    from sbomify_action.cli.main import validate_sbom

    good = tmp_path / "bom.json"
    good.write_bytes(b'\xef\xbb\xbf{"bomFormat": "CycloneDX"}')
    assert validate_sbom(str(good)) == "cyclonedx"


def test_detect_external_vex_format_accepts_utf8_bom(tmp_path):
    """A BOM-prefixed OpenVEX document is still detected, not rejected."""
    from sbomify_action.cli.main import _detect_external_vex_format

    doc = tmp_path / "ov.json"
    doc.write_bytes(b'\xef\xbb\xbf{"@context": "https://openvex.dev/ns/v0.2.0", "statements": []}')
    assert _detect_external_vex_format(str(doc)) == "openvex"


def test_detect_external_vex_format_list_context(tmp_path):
    """OpenVEX @context may be a JSON-LD list; any entry under the openvex
    namespace counts (SPDX3-style list-form contexts occur in the wild)."""
    from sbomify_action.cli.main import _detect_external_vex_format

    doc = tmp_path / "ov.json"
    doc.write_text('{"@context": ["https://example.com/other", "https://openvex.dev/ns/v0.2.0"], "statements": []}')
    assert _detect_external_vex_format(str(doc)) == "openvex"


def test_pipeline_openvex_rejected_without_vex_bom_type(tmp_path, monkeypatch):
    """Without BOM_TYPE=vex an OpenVEX document is not an SBOM and must fail
    loud in step 1 rather than upload mislabeled."""
    monkeypatch.chdir(tmp_path)
    src = tmp_path / "doc.json"
    src.write_bytes(AUTHORED_OPENVEX)
    config = build_config(sbom_file=str(src), upload=False, output_file="out.json")
    with pytest.raises(SystemExit) as exc:
        run_pipeline(config)
    assert exc.value.code == 1


# A hardware BOM: every component is type=device, which is what makes the
# document an HBOM rather than a device's software SBOM. Deliberately awkward
# bytes — CRLF, an odd document version, unsorted keys — so "verbatim" is
# testable rather than merely asserted.
AUTHORED_HBOM = (
    b'{"bomFormat": "CycloneDX",\r\n'
    b'  "specVersion": "1.6",\n'
    b'  "version": 4,\n'
    b'  "metadata": {"component": {"type": "device", "bom-ref": "board", "name": "PCIe-SATA adapter"}},\n'
    b'  "components": [\n'
    b'    {"type": "device", "bom-ref": "J1", "name": "PCIE-098-02-F-D-EMS2",\n'
    b'     "supplier": {"name": "Samtec"}, "version": "2.9.10"},\n'
    b'    {"type": "device", "bom-ref": "J2", "name": "47155-4001", "supplier": {"name": "Molex"}}]}\n'
)


def _hbom_config(tmp_path, monkeypatch, **overrides):
    monkeypatch.chdir(tmp_path)
    src = tmp_path / "authored.hbom.cdx.json"
    src.write_bytes(AUTHORED_HBOM)
    kwargs = dict(
        sbom_file=str(src),
        upload=False,
        bom_type="hbom",
        output_file="out.hbom.json",
    )
    kwargs.update(overrides)
    return build_config(**kwargs), src


def test_pipeline_hbom_verbatim_end_to_end(tmp_path, monkeypatch):
    """A hardware BOM survives the pipeline byte for byte.

    The action cannot generate an HBOM, so the only thing it can do wrong is
    change one — and the parts list is the document's whole value. Additional
    package injection is configured to prove it does not reach a passthrough.
    """
    monkeypatch.setenv("ADDITIONAL_PACKAGES", "extra-package==1.0.0")
    config, _ = _hbom_config(tmp_path, monkeypatch)

    run_pipeline(config)

    assert (tmp_path / "out.hbom.json").read_bytes() == AUTHORED_HBOM


def test_pipeline_hbom_forces_augment_and_enrich_off(tmp_path, monkeypatch):
    """Both rewrite the document, so the verbatim contract requires them off.
    They are refused quietly at config time rather than failing the run: a user
    who set them globally should still get their HBOM uploaded."""
    config, _ = _hbom_config(tmp_path, monkeypatch, augment=True, enrich=True)

    assert config.augment is False
    assert config.enrich is False

    run_pipeline(config)

    assert (tmp_path / "out.hbom.json").read_bytes() == AUTHORED_HBOM


def test_hbom_uploads_with_the_bom_type_query_parameter(tmp_path, monkeypatch):
    """bom_type reaches the backend as a query parameter; without it the
    artifact is stored as a plain SBOM and takes the component's SBOM slot."""
    from sbomify_action.sbomify_api import SbomifyApiClient

    captured: dict[str, object] = {}

    def _capture(method, path, **kwargs):
        captured.update(method=method, path=path, params=kwargs.get("params"))
        return None

    api = SbomifyApiClient(base_url="https://example.test", token="t")  # nosec B106 - test stub, not a credential
    monkeypatch.setattr(api, "_request", _capture)

    api.upload_sbom(component_id="comp123", sbom_payload=b'{"bomFormat": "CycloneDX"}', bom_type="hbom")

    assert captured["params"] == {"bom_type": "hbom"}
    assert "artifact/cyclonedx/comp123" in str(captured["path"])


def test_hbom_with_spdx_content_is_refused(tmp_path, monkeypatch):
    """SPDX has no device component type and the backend rejects bom_type=hbom
    for it, so the run has to fail here rather than at upload."""
    monkeypatch.chdir(tmp_path)
    src = tmp_path / "doc.json"
    src.write_bytes(b'{"spdxVersion": "SPDX-2.3", "name": "x", "packages": []}')
    config = build_config(sbom_file=str(src), upload=False, bom_type="hbom", output_file="out.json")

    with pytest.raises(SystemExit) as exc:
        run_pipeline(config)

    assert exc.value.code == 1


def test_hbom_can_be_tagged_into_a_product_release(tmp_path, monkeypatch, caplog):
    """A release slot is keyed on (component, format, bom_type), so an HBOM
    occupies its own slot rather than the component's SBOM slot. This
    combination used to be refused at config time, which left a hardware BOM
    unable to be part of the release it ships in.

    Upload is on so the run gets an id back and reaches release tagging; with
    it off, step 6 is skipped and nothing here would be tagged."""
    from unittest.mock import patch

    from sbomify_action._processors import AggregateResult, ProcessorResult
    from sbomify_action.upload import UploadResult

    config, _ = _hbom_config(
        tmp_path,
        monkeypatch,
        upload=True,
        component_id="comp123",
        product_releases='["myproduct:v1.2.3"]',
        token="test-token",  # nosec B106 - test stub, upload and release calls are patched
    )

    with (
        patch("sbomify_action.cli.main.upload_sbom") as upload,
        patch("sbomify_action._processors.orchestrator.ProcessorRegistry.process_all") as process_all,
    ):
        upload.return_value = UploadResult(success=True, destination_name="sbomify", sbom_id="hbom-9")
        process_all.return_value = AggregateResult(
            results=[ProcessorResult.success_result("sbomify_releases", processed_items=1)]
        )
        run_pipeline(config)

    assert upload.call_args.kwargs["bom_type"] == "hbom"
    processor_input = process_all.call_args.args[0]
    assert processor_input.sbom_id == "hbom-9"
    assert processor_input.product_releases == ["myproduct:v1.2.3"]
    assert (tmp_path / "out.hbom.json").read_bytes() == AUTHORED_HBOM
    # Step 6 swallows its own exceptions and logs them, so a run that crashed
    # there still returns normally. Only the log shows it.
    assert [r.getMessage() for r in caplog.records if r.levelno >= logging.ERROR] == []
