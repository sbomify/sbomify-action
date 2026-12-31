"""Tests for Chainguard base image detection and SBOM reuse."""

import base64
import json
import subprocess
from unittest.mock import patch

import pytest

from sbomify_action._generation.chainguard import (
    ChainguardBaseImage,
    _detect_chainguard_from_provenance,
    _extract_repo,
    _parse_purl_docker_uri,
    _resolve_platform_digest,
    convert_spdx_to_cyclonedx,
    detect_chainguard_image,
    fetch_chainguard_sbom,
)
from sbomify_action.exceptions import SBOMGenerationError

# --- Fixtures ---


CHAINGUARD_CONFIG = json.dumps(
    {
        "author": "github.com/chainguard-dev/apko",
        "config": {
            "Labels": {
                "dev.chainguard.image.title": "python",
                "org.opencontainers.image.authors": "Chainguard Team https://www.chainguard.dev/",
            }
        },
    }
)

NON_CHAINGUARD_CONFIG = json.dumps(
    {
        "author": "docker.io",
        "config": {"Labels": {"maintainer": "NGINX Docker Maintainers"}},
    }
)

MANIFEST_LIST = json.dumps(
    {
        "schemaVersion": 2,
        "mediaType": "application/vnd.oci.image.index.v1+json",
        "manifests": [
            {
                "mediaType": "application/vnd.oci.image.manifest.v1+json",
                "digest": "sha256:amd64digest000000000000000000000000000000000000000000000000000000",
                "platform": {"architecture": "amd64", "os": "linux"},
            },
            {
                "mediaType": "application/vnd.oci.image.manifest.v1+json",
                "digest": "sha256:arm64digest000000000000000000000000000000000000000000000000000000",
                "platform": {"architecture": "arm64", "os": "linux"},
            },
        ],
    }
)

MANIFEST_WITH_ATTESTATION = json.dumps(
    {
        "schemaVersion": 2,
        "mediaType": "application/vnd.oci.image.index.v1+json",
        "manifests": [
            {
                "mediaType": "application/vnd.oci.image.manifest.v1+json",
                "digest": "sha256:imagedigest0000000000000000000000000000000000000000000000000000",
                "platform": {"architecture": "amd64", "os": "linux"},
            },
            {
                "mediaType": "application/vnd.oci.image.manifest.v1+json",
                "digest": "sha256:attdigest00000000000000000000000000000000000000000000000000000000",
                "annotations": {
                    "vnd.docker.reference.digest": "sha256:imagedigest0000000000000000000000000000000000000000000000000000",
                    "vnd.docker.reference.type": "attestation-manifest",
                },
                "platform": {"architecture": "unknown", "os": "unknown"},
            },
        ],
    }
)

ATTESTATION_MANIFEST = json.dumps(
    {
        "schemaVersion": 2,
        "mediaType": "application/vnd.oci.image.manifest.v1+json",
        "layers": [
            {
                "mediaType": "application/vnd.in-toto+json",
                "digest": "sha256:provdigest00000000000000000000000000000000000000000000000000000",
                "annotations": {
                    "in-toto.io/predicate-type": "https://slsa.dev/provenance/v1",
                },
            }
        ],
    }
)

PROVENANCE_WITHOUT_CHAINGUARD = json.dumps(
    {
        "_type": "https://in-toto.io/Statement/v0.1",
        "predicateType": "https://slsa.dev/provenance/v1",
        "predicate": {
            "buildDefinition": {
                "resolvedDependencies": [
                    {
                        "uri": "pkg:docker/python@3.13-slim?platform=linux%2Famd64",
                        "digest": {"sha256": "pythondigest000000000000000000000000000000000000000000000000000"},
                    },
                ]
            }
        },
    }
)

SAMPLE_SPDX_SBOM = {
    "SPDXID": "SPDXRef-DOCUMENT",
    "spdxVersion": "SPDX-2.3",
    "creationInfo": {
        "created": "2026-03-24T21:51:39Z",
        "creators": ["Tool: apko (v1.1.14)", "Organization: Chainguard, Inc"],
        "licenseListVersion": "3.27",
    },
    "dataLicense": "CC0-1.0",
    "documentDescribes": ["SPDXRef-Package-image"],
    "documentNamespace": "https://spdx.org/spdxdocs/apko/",
    "name": "sbom-chainguard-python",
    "packages": [
        {
            "SPDXID": "SPDXRef-Package-image",
            "name": "sha256:abc123",
            "versionInfo": "sha256:abc123",
            "description": "Multi-arch image index",
            "downloadLocation": "NOASSERTION",
            "externalRefs": [
                {
                    "referenceCategory": "PACKAGE-MANAGER",
                    "referenceLocator": "pkg:oci/index@sha256:abc123?mediaType=application%2Fvnd.oci.image.index.v1%2Bjson",
                    "referenceType": "purl",
                }
            ],
            "filesAnalyzed": False,
            "primaryPackagePurpose": "CONTAINER",
            "supplier": "Organization: Chainguard, Inc.",
        },
        {
            "SPDXID": "SPDXRef-Package-glibc",
            "name": "glibc",
            "versionInfo": "2.43-r3",
            "downloadLocation": "NOASSERTION",
            "externalRefs": [
                {
                    "referenceCategory": "PACKAGE-MANAGER",
                    "referenceLocator": "pkg:apk/wolfi/glibc@2.43-r3?arch=x86_64&distro=wolfi",
                    "referenceType": "purl",
                }
            ],
            "filesAnalyzed": False,
            "checksums": [{"algorithm": "SHA256", "checksumValue": "deadbeef" * 8}],
            "supplier": "Organization: Wolfi",
        },
        {
            "SPDXID": "SPDXRef-Package-libssl3",
            "name": "libssl3",
            "versionInfo": "3.6.1-r4",
            "downloadLocation": "NOASSERTION",
            "externalRefs": [
                {
                    "referenceCategory": "PACKAGE-MANAGER",
                    "referenceLocator": "pkg:apk/wolfi/libssl3@3.6.1-r4?arch=x86_64&distro=wolfi",
                    "referenceType": "purl",
                }
            ],
            "filesAnalyzed": False,
            "supplier": "Organization: Wolfi",
        },
    ],
    "relationships": [
        {
            "spdxElementId": "SPDXRef-DOCUMENT",
            "relatedSpdxElement": "SPDXRef-Package-image",
            "relationshipType": "DESCRIBES",
        },
    ],
}


def _make_cosign_attestation_output(spdx_doc: dict) -> str:
    """Build cosign download attestation output for a given SPDX doc."""
    payload = {
        "predicateType": "https://spdx.dev/Document",
        "predicate": spdx_doc,
    }
    encoded = base64.b64encode(json.dumps(payload).encode()).decode()
    envelope = {"payloadType": "application/vnd.in-toto+json", "payload": encoded}
    return json.dumps(envelope)


# --- Tests ---


class TestExtractRepo:
    def test_simple_tag(self):
        assert _extract_repo("nginx:latest") == "nginx"

    def test_registry_with_port(self):
        assert _extract_repo("localhost:5000/repo/image:tag") == "localhost:5000/repo/image"

    def test_digest_ref(self):
        assert _extract_repo("nginx@sha256:abc123") == "nginx"

    def test_registry_port_and_digest(self):
        assert _extract_repo("localhost:5000/repo@sha256:abc123") == "localhost:5000/repo"

    def test_no_tag_or_digest(self):
        assert _extract_repo("cgr.dev/chainguard/python") == "cgr.dev/chainguard/python"

    def test_tag_with_registry_port(self):
        assert _extract_repo("myregistry.io:8443/org/app:v1.2.3") == "myregistry.io:8443/org/app"


class TestParseDockerPurl:
    def test_chainguard_purl(self):
        uri = "pkg:docker/cgr.dev/chainguard/python?digest=sha256:abc123&platform=linux%2Famd64"
        result = _parse_purl_docker_uri(uri)
        assert result == ("cgr.dev/chainguard/python", "sha256:abc123")

    def test_purl_with_tag(self):
        uri = "pkg:docker/alpine@3.21?platform=linux%2Famd64"
        result = _parse_purl_docker_uri(uri)
        assert result is None  # No digest

    def test_purl_with_tag_and_digest(self):
        uri = "pkg:docker/oven/bun@1.3-debian?digest=sha256:abc123&platform=linux%2Famd64"
        result = _parse_purl_docker_uri(uri)
        assert result == ("oven/bun", "sha256:abc123")

    def test_non_docker_purl(self):
        assert _parse_purl_docker_uri("pkg:npm/vue@3.0.0") is None

    def test_no_query(self):
        assert _parse_purl_docker_uri("pkg:docker/nginx") is None


class TestDetectDirectChainguard:
    @patch("sbomify_action._generation.chainguard.ensure_runtime")
    @patch("sbomify_action._generation.chainguard._run_crane")
    def test_direct_chainguard_image(self, mock_crane, mock_which):
        mock_crane.side_effect = [
            # 1. _is_chainguard_config: crane config
            CHAINGUARD_CONFIG,
            # 2. _resolve_platform_digest: crane manifest (manifest list)
            MANIFEST_LIST,
        ]

        result = detect_chainguard_image("cgr.dev/chainguard/python:latest")
        assert result is not None
        assert result.image_ref == "cgr.dev/chainguard/python"
        # Digest depends on current platform (amd64 or arm64)
        assert result.digest.startswith("sha256:")

    @patch("sbomify_action._generation.chainguard.ensure_runtime")
    @patch("sbomify_action._generation.chainguard._run_crane")
    def test_non_chainguard_returns_none(self, mock_crane, mock_which):
        # Not cgr.dev prefix, so tries provenance path
        # crane manifest for provenance detection — return simple manifest (no attestation)
        simple_manifest = json.dumps(
            {
                "schemaVersion": 2,
                "mediaType": "application/vnd.oci.image.index.v1+json",
                "manifests": [
                    {
                        "mediaType": "application/vnd.oci.image.manifest.v1+json",
                        "digest": "sha256:abc123",
                        "platform": {"architecture": "amd64", "os": "linux"},
                    },
                ],
            }
        )
        mock_crane.side_effect = [simple_manifest]

        result = detect_chainguard_image("nginx:latest")
        assert result is None

    @patch(
        "sbomify_action._generation.chainguard.ensure_runtime",
        side_effect=SBOMGenerationError("no pinned runtime"),
    )
    def test_crane_not_available(self, mock_ensure):
        result = detect_chainguard_image("cgr.dev/chainguard/python:latest")
        assert result is None

    @patch("sbomify_action._generation.chainguard._run_crane")
    def test_resolve_platform_digest_tolerates_missing_digest(self, mock_crane):
        """A manifest-list entry that matches the platform but lacks a 'digest'
        key must NOT raise KeyError — _resolve_platform_digest returns None and
        the caller treats it as 'no resolvable digest'. (OCI mandates digest;
        this guards against a malformed/non-spec registry response.) Both
        common linux platforms are present and digest-less so the test is
        deterministic regardless of the runner's architecture."""
        manifest_list_no_digest = json.dumps(
            {
                "schemaVersion": 2,
                "mediaType": "application/vnd.oci.image.index.v1+json",
                "manifests": [
                    {
                        "mediaType": "application/vnd.oci.image.manifest.v1+json",
                        "platform": {"architecture": "amd64", "os": "linux"},
                    },
                    {
                        "mediaType": "application/vnd.oci.image.manifest.v1+json",
                        "platform": {"architecture": "arm64", "os": "linux"},
                    },
                ],
            }
        )
        mock_crane.return_value = manifest_list_no_digest
        # Must not raise; returns None because no matching entry carries a digest.
        assert _resolve_platform_digest("cgr.dev/chainguard/python:latest") is None


class FakeRegistry:
    """Answers crane for one built image and the images its build pulled."""

    def __init__(self, layers: list[str], pulled: dict[str, list[str]]) -> None:
        self.commands: list[list[str]] = []
        self.configs = {"sha256:image": layers}
        self.image_index = self._index(
            {"digest": "sha256:image", "platform": {"os": "linux", "architecture": "amd64"}},
            {"digest": "sha256:att", "annotations": {"vnd.docker.reference.type": "attestation-manifest"}},
        )
        provenance_layer = {
            "digest": "sha256:prov",
            "annotations": {"in-toto.io/predicate-type": "https://slsa.dev/provenance/v1"},
        }
        self.answers = {"sha256:att": json.dumps({"layers": [provenance_layer]})}
        dependencies = []
        for reference, base_layers in pulled.items():
            name = reference.rpartition("/")[2]
            dependencies.append({"uri": f"pkg:docker/{reference}@latest?digest=sha256:{name}-index&platform=linux"})
            self.answers[f"sha256:{name}-index"] = self._index(
                {"digest": f"sha256:{name}-amd64", "platform": {"os": "linux", "architecture": "amd64"}}
            )
            self.configs[f"sha256:{name}-amd64"] = base_layers
        self.answers["sha256:prov"] = json.dumps(
            {"predicate": {"buildDefinition": {"resolvedDependencies": dependencies}}}
        )

    @staticmethod
    def _index(*manifests: dict[str, object]) -> str:
        return json.dumps({"mediaType": "application/vnd.oci.image.index.v1+json", "manifests": manifests})

    def crane(self, args: list[str]) -> str:
        self.commands.append(args)
        command, reference = args
        digest = reference.partition("@")[2]
        if command == "config":
            return json.dumps({"rootfs": {"type": "layers", "diff_ids": self.configs[digest]}})
        return self.answers[digest] if digest else self.image_index

    def detect(self, image: str = "registry.example:5000/team/app:v1") -> ChainguardBaseImage | None:
        with (
            patch("sbomify_action._generation.chainguard.ensure_runtime"),
            patch("sbomify_action._generation.chainguard._get_current_platform", return_value="linux/amd64"),
            patch("sbomify_action._generation.chainguard._run_crane", side_effect=self.crane),
        ):
            return detect_chainguard_image(image)


class TestDetectFromProvenance:
    PYTHON = ["sha256:p1", "sha256:p2", "sha256:p3"]
    PYTHON_DEV = [*PYTHON, "sha256:dev"]
    STATIC = ["sha256:s1"]

    def test_detects_the_base_the_image_was_built_on(self):
        registry = FakeRegistry([*self.PYTHON, "sha256:app"], {"cgr.dev/chainguard/python": self.PYTHON})
        assert registry.detect() == ChainguardBaseImage("cgr.dev/chainguard/python", "sha256:python-amd64")
        # The registry's port survives, the tag does not.
        assert ["manifest", "registry.example:5000/team/app@sha256:att"] in registry.commands

    def test_a_builder_stage_is_not_the_base(self):
        """The usual multi-stage build: compile on one Chainguard image, ship on another."""
        pulled = {"cgr.dev/chainguard/go": ["sha256:g1", "sha256:g2"], "cgr.dev/chainguard/static": self.STATIC}
        base = FakeRegistry([*self.STATIC, "sha256:app"], pulled).detect()
        assert base == ChainguardBaseImage("cgr.dev/chainguard/static", "sha256:static-amd64")

    def test_a_chainguard_builder_under_another_base_is_not_reported(self):
        registry = FakeRegistry(["sha256:debian", "sha256:app"], {"cgr.dev/chainguard/go": ["sha256:g1"]})
        assert registry.detect() is None

    def test_the_deepest_base_wins(self):
        pulled = {"cgr.dev/chainguard/python": self.PYTHON, "cgr.dev/chainguard/python-dev": self.PYTHON_DEV}
        base = FakeRegistry([*self.PYTHON_DEV, "sha256:app"], pulled).detect()
        assert base is not None and base.image_ref == "cgr.dev/chainguard/python-dev"

    @pytest.mark.parametrize("reference", ["evil.example/cgr.dev/chainguard/python", "cgr.dev/other/python"])
    def test_another_registry_or_organisation_is_not_chainguard(self, reference):
        assert FakeRegistry([*self.PYTHON, "sha256:app"], {reference: self.PYTHON}).detect() is None

    @pytest.mark.parametrize("layers", [[], ["sha256:squashed"]])
    def test_an_image_that_does_not_show_its_base_is_scanned(self, layers):
        assert FakeRegistry(layers, {"cgr.dev/chainguard/python": self.PYTHON}).detect() is None

    def test_a_base_without_readable_layers_is_not_a_match(self):
        assert FakeRegistry(self.PYTHON, {"cgr.dev/chainguard/python": []}).detect() is None

    @patch("sbomify_action._generation.chainguard.ensure_runtime")
    @patch("sbomify_action._generation.chainguard._run_crane")
    def test_no_chainguard_in_provenance(self, mock_crane, mock_which):
        mock_crane.side_effect = [
            MANIFEST_WITH_ATTESTATION,
            ATTESTATION_MANIFEST,
            PROVENANCE_WITHOUT_CHAINGUARD,
        ]

        result = detect_chainguard_image("myapp:latest")
        assert result is None

    @patch("sbomify_action._generation.chainguard.ensure_runtime")
    @patch("sbomify_action._generation.chainguard._run_crane")
    def test_no_attestation_manifest(self, mock_crane, mock_which):
        # Image index without attestation manifest
        simple_manifest = json.dumps(
            {
                "schemaVersion": 2,
                "mediaType": "application/vnd.oci.image.index.v1+json",
                "manifests": [
                    {
                        "mediaType": "application/vnd.oci.image.manifest.v1+json",
                        "digest": "sha256:abc123",
                        "platform": {"architecture": "amd64", "os": "linux"},
                    },
                ],
            }
        )
        mock_crane.side_effect = [simple_manifest]

        result = detect_chainguard_image("oldimage:latest")
        assert result is None

    @patch("sbomify_action._generation.chainguard._run_crane")
    def test_tolerates_attestation_entry_missing_digest(self, mock_crane):
        """An image-index attestation entry that matches the annotation but lacks
        a 'digest' key must NOT raise KeyError — _detect_chainguard_from_provenance
        returns None. Mirrors the _resolve_platform_digest hardening for the
        provenance code path (off-spec/malformed registry responses)."""
        index_no_digest = json.dumps(
            {
                "schemaVersion": 2,
                "mediaType": "application/vnd.oci.image.index.v1+json",
                "manifests": [
                    {
                        "mediaType": "application/vnd.oci.image.manifest.v1+json",
                        "annotations": {"vnd.docker.reference.type": "attestation-manifest"},
                        # no "digest" key — must not KeyError
                    },
                ],
            }
        )
        mock_crane.return_value = index_no_digest

        assert _detect_chainguard_from_provenance("nginx:latest") is None

    @pytest.mark.parametrize("image", ["myapp:latest", "cgr.dev/chainguard/python:latest"])
    @pytest.mark.parametrize("failure", [subprocess.TimeoutExpired("crane", 60), PermissionError("crane")])
    @patch("sbomify_action._generation.chainguard.ensure_runtime")
    @patch("sbomify_action._generation.chainguard._run_crane")
    def test_a_registry_that_stalls_leaves_the_image_to_the_scan(self, mock_crane, mock_ensure, failure, image):
        mock_crane.side_effect = failure
        assert detect_chainguard_image(image) is None
        mock_crane.assert_called_once()


class TestFetchChainguardSbom:
    @patch("sbomify_action._generation.chainguard.ensure_runtime")
    @patch("sbomify_action._generation.chainguard._run_cosign")
    def test_fetches_spdx_sbom(self, mock_cosign, mock_which):
        cosign_output = _make_cosign_attestation_output(SAMPLE_SPDX_SBOM)
        mock_cosign.return_value = cosign_output

        info = ChainguardBaseImage(
            image_ref="cgr.dev/chainguard/python",
            digest="sha256:abc123",
        )
        result = fetch_chainguard_sbom(info)

        assert result["spdxVersion"] == "SPDX-2.3"
        assert len(result["packages"]) == 3

    @patch("sbomify_action._generation.chainguard.ensure_runtime")
    @patch("sbomify_action._generation.chainguard._run_cosign")
    def test_the_signature_is_checked_against_chainguards_identity(self, mock_cosign, mock_which):
        mock_cosign.return_value = _make_cosign_attestation_output(SAMPLE_SPDX_SBOM)
        fetch_chainguard_sbom(ChainguardBaseImage(image_ref="cgr.dev/chainguard/python", digest="sha256:abc"))

        (arguments,) = mock_cosign.call_args.args
        assert arguments[0] == "verify-attestation"
        assert arguments[-1] == "cgr.dev/chainguard/python@sha256:abc"
        options = dict(zip(arguments[1:-1:2], arguments[2:-1:2], strict=True))
        # Exact values: a pattern or a missing option would accept other signers.
        assert options == {
            "--type": "https://spdx.dev/Document",
            "--certificate-oidc-issuer": "https://token.actions.githubusercontent.com",
            "--certificate-identity": "https://github.com/chainguard-images/images/.github/workflows/release.yaml"
            "@refs/heads/main",
        }

    @pytest.mark.parametrize(
        "failure",
        [
            subprocess.CalledProcessError(1, "cosign", stderr="Error: no matching attestations"),
            subprocess.TimeoutExpired("cosign", 120),
            PermissionError("cosign"),
        ],
    )
    @patch("sbomify_action._generation.chainguard.ensure_runtime")
    @patch("sbomify_action._generation.chainguard._run_cosign")
    def test_an_unverified_sbom_is_refused(self, mock_cosign, mock_which, failure):
        """RuntimeError is what the caller answers with a normal scan."""
        mock_cosign.side_effect = failure
        with pytest.raises(RuntimeError):
            fetch_chainguard_sbom(ChainguardBaseImage(image_ref="cgr.dev/chainguard/python", digest="sha256:abc"))

    @patch("sbomify_action._generation.chainguard.ensure_runtime")
    @patch("sbomify_action._generation.chainguard._run_cosign")
    def test_no_spdx_attestation_raises(self, mock_cosign, mock_which):
        # Return a non-SPDX attestation
        payload = {"predicateType": "https://slsa.dev/provenance/v1", "predicate": {}}
        encoded = base64.b64encode(json.dumps(payload).encode()).decode()
        envelope = {"payload": encoded}
        mock_cosign.return_value = json.dumps(envelope)

        info = ChainguardBaseImage(image_ref="cgr.dev/chainguard/python", digest="sha256:abc")

        with pytest.raises(RuntimeError, match="No SPDX SBOM found"):
            fetch_chainguard_sbom(info)

    @patch(
        "sbomify_action._generation.chainguard.ensure_runtime",
        side_effect=SBOMGenerationError("no pinned runtime"),
    )
    def test_cosign_not_available_raises(self, mock_ensure):
        info = ChainguardBaseImage(image_ref="cgr.dev/chainguard/python", digest="sha256:abc")
        with pytest.raises(RuntimeError, match="cosign unavailable"):
            fetch_chainguard_sbom(info)


class TestConvertSpdxToCyclonedx:
    def test_converts_basic_sbom(self):
        result = convert_spdx_to_cyclonedx(SAMPLE_SPDX_SBOM, "1.6")

        # Parse the result as JSON
        cdx = json.loads(result)
        assert cdx["bomFormat"] == "CycloneDX"
        assert cdx["specVersion"] == "1.6"

        # Should have components (glibc, libssl3 — image is metadata.component)
        assert len(cdx.get("components", [])) == 2

        # Check metadata.component is the described package
        meta_comp = cdx.get("metadata", {}).get("component", {})
        assert meta_comp.get("type") == "container"

        # Check a component has the correct PURL
        component_names = {c["name"] for c in cdx["components"]}
        assert "glibc" in component_names
        assert "libssl3" in component_names

        # Check purl is set
        for comp in cdx["components"]:
            if comp["name"] == "glibc":
                assert "pkg:apk/wolfi/glibc" in comp.get("purl", "")
                assert comp["version"] == "2.43-r3"

    def test_converts_with_supplier(self):
        result = convert_spdx_to_cyclonedx(SAMPLE_SPDX_SBOM, "1.6")
        cdx = json.loads(result)

        for comp in cdx["components"]:
            if comp["name"] == "glibc":
                supplier = comp.get("supplier", {})
                assert supplier.get("name") == "Wolfi"

    def test_converts_with_hashes(self):
        result = convert_spdx_to_cyclonedx(SAMPLE_SPDX_SBOM, "1.6")
        cdx = json.loads(result)

        for comp in cdx["components"]:
            if comp["name"] == "glibc":
                assert len(comp.get("hashes", [])) > 0
                assert comp["hashes"][0]["alg"] == "SHA-256"

    def test_converts_with_creation_info(self):
        result = convert_spdx_to_cyclonedx(SAMPLE_SPDX_SBOM, "1.6")
        cdx = json.loads(result)

        metadata = cdx.get("metadata", {})
        assert "timestamp" in metadata

    def test_spec_version_1_5(self):
        result = convert_spdx_to_cyclonedx(SAMPLE_SPDX_SBOM, "1.5")
        cdx = json.loads(result)
        assert cdx["specVersion"] == "1.5"

    def test_empty_packages(self):
        empty_sbom = {
            "spdxVersion": "SPDX-2.3",
            "creationInfo": {"created": "2026-01-01T00:00:00Z", "creators": []},
            "packages": [],
            "documentDescribes": [],
        }
        result = convert_spdx_to_cyclonedx(empty_sbom, "1.6")
        cdx = json.loads(result)
        assert cdx["bomFormat"] == "CycloneDX"
        assert len(cdx.get("components", [])) == 0
