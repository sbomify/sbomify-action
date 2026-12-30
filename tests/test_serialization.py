"""Tests for the serialization module, including dependency graph sanitization."""

import contextlib
import copy
import json
import os
from pathlib import Path
from unittest.mock import patch

import pytest
from cyclonedx.model import BomRef
from cyclonedx.model.bom import Bom
from cyclonedx.model.component import Component, ComponentType
from cyclonedx.model.dependency import Dependency
from license_expression import get_spdx_licensing

from sbomify_action.serialization import (
    _UNKNOWN_VERSION,
    SPDX_PACKAGE_PURPOSE_FIXES,
    _extract_component_info_from_purl,
    _fix_purl_encoding_bugs_in_json,
    _is_invalid_purl,
    _spdx_licensing_singleton,
    link_root_dependencies,
    load_cyclonedx_bom,
    normalize_purl,
    restore_spdx_document_describes,
    sanitize_cyclonedx_licenses,
    sanitize_dependency_graph,
    sanitize_purls,
    sanitize_spdx_json_file,
    sanitize_spdx_licenses,
    sanitize_spdx_purls,
    serialize_cyclonedx_bom,
)
from sbomify_action.validation import validate_sbom_data


class TestExtractComponentInfoFromPurl:
    """Tests for PURL parsing helper function."""

    def test_simple_npm_purl(self):
        """Test parsing a simple npm PURL."""
        name, version, namespace, purl_obj = _extract_component_info_from_purl("pkg:npm/lodash@4.17.21")
        assert name == "lodash"
        assert version == "4.17.21"
        assert namespace is None
        assert purl_obj is not None
        assert purl_obj.type == "npm"
        assert purl_obj.name == "lodash"

    def test_scoped_npm_purl(self):
        """Test parsing a scoped npm PURL with URL-encoded @ symbol."""
        name, version, namespace, purl_obj = _extract_component_info_from_purl("pkg:npm/%40scope/package@1.0.0")
        assert name == "package"
        assert version == "1.0.0"
        assert namespace == "@scope"
        assert purl_obj is not None

    def test_pypi_purl(self):
        """Test parsing a PyPI PURL."""
        name, version, namespace, purl_obj = _extract_component_info_from_purl("pkg:pypi/requests@2.31.0")
        assert name == "requests"
        assert version == "2.31.0"
        assert namespace is None

    def test_maven_purl_with_group(self):
        """Test parsing a Maven PURL with namespace."""
        name, version, namespace, purl_obj = _extract_component_info_from_purl(
            "pkg:maven/org.apache.commons/commons-lang3@3.12.0"
        )
        assert name == "commons-lang3"
        assert version == "3.12.0"
        assert namespace == "org.apache.commons"

    def test_purl_without_version(self):
        """Test parsing a PURL without version."""
        name, version, namespace, purl_obj = _extract_component_info_from_purl("pkg:npm/lodash")
        assert name == "lodash"
        assert version is None
        assert namespace is None
        assert purl_obj is not None  # PURL object should still be valid

    def test_purl_with_qualifiers(self):
        """Test parsing a PURL with qualifiers after version."""
        name, version, namespace, purl_obj = _extract_component_info_from_purl("pkg:npm/lodash@4.17.21?arch=x86")
        assert name == "lodash"
        assert version == "4.17.21"
        assert namespace is None
        # Qualifiers are preserved in the PackageURL object
        assert purl_obj.qualifiers == {"arch": "x86"}

    def test_invalid_purl_no_pkg_prefix(self):
        """Test that non-PURL strings return None."""
        name, version, namespace, purl_obj = _extract_component_info_from_purl("not-a-purl")
        assert name is None
        assert version is None
        assert namespace is None
        assert purl_obj is None

    def test_invalid_purl_no_slash(self):
        """Test that malformed PURL without slash returns None."""
        name, version, namespace, purl_obj = _extract_component_info_from_purl("pkg:npm")
        assert name is None
        assert version is None
        assert namespace is None
        assert purl_obj is None


class TestSanitizeDependencyGraph:
    """Tests for dependency graph sanitization."""

    def test_no_orphaned_refs_returns_zero(self):
        """Test that a valid BOM with no orphans returns 0."""
        bom = Bom()
        comp1 = Component(
            name="comp1",
            type=ComponentType.LIBRARY,
            version="1.0.0",
            bom_ref=BomRef("pkg:npm/comp1@1.0.0"),
        )
        comp2 = Component(
            name="comp2",
            type=ComponentType.LIBRARY,
            version="1.0.0",
            bom_ref=BomRef("pkg:npm/comp2@1.0.0"),
        )
        bom.components.add(comp1)
        bom.components.add(comp2)

        # Add valid dependency
        dep = Dependency(ref=comp1.bom_ref)
        dep2 = Dependency(ref=comp2.bom_ref)
        dep.dependencies.add(dep2)
        bom.dependencies.add(dep)

        stubs_added = sanitize_dependency_graph(bom)
        assert stubs_added == 0
        assert len(bom.components) == 2

    def test_adds_stub_for_orphaned_nested_dependency(self):
        """Test that a stub is added for orphaned nested dependency reference."""
        bom = Bom()
        comp1 = Component(
            name="comp1",
            type=ComponentType.LIBRARY,
            version="1.0.0",
            bom_ref=BomRef("pkg:npm/comp1@1.0.0"),
        )
        bom.components.add(comp1)

        # Add dependency that references unknown component
        unknown_ref = BomRef("pkg:npm/unknown@2.0.0")
        dep = Dependency(ref=comp1.bom_ref)
        dep.dependencies.add(Dependency(ref=unknown_ref))
        bom.dependencies.add(dep)

        stubs_added = sanitize_dependency_graph(bom)
        assert stubs_added == 1
        assert len(bom.components) == 2

        # Find the stub component
        stub = None
        for comp in bom.components:
            if comp.bom_ref and comp.bom_ref.value == "pkg:npm/unknown@2.0.0":
                stub = comp
                break

        assert stub is not None
        assert stub.name == "unknown"
        assert stub.version == "2.0.0"
        assert stub.type == ComponentType.LIBRARY

    def test_adds_stub_for_orphaned_top_level_dependency(self):
        """Test that a stub is added for orphaned top-level dependency entry."""
        bom = Bom()
        comp1 = Component(
            name="comp1",
            type=ComponentType.LIBRARY,
            version="1.0.0",
            bom_ref=BomRef("pkg:npm/comp1@1.0.0"),
        )
        bom.components.add(comp1)

        # Add dependency entry for component that doesn't exist
        orphan_dep = Dependency(ref=BomRef("pkg:npm/orphan@1.0.0"))
        bom.dependencies.add(orphan_dep)

        stubs_added = sanitize_dependency_graph(bom)
        assert stubs_added == 1
        assert len(bom.components) == 2

    def test_handles_scoped_npm_packages(self):
        """Test that scoped npm packages are parsed correctly."""
        bom = Bom()
        comp1 = Component(
            name="comp1",
            type=ComponentType.LIBRARY,
            version="1.0.0",
            bom_ref=BomRef("pkg:npm/comp1@1.0.0"),
        )
        bom.components.add(comp1)

        # Add dependency referencing scoped package
        scoped_ref = BomRef("pkg:npm/%40vue/chartjs@3.5.1")
        dep = Dependency(ref=comp1.bom_ref)
        dep.dependencies.add(Dependency(ref=scoped_ref))
        bom.dependencies.add(dep)

        stubs_added = sanitize_dependency_graph(bom)
        assert stubs_added == 1

        # Find the stub
        stub = None
        for comp in bom.components:
            if comp.bom_ref and comp.bom_ref.value == "pkg:npm/%40vue/chartjs@3.5.1":
                stub = comp
                break

        assert stub is not None
        assert stub.name == "chartjs"
        # CycloneDX Component uses 'group' field for PURL namespace (e.g., npm scopes)
        assert stub.group == "@vue"
        assert stub.version == "3.5.1"

    def test_handles_non_purl_refs(self):
        """Test that non-PURL refs get a stub with ref as name."""
        bom = Bom()
        comp1 = Component(
            name="comp1",
            type=ComponentType.LIBRARY,
            version="1.0.0",
            bom_ref=BomRef("comp1-ref"),
        )
        bom.components.add(comp1)

        # Add dependency with non-PURL ref
        weird_ref = BomRef("some-weird-ref-format")
        dep = Dependency(ref=comp1.bom_ref)
        dep.dependencies.add(Dependency(ref=weird_ref))
        bom.dependencies.add(dep)

        stubs_added = sanitize_dependency_graph(bom)
        assert stubs_added == 1

        # Find the stub
        stub = None
        for comp in bom.components:
            if comp.bom_ref and comp.bom_ref.value == "some-weird-ref-format":
                stub = comp
                break

        assert stub is not None
        assert stub.name == "some-weird-ref-format"
        assert stub.version == _UNKNOWN_VERSION

    def test_multiple_orphaned_refs(self):
        """Test that multiple orphaned refs are all handled."""
        bom = Bom()
        comp1 = Component(
            name="comp1",
            type=ComponentType.LIBRARY,
            version="1.0.0",
            bom_ref=BomRef("pkg:npm/comp1@1.0.0"),
        )
        bom.components.add(comp1)

        # Add multiple orphaned dependencies
        dep = Dependency(ref=comp1.bom_ref)
        dep.dependencies.add(Dependency(ref=BomRef("pkg:npm/orphan1@1.0.0")))
        dep.dependencies.add(Dependency(ref=BomRef("pkg:npm/orphan2@2.0.0")))
        dep.dependencies.add(Dependency(ref=BomRef("pkg:npm/orphan3@3.0.0")))
        bom.dependencies.add(dep)

        stubs_added = sanitize_dependency_graph(bom)
        assert stubs_added == 3
        assert len(bom.components) == 4  # Original + 3 stubs

    def test_metadata_component_not_treated_as_orphan(self):
        """Test that metadata component refs are recognized as valid."""
        bom = Bom()

        # Add metadata component
        main_component = Component(
            name="main-app",
            type=ComponentType.APPLICATION,
            version="1.0.0",
            bom_ref=BomRef("pkg:npm/main-app@1.0.0"),
        )
        bom.metadata.component = main_component

        # Add dependency entry for metadata component
        main_dep = Dependency(ref=main_component.bom_ref)
        bom.dependencies.add(main_dep)

        stubs_added = sanitize_dependency_graph(bom)
        assert stubs_added == 0
        assert len(bom.components) == 0  # No stubs added

    def test_a_component_is_known_wherever_it_sits(self):
        """A stub for a component that is there, one level down, describes it a second time."""
        document = {
            "bomFormat": "CycloneDX",
            "specVersion": "1.6",
            "metadata": {
                "component": {
                    "type": "application",
                    "name": "app",
                    "bom-ref": "root",
                    "components": [{"type": "library", "name": "module", "bom-ref": "module"}],
                },
                "tools": {
                    "components": [{"type": "application", "name": "tool", "bom-ref": "tool"}],
                    "services": [{"name": "scanner", "bom-ref": "scanner"}],
                },
            },
            "components": [
                {
                    "type": "library",
                    "name": "outer",
                    "bom-ref": "outer",
                    "components": [
                        {
                            "type": "library",
                            "name": "inner",
                            "bom-ref": "inner",
                            "components": [{"type": "library", "name": "innermost", "bom-ref": "innermost"}],
                        }
                    ],
                }
            ],
            "services": [{"name": "api", "bom-ref": "api", "services": [{"name": "auth", "bom-ref": "auth"}]}],
            "dependencies": [
                {"ref": "root", "dependsOn": ["module", "outer", "api"]},
                {"ref": "inner", "dependsOn": ["innermost", "auth"]},
                {"ref": "tool", "dependsOn": ["scanner"]},
            ],
        }
        bom = load_cyclonedx_bom(json.loads(json.dumps(document)))

        assert sanitize_dependency_graph(bom) == 0
        assert json.loads(serialize_cyclonedx_bom(bom, "1.6")) == document

    def test_stubs_are_added_in_the_same_order_every_time(self):
        bom = Bom()
        root = Dependency(ref=BomRef("root"))
        root.dependencies.update(Dependency(ref=BomRef(f"pkg:npm/p{n}@1")) for n in range(20))
        bom.dependencies.add(root)

        with patch("sbomify_action.serialization.get_transformation_tracker") as tracker:
            sanitize_dependency_graph(bom)

        added = [call.args[0] for call in tracker.return_value.record_stub_added.call_args_list]
        assert added == sorted(added)

    def test_bom_validates_after_sanitization(self):
        """Test that the BOM passes validation after sanitization."""
        bom = Bom()
        comp1 = Component(
            name="comp1",
            type=ComponentType.LIBRARY,
            version="1.0.0",
            bom_ref=BomRef("pkg:npm/comp1@1.0.0"),
        )
        bom.components.add(comp1)

        # Add orphaned dependency that would fail validation
        orphan_ref = BomRef("pkg:npm/vue-chartjs@3.5.1")
        dep = Dependency(ref=comp1.bom_ref)
        dep.dependencies.add(Dependency(ref=orphan_ref))
        bom.dependencies.add(dep)

        # Before sanitization, validation would fail
        # (we don't call validate() directly as it throws)

        # Sanitize
        stubs_added = sanitize_dependency_graph(bom)
        assert stubs_added == 1

        # After sanitization, validation should pass
        bom.validate()  # Should not raise


class TestSerializeCycloneDxBom:
    """Tests for CycloneDX BOM serialization."""

    def test_serialize_with_explicit_version(self):
        """Test serialization with explicit version."""
        bom = Bom()
        comp = Component(
            name="test",
            type=ComponentType.LIBRARY,
            version="1.0.0",
        )
        bom.components.add(comp)

        result = serialize_cyclonedx_bom(bom, "1.6")
        assert '"bomFormat": "CycloneDX"' in result
        assert '"specVersion": "1.6"' in result

    def test_serialize_requires_version(self):
        """Test that serialization fails without version."""
        bom = Bom()
        with pytest.raises(ValueError, match="spec_version is required"):
            serialize_cyclonedx_bom(bom, None)

    def test_serialize_captures_dependency_warning(self, caplog):
        """Test that incomplete dependency graph warning is captured and re-emitted cleanly."""
        import logging

        # Create a BOM with root component and other components but no dependencies
        # This triggers the CycloneDX library warning about incomplete dependency graph
        bom = Bom()

        # Add a root component (metadata.component)
        root = Component(
            name="my-app",
            type=ComponentType.APPLICATION,
            version="1.0.0",
            bom_ref=BomRef("my-app-ref"),
        )
        bom.metadata.component = root

        # Add other components
        dep1 = Component(
            name="lodash",
            type=ComponentType.LIBRARY,
            version="4.17.21",
            bom_ref=BomRef("pkg:npm/lodash@4.17.21"),
        )
        bom.components.add(dep1)

        # No dependencies defined - this should trigger the warning
        with caplog.at_level(logging.WARNING):
            result = serialize_cyclonedx_bom(bom, "1.6")

        # Verify we got a result
        assert '"bomFormat": "CycloneDX"' in result

        # Verify our cleaned-up warning was logged (not the raw library warning)
        assert any("SBOM dependency graph is incomplete" in record.message for record in caplog.records)
        assert any("my-app" in record.message for record in caplog.records)
        assert any("SBOM generator doesn't track" in record.message for record in caplog.records)

    def test_serialize_no_warning_when_dependencies_defined(self, caplog):
        """Test that no warning is emitted when dependencies are properly defined."""
        import logging

        bom = Bom()

        # Add a root component
        root = Component(
            name="my-app",
            type=ComponentType.APPLICATION,
            version="1.0.0",
            bom_ref=BomRef("my-app-ref"),
        )
        bom.metadata.component = root

        # Add a dependency component
        dep1 = Component(
            name="lodash",
            type=ComponentType.LIBRARY,
            version="4.17.21",
            bom_ref=BomRef("pkg:npm/lodash@4.17.21"),
        )
        bom.components.add(dep1)

        # Define dependencies properly - root depends on lodash
        root_dep = Dependency(ref=root.bom_ref)
        lodash_dep = Dependency(ref=dep1.bom_ref)
        root_dep.dependencies.add(lodash_dep)
        bom.dependencies.add(root_dep)

        with caplog.at_level(logging.WARNING):
            result = serialize_cyclonedx_bom(bom, "1.6")

        # Verify we got a result
        assert '"bomFormat": "CycloneDX"' in result

        # No dependency warning should be logged
        assert not any("SBOM dependency graph is incomplete" in record.message for record in caplog.records)

    def test_serialize_no_warning_when_no_components(self, caplog):
        """Test that no warning is emitted when there are no components (just root)."""
        import logging

        bom = Bom()

        # Add only a root component, no other components
        root = Component(
            name="my-app",
            type=ComponentType.APPLICATION,
            version="1.0.0",
            bom_ref=BomRef("my-app-ref"),
        )
        bom.metadata.component = root

        with caplog.at_level(logging.WARNING):
            result = serialize_cyclonedx_bom(bom, "1.6")

        # Verify we got a result
        assert '"bomFormat": "CycloneDX"' in result

        # No dependency warning should be logged (no components to depend on)
        assert not any("SBOM dependency graph is incomplete" in record.message for record in caplog.records)


class TestLinkRootDependencies:
    """Tests for linking top-level components to root component."""

    def test_flat_graph_links_all_components(self):
        """Test that flat graph (no existing dependencies) links all components to root."""
        bom = Bom()

        # Add root component
        root = Component(
            name="my-container",
            type=ComponentType.CONTAINER,
            version="1.0.0",
            bom_ref=BomRef("pkg:oci/my-container@sha256:abc123"),
        )
        bom.metadata.component = root

        # Add components (flat - no dependencies between them)
        comp1 = Component(
            name="apt",
            type=ComponentType.LIBRARY,
            version="2.0.0",
            bom_ref=BomRef("pkg:generic/apt"),
        )
        comp2 = Component(
            name="bash",
            type=ComponentType.LIBRARY,
            version="5.0.0",
            bom_ref=BomRef("pkg:generic/bash"),
        )
        comp3 = Component(
            name="curl",
            type=ComponentType.LIBRARY,
            version="7.0.0",
            bom_ref=BomRef("pkg:generic/curl"),
        )
        bom.components.add(comp1)
        bom.components.add(comp2)
        bom.components.add(comp3)

        # Add empty dependency entries (like container SBOMs have)
        bom.dependencies.add(Dependency(ref=root.bom_ref))
        bom.dependencies.add(Dependency(ref=comp1.bom_ref))
        bom.dependencies.add(Dependency(ref=comp2.bom_ref))
        bom.dependencies.add(Dependency(ref=comp3.bom_ref))

        # Link root dependencies
        linked = link_root_dependencies(bom)

        # All 3 components should be linked to root
        assert linked == 3

        # Find root dependency entry and verify it has all components
        root_dep = None
        for dep in bom.dependencies:
            if dep.ref.value == root.bom_ref.value:
                root_dep = dep
                break

        assert root_dep is not None
        dep_refs = {d.ref.value for d in root_dep.dependencies}
        assert dep_refs == {"pkg:generic/apt", "pkg:generic/bash", "pkg:generic/curl"}

    def test_hierarchical_graph_preserves_tree(self):
        """Test that hierarchical graph only links top-level components, preserving tree."""
        bom = Bom()

        # Add root component
        root = Component(
            name="my-app",
            type=ComponentType.APPLICATION,
            version="1.0.0",
            bom_ref=BomRef("my-app-ref"),
        )
        bom.metadata.component = root

        # Add components with hierarchy: express -> body-parser -> bytes, lodash standalone
        express = Component(
            name="express",
            type=ComponentType.LIBRARY,
            version="4.18.0",
            bom_ref=BomRef("pkg:npm/express@4.18.0"),
        )
        body_parser = Component(
            name="body-parser",
            type=ComponentType.LIBRARY,
            version="1.20.0",
            bom_ref=BomRef("pkg:npm/body-parser@1.20.0"),
        )
        bytes_pkg = Component(
            name="bytes",
            type=ComponentType.LIBRARY,
            version="3.1.0",
            bom_ref=BomRef("pkg:npm/bytes@3.1.0"),
        )
        lodash = Component(
            name="lodash",
            type=ComponentType.LIBRARY,
            version="4.17.21",
            bom_ref=BomRef("pkg:npm/lodash@4.17.21"),
        )
        bom.components.add(express)
        bom.components.add(body_parser)
        bom.components.add(bytes_pkg)
        bom.components.add(lodash)

        # Set up dependency hierarchy
        root_dep = Dependency(ref=root.bom_ref)
        bom.dependencies.add(root_dep)

        express_dep = Dependency(ref=express.bom_ref)
        body_parser_dep_for_express = Dependency(ref=body_parser.bom_ref)
        express_dep.dependencies.add(body_parser_dep_for_express)
        bom.dependencies.add(express_dep)

        body_parser_dep = Dependency(ref=body_parser.bom_ref)
        bytes_dep_for_body_parser = Dependency(ref=bytes_pkg.bom_ref)
        body_parser_dep.dependencies.add(bytes_dep_for_body_parser)
        bom.dependencies.add(body_parser_dep)

        bom.dependencies.add(Dependency(ref=bytes_pkg.bom_ref))
        bom.dependencies.add(Dependency(ref=lodash.bom_ref))

        # Link root dependencies
        linked = link_root_dependencies(bom)

        # Only express and lodash should be linked (not body-parser or bytes)
        assert linked == 2

        # Find root dependency entry and verify
        for dep in bom.dependencies:
            if dep.ref.value == root.bom_ref.value:
                dep_refs = {d.ref.value for d in dep.dependencies}
                assert dep_refs == {"pkg:npm/express@4.18.0", "pkg:npm/lodash@4.17.21"}
                break

    def test_root_with_existing_deps_not_modified(self):
        """Test that root with existing dependencies is not modified."""
        bom = Bom()

        # Add root component
        root = Component(
            name="my-app",
            type=ComponentType.APPLICATION,
            version="1.0.0",
            bom_ref=BomRef("my-app-ref"),
        )
        bom.metadata.component = root

        # Add components
        comp1 = Component(
            name="lodash",
            type=ComponentType.LIBRARY,
            version="4.17.21",
            bom_ref=BomRef("pkg:npm/lodash@4.17.21"),
        )
        comp2 = Component(
            name="express",
            type=ComponentType.LIBRARY,
            version="4.18.0",
            bom_ref=BomRef("pkg:npm/express@4.18.0"),
        )
        bom.components.add(comp1)
        bom.components.add(comp2)

        # Root already has dependencies defined
        root_dep = Dependency(ref=root.bom_ref)
        root_dep.dependencies.add(Dependency(ref=comp1.bom_ref))
        bom.dependencies.add(root_dep)

        # Try to link - should do nothing
        linked = link_root_dependencies(bom)

        assert linked == 0

        # Verify root still has only lodash (express not added)
        for dep in bom.dependencies:
            if dep.ref.value == root.bom_ref.value:
                dep_refs = {d.ref.value for d in dep.dependencies}
                assert dep_refs == {"pkg:npm/lodash@4.17.21"}
                break

    def test_no_root_component_does_nothing(self):
        """Test that BOM without root component is not modified."""
        bom = Bom()

        # Add components but no root
        comp1 = Component(
            name="lodash",
            type=ComponentType.LIBRARY,
            version="4.17.21",
            bom_ref=BomRef("pkg:npm/lodash@4.17.21"),
        )
        bom.components.add(comp1)

        linked = link_root_dependencies(bom)

        assert linked == 0

    def test_root_without_bomref_gets_one_to_be_linked_by(self):
        """The graph names components by bom-ref, so linking the root gives it one.

        Linking used to skip it and leave it to the serializer, which writes a
        random one, so that the next step linked it by that.
        """
        bom = Bom()

        # Add root component without bom-ref
        root = Component(
            name="my-app",
            type=ComponentType.APPLICATION,
            version="1.0.0",
        )
        bom.metadata.component = root

        # Add components
        comp1 = Component(
            name="lodash",
            type=ComponentType.LIBRARY,
            version="4.17.21",
            bom_ref=BomRef("pkg:npm/lodash@4.17.21"),
        )
        bom.components.add(comp1)

        linked = link_root_dependencies(bom)

        assert linked == 1
        assert root.bom_ref.value == "my-app@1.0.0"

    def test_creates_root_dep_entry_if_missing(self):
        """Test that root dependency entry is created if it doesn't exist."""
        bom = Bom()

        # Add root component
        root = Component(
            name="my-app",
            type=ComponentType.APPLICATION,
            version="1.0.0",
            bom_ref=BomRef("my-app-ref"),
        )
        bom.metadata.component = root

        # Add component
        comp1 = Component(
            name="lodash",
            type=ComponentType.LIBRARY,
            version="4.17.21",
            bom_ref=BomRef("pkg:npm/lodash@4.17.21"),
        )
        bom.components.add(comp1)

        # Don't add root to dependencies - it should be created
        bom.dependencies.add(Dependency(ref=comp1.bom_ref))

        linked = link_root_dependencies(bom)

        assert linked == 1

        # Verify root dependency entry was created with lodash
        root_dep_found = False
        for dep in bom.dependencies:
            if dep.ref.value == root.bom_ref.value:
                root_dep_found = True
                dep_refs = {d.ref.value for d in dep.dependencies}
                assert dep_refs == {"pkg:npm/lodash@4.17.21"}
                break

        assert root_dep_found

    def test_no_components_does_nothing(self):
        """Test that BOM with root but no components does nothing."""
        bom = Bom()

        # Add root component only
        root = Component(
            name="my-app",
            type=ComponentType.APPLICATION,
            version="1.0.0",
            bom_ref=BomRef("my-app-ref"),
        )
        bom.metadata.component = root

        linked = link_root_dependencies(bom)

        assert linked == 0


class TestIsInvalidPurl:
    """Tests for PURL validation helper function."""

    def test_valid_npm_purl(self):
        """Test that a valid npm PURL is accepted."""
        is_invalid, reason = _is_invalid_purl("pkg:npm/lodash@4.17.21")
        assert not is_invalid
        assert reason == ""

    def test_valid_maven_purl(self):
        """Test that a valid Maven PURL is accepted."""
        is_invalid, reason = _is_invalid_purl("pkg:maven/org.apache.commons/commons-lang3@3.12.0")
        assert not is_invalid
        assert reason == ""

    def test_file_reference_in_purl_string(self):
        """Test that PURLs with file: references in string are rejected early."""
        is_invalid, reason = _is_invalid_purl("pkg:npm/%40keycloak/admin-ui@1.0.0?vcs_url=file:apps/admin-ui")
        assert is_invalid
        assert "file:" in reason

    def test_file_reference_in_parsed_qualifiers(self):
        """Test that file: references are detected in parsed qualifiers."""
        # This tests the second validation path after PURL parsing
        is_invalid, reason = _is_invalid_purl("pkg:npm/%40keycloak/admin-ui@1.0.0?repository_url=file:../local")
        assert is_invalid
        assert "file:" in reason

    def test_link_reference_in_purl(self):
        """Test that PURLs with link: references are rejected."""
        is_invalid, reason = _is_invalid_purl("pkg:npm/some-pkg@link:../packages/foo")
        assert is_invalid
        assert "link:" in reason

    def test_path_based_version(self):
        """Test that path-based versions are rejected."""
        is_invalid, reason = _is_invalid_purl("pkg:npm/some-pkg@../../packages/foo")
        assert is_invalid
        assert "path-based" in reason

    def test_root_namespace(self):
        """Test that root namespace is rejected."""
        # Test with @root namespace (proper npm scoped package format)
        is_invalid, reason = _is_invalid_purl("pkg:npm/%40root/some-pkg@1.0.0")
        assert is_invalid
        assert "root" in reason

        # Also test unscoped root namespace
        is_invalid, reason = _is_invalid_purl("pkg:npm/root/some-pkg@1.0.0")
        assert is_invalid
        assert "root" in reason

    def test_missing_version_npm_allowed(self):
        """PURLs without version are valid per the PURL spec (ECMA-427)."""
        is_invalid, _ = _is_invalid_purl("pkg:npm/lodash")
        assert not is_invalid

    def test_missing_version_maven_allowed(self):
        """PURLs without version are valid per the PURL spec (ECMA-427)."""
        is_invalid, _ = _is_invalid_purl("pkg:maven/org.apache/commons")
        assert not is_invalid

    def test_missing_version_pypi_allowed(self):
        """Regression test for issue #227 — pypi PURLs without version must be preserved."""
        is_invalid, _ = _is_invalid_purl("pkg:pypi/requests")
        assert not is_invalid

    def test_empty_purl_rejected(self):
        """Test that empty PURL is rejected."""
        is_invalid, reason = _is_invalid_purl("")
        assert is_invalid
        assert "empty" in reason

    def test_malformed_purl(self):
        """Test that malformed PURL is rejected."""
        is_invalid, reason = _is_invalid_purl("not-a-purl")
        assert is_invalid
        assert "malformed" in reason

    def test_deb_without_version_allowed(self):
        """Test that deb packages without version are allowed (version may come from distro)."""
        # deb is not in the list of types that require version
        is_invalid, reason = _is_invalid_purl("pkg:deb/debian/openssl")
        assert not is_invalid


class TestNormalizePurl:
    """Tests for PURL normalization function."""

    def test_no_change_for_valid_encoded_purl(self):
        """Test that valid %40-encoded PURLs are preserved (canonical form per PURL spec)."""
        purl = "pkg:npm/%40scope/package@1.0.0"
        normalized, was_modified = normalize_purl(purl)
        assert not was_modified
        assert normalized == purl

    def test_no_change_for_literal_at_purl(self):
        """Test that PURLs with literal @ are also preserved."""
        purl = "pkg:npm/@scope/package@1.0.0"
        normalized, was_modified = normalize_purl(purl)
        assert not was_modified
        assert normalized == purl

    def test_no_change_for_purl_without_namespace(self):
        """Test that PURLs without namespace are not modified."""
        purl = "pkg:pypi/requests@2.28.0"
        normalized, was_modified = normalize_purl(purl)
        assert not was_modified
        assert normalized == purl

    def test_fixes_double_at_in_version(self):
        """Test that double @@ before version is fixed."""
        purl = "pkg:npm/%40scope/pkg@@1.0.0"
        normalized, was_modified = normalize_purl(purl)
        assert was_modified
        assert "@@" not in normalized
        # Should have single @ before version and not be encoded
        assert "@1.0.0" in normalized
        assert "%401.0.0" not in normalized

    def test_fixes_double_encoded_at(self):
        """Test that double-encoded @ (%40%40) is fixed."""
        purl = "pkg:npm/%40%40scope/pkg@1.0.0"
        normalized, was_modified = normalize_purl(purl)
        assert was_modified
        assert "%40%40" not in normalized

    def test_empty_purl(self):
        """Test that empty PURL returns unchanged."""
        normalized, was_modified = normalize_purl("")
        assert not was_modified
        assert normalized == ""

    def test_none_purl(self):
        """Test that None PURL returns unchanged."""
        normalized, was_modified = normalize_purl(None)
        assert not was_modified
        assert normalized is None


class TestSanitizePurls:
    """Tests for PURL sanitization function."""

    def test_clears_purl_with_file_reference(self):
        """Test that PURLs with file: references are cleared but component kept."""
        from packageurl import PackageURL

        bom = Bom()
        # Valid component
        valid_comp = Component(
            name="lodash",
            type=ComponentType.LIBRARY,
            version="4.17.21",
            bom_ref=BomRef("pkg:npm/lodash@4.17.21"),
            purl=PackageURL.from_string("pkg:npm/lodash@4.17.21"),
        )
        # Component with invalid file: reference in PURL
        invalid_comp = Component(
            name="admin-ui",
            type=ComponentType.LIBRARY,
            version="1.0.0",
            bom_ref=BomRef("pkg:npm/%40keycloak/admin-ui@1.0.0"),
            purl=PackageURL(
                type="npm",
                namespace="@keycloak",
                name="admin-ui",
                version="1.0.0",
                qualifiers={"vcs_url": "file:apps/admin-ui"},
            ),
        )
        bom.components.add(valid_comp)
        bom.components.add(invalid_comp)

        normalized, cleared = sanitize_purls(bom)
        assert cleared == 1
        # Both components are kept (preserves dependency graph)
        assert len(bom.components) == 2

        # Find the sanitized component
        admin_ui = None
        for comp in bom.components:
            if comp.name == "admin-ui":
                admin_ui = comp
                break

        assert admin_ui is not None
        assert admin_ui.purl is None  # PURL cleared
        assert admin_ui.version == "1.0.0"  # Other fields preserved

    def test_preserves_purl_without_version(self):
        """Regression test for issue #227 — version is optional per PURL spec ECMA-427."""
        from packageurl import PackageURL

        bom = Bom()
        # Valid component with version
        valid_comp = Component(
            name="lodash",
            type=ComponentType.LIBRARY,
            version="4.17.21",
            bom_ref=BomRef("pkg:npm/lodash@4.17.21"),
            purl=PackageURL.from_string("pkg:npm/lodash@4.17.21"),
        )
        # Component with PURL missing version (still valid per spec)
        no_version_comp = Component(
            name="requests",
            type=ComponentType.LIBRARY,
            version="2.31.0",
            bom_ref=BomRef("pkg:pypi/requests"),
            purl=PackageURL.from_string("pkg:pypi/requests"),
        )
        bom.components.add(valid_comp)
        bom.components.add(no_version_comp)

        normalized, cleared = sanitize_purls(bom)
        assert normalized == 0
        assert cleared == 0
        assert len(bom.components) == 2

        # Find the no-version component
        preserved = None
        for comp in bom.components:
            if comp.name == "requests":
                preserved = comp
                break

        assert preserved is not None
        assert preserved.purl is not None
        assert str(preserved.purl) == "pkg:pypi/requests"

    def test_clears_invalid_metadata_component_purl(self):
        """Test that invalid PURLs are cleared from metadata component."""
        from packageurl import PackageURL

        bom = Bom()
        # Metadata component with invalid PURL
        meta_comp = Component(
            name="admin-ui",
            type=ComponentType.APPLICATION,
            version="1.0.0",
            bom_ref=BomRef("main"),
            purl=PackageURL(
                type="npm",
                namespace="@keycloak",
                name="admin-ui",
                qualifiers={"vcs_url": "file:apps/admin-ui"},
            ),
        )
        bom.metadata.component = meta_comp

        normalized, cleared = sanitize_purls(bom)
        assert cleared == 1
        assert bom.metadata.component is not None
        assert bom.metadata.component.purl is None
        assert bom.metadata.component.name == "admin-ui"  # Other fields preserved

    def test_keeps_valid_components_and_purls(self):
        """Test that valid components keep their PURLs."""
        from packageurl import PackageURL

        bom = Bom()
        for i in range(5):
            comp = Component(
                name=f"pkg{i}",
                type=ComponentType.LIBRARY,
                version="1.0.0",
                bom_ref=BomRef(f"pkg:npm/pkg{i}@1.0.0"),
                purl=PackageURL.from_string(f"pkg:npm/pkg{i}@1.0.0"),
            )
            bom.components.add(comp)

        normalized, cleared = sanitize_purls(bom)
        assert normalized == 0
        assert cleared == 0
        assert len(bom.components) == 5
        # All PURLs preserved
        for comp in bom.components:
            assert comp.purl is not None

    def test_returns_zero_for_empty_bom(self):
        """Test that empty BOM returns zeros."""
        bom = Bom()
        normalized, cleared = sanitize_purls(bom)
        assert normalized == 0
        assert cleared == 0

    def test_preserves_dependency_graph(self):
        """Test that dependency graph is preserved when PURLs are cleared."""
        from packageurl import PackageURL

        bom = Bom()
        # Parent component (valid)
        parent = Component(
            name="parent",
            type=ComponentType.APPLICATION,
            version="1.0.0",
            bom_ref=BomRef("pkg:npm/parent@1.0.0"),
            purl=PackageURL.from_string("pkg:npm/parent@1.0.0"),
        )
        # Child component (invalid PURL - file: reference in qualifier)
        child = Component(
            name="child",
            type=ComponentType.LIBRARY,
            version="2.0.0",
            bom_ref=BomRef("pkg:npm/child@2.0.0"),
            purl=PackageURL(
                type="npm",
                name="child",
                version="2.0.0",
                qualifiers={"vcs_url": "file:packages/child"},
            ),
        )
        bom.components.add(parent)
        bom.components.add(child)

        # Add dependency: parent depends on child
        parent_dep = Dependency(ref=parent.bom_ref)
        child_dep = Dependency(ref=child.bom_ref)
        parent_dep.dependencies.add(child_dep)
        bom.dependencies.add(parent_dep)

        normalized, cleared = sanitize_purls(bom)
        assert cleared == 1

        # Both components still exist
        assert len(bom.components) == 2

        # Dependency graph intact
        assert len(bom.dependencies) == 1
        dep = list(bom.dependencies)[0]
        assert dep.ref.value == "pkg:npm/parent@1.0.0"
        assert len(dep.dependencies) == 1

    def test_valid_scoped_purl_not_modified(self):
        """Test that valid scoped PURLs with %40 encoding are preserved (canonical form)."""
        from packageurl import PackageURL

        bom = Bom()
        # Scoped npm package with %40 encoding (canonical form per PURL spec)
        comp = Component(
            name="pkg",
            type=ComponentType.LIBRARY,
            version="1.0.0",
            bom_ref=BomRef("pkg:npm/%40scope/pkg@1.0.0"),
            purl=PackageURL.from_string("pkg:npm/%40scope/pkg@1.0.0"),
        )
        bom.components.add(comp)

        # Valid canonical PURL should not be modified
        normalized, cleared = sanitize_purls(bom)
        assert normalized == 0
        assert cleared == 0
        assert comp.purl is not None

    def test_clears_invalid_tools_component_purl(self):
        """Test that invalid PURLs are cleared from tools.components (CycloneDX 1.5+)."""
        from packageurl import PackageURL

        bom = Bom()
        # Add a valid tool component
        valid_tool = Component(
            name="trivy",
            type=ComponentType.APPLICATION,
            version="0.67.2",
            purl=PackageURL.from_string("pkg:golang/github.com/aquasecurity/trivy@0.67.2"),
        )
        valid_tool.group = "aquasecurity"
        bom.metadata.tools.components.add(valid_tool)

        # Add a tool component with invalid PURL (file: reference)
        invalid_tool = Component(
            name="cdxgen",
            type=ComponentType.APPLICATION,
            version="11.0.0",
            purl=PackageURL(
                type="npm",
                name="cdxgen",
                version="11.0.0",
                qualifiers={"vcs_url": "file:tools/cdxgen"},
            ),
        )
        bom.metadata.tools.components.add(invalid_tool)

        normalized, cleared = sanitize_purls(bom)
        assert cleared == 1

        # Both tool components are kept
        assert len(bom.metadata.tools.components) == 2

        # Find the sanitized tool component
        cdxgen_tool = None
        for comp in bom.metadata.tools.components:
            if comp.name == "cdxgen":
                cdxgen_tool = comp
                break

        assert cdxgen_tool is not None
        assert cdxgen_tool.purl is None  # PURL cleared
        assert cdxgen_tool.version == "11.0.0"  # Other fields preserved

        # Valid tool component should still have its PURL
        trivy_tool = None
        for comp in bom.metadata.tools.components:
            if comp.name == "trivy":
                trivy_tool = comp
                break
        assert trivy_tool is not None
        assert trivy_tool.purl is not None

    def test_normalizes_tools_component_purl_encoding(self):
        """Test that double %40 encoding is normalized in tools.components."""
        from packageurl import PackageURL

        bom = Bom()
        # Tool component with double-encoded @ (%40%40 issue)
        tool = Component(
            name="scoped-tool",
            type=ComponentType.APPLICATION,
            version="1.0.0",
        )
        # Manually create a PURL with double %40 encoding issue
        tool.purl = PackageURL.from_string("pkg:npm/%40scope/tool@1.0.0")
        bom.metadata.tools.components.add(tool)

        # Valid scoped PURL should not be modified
        normalized, cleared = sanitize_purls(bom)
        assert cleared == 0
        # The PURL should still be valid
        assert tool.purl is not None


class TestSpdxPurlSanitization:
    """Tests for SPDX PURL sanitization in external references."""

    def test_normalizes_spdx_purl_with_double_at(self):
        """Test that SPDX PURL with double @@ is normalized."""
        from datetime import datetime

        from spdx_tools.spdx.model import (
            Actor,
            ActorType,
            CreationInfo,
            Document,
            ExternalPackageRef,
            ExternalPackageRefCategory,
            Package,
            SpdxNoAssertion,
        )

        creation_info = CreationInfo(
            spdx_version="SPDX-2.3",
            spdx_id="SPDXRef-DOCUMENT",
            name="test-doc",
            document_namespace="https://test.com/test-doc",
            creators=[Actor(ActorType.TOOL, "test-tool")],
            created=datetime(2024, 1, 1),
        )
        document = Document(creation_info=creation_info)

        package = Package(
            spdx_id="SPDXRef-Package-parser",
            name="parser",
            version="7.28.0",
            download_location=SpdxNoAssertion(),
        )
        # Add PURL with double @@ issue
        package.external_references.append(
            ExternalPackageRef(
                category=ExternalPackageRefCategory.PACKAGE_MANAGER,
                reference_type="purl",
                locator="pkg:npm/%40babel/parser@@7.28.0",
            )
        )
        document.packages.append(package)

        normalized_count = sanitize_spdx_purls(document)

        assert normalized_count == 1
        # Check the locator was normalized
        purl_ref = package.external_references[0]
        assert "@@" not in purl_ref.locator
        assert "@7.28.0" in purl_ref.locator

    def test_normalizes_spdx_purl_with_double_encoded_at(self):
        """Test that SPDX PURL with double %40 encoding is normalized."""
        from datetime import datetime

        from spdx_tools.spdx.model import (
            Actor,
            ActorType,
            CreationInfo,
            Document,
            ExternalPackageRef,
            ExternalPackageRefCategory,
            Package,
            SpdxNoAssertion,
        )

        creation_info = CreationInfo(
            spdx_version="SPDX-2.3",
            spdx_id="SPDXRef-DOCUMENT",
            name="test-doc",
            document_namespace="https://test.com/test-doc",
            creators=[Actor(ActorType.TOOL, "test-tool")],
            created=datetime(2024, 1, 1),
        )
        document = Document(creation_info=creation_info)

        package = Package(
            spdx_id="SPDXRef-Package-parser",
            name="parser",
            version="7.28.0",
            download_location=SpdxNoAssertion(),
        )
        # Add PURL with double %40 encoding issue
        package.external_references.append(
            ExternalPackageRef(
                category=ExternalPackageRefCategory.PACKAGE_MANAGER,
                reference_type="purl",
                locator="pkg:npm/%40%40babel/parser@7.28.0",
            )
        )
        document.packages.append(package)

        normalized_count = sanitize_spdx_purls(document)

        assert normalized_count == 1
        # Check the locator was normalized
        purl_ref = package.external_references[0]
        assert "%40%40" not in purl_ref.locator

    def test_valid_spdx_purl_unchanged(self):
        """Test that valid SPDX PURLs with %40 encoding are preserved (canonical form)."""
        from datetime import datetime

        from spdx_tools.spdx.model import (
            Actor,
            ActorType,
            CreationInfo,
            Document,
            ExternalPackageRef,
            ExternalPackageRefCategory,
            Package,
            SpdxNoAssertion,
        )

        creation_info = CreationInfo(
            spdx_version="SPDX-2.3",
            spdx_id="SPDXRef-DOCUMENT",
            name="test-doc",
            document_namespace="https://test.com/test-doc",
            creators=[Actor(ActorType.TOOL, "test-tool")],
            created=datetime(2024, 1, 1),
        )
        document = Document(creation_info=creation_info)

        package = Package(
            spdx_id="SPDXRef-Package-parser",
            name="parser",
            version="7.28.0",
            download_location=SpdxNoAssertion(),
        )
        # Add valid PURL with %40 encoding (canonical form per PURL spec)
        original_locator = "pkg:npm/%40babel/parser@7.28.0"
        package.external_references.append(
            ExternalPackageRef(
                category=ExternalPackageRefCategory.PACKAGE_MANAGER,
                reference_type="purl",
                locator=original_locator,
            )
        )
        document.packages.append(package)

        normalized_count = sanitize_spdx_purls(document)

        # Valid canonical PURL should not be modified
        assert normalized_count == 0
        purl_ref = package.external_references[0]
        assert purl_ref.locator == original_locator

    def test_non_purl_refs_unchanged(self):
        """Test that non-PURL external references are not modified."""
        from datetime import datetime

        from spdx_tools.spdx.model import (
            Actor,
            ActorType,
            CreationInfo,
            Document,
            ExternalPackageRef,
            ExternalPackageRefCategory,
            Package,
            SpdxNoAssertion,
        )

        creation_info = CreationInfo(
            spdx_version="SPDX-2.3",
            spdx_id="SPDXRef-DOCUMENT",
            name="test-doc",
            document_namespace="https://test.com/test-doc",
            creators=[Actor(ActorType.TOOL, "test-tool")],
            created=datetime(2024, 1, 1),
        )
        document = Document(creation_info=creation_info)

        package = Package(
            spdx_id="SPDXRef-Package-mylib",
            name="mylib",
            version="1.0.0",
            download_location=SpdxNoAssertion(),
        )
        # Add non-PURL reference (e.g., CPE)
        original_locator = "cpe:2.3:a:vendor:mylib:1.0.0:*:*:*:*:*:*:*"
        package.external_references.append(
            ExternalPackageRef(
                category=ExternalPackageRefCategory.SECURITY,
                reference_type="cpe23Type",
                locator=original_locator,
            )
        )
        document.packages.append(package)

        normalized_count = sanitize_spdx_purls(document)

        assert normalized_count == 0
        # Check the locator was not modified
        ref = package.external_references[0]
        assert ref.locator == original_locator


class TestSanitizeSpdxJsonFile:
    """Tests for SPDX JSON file sanitization (fixing spdx_tools enum bugs)."""

    def test_fixes_operating_system_enum(self, tmp_path):
        """Test that OPERATING_SYSTEM is fixed to OPERATING-SYSTEM."""
        import json

        spdx_file = tmp_path / "test.spdx.json"
        spdx_data = {
            "spdxVersion": "SPDX-2.3",
            "packages": [
                {
                    "SPDXID": "SPDXRef-Package-debian",
                    "name": "debian",
                    "primaryPackagePurpose": "OPERATING_SYSTEM",
                }
            ],
        }
        spdx_file.write_text(json.dumps(spdx_data))

        fixed_count = sanitize_spdx_json_file(str(spdx_file))

        assert fixed_count == 1

        # Verify the file was fixed
        with open(spdx_file) as f:
            result = json.load(f)
        assert result["packages"][0]["primaryPackagePurpose"] == "OPERATING-SYSTEM"

    def test_no_changes_when_already_correct(self, tmp_path):
        """Test that already correct values are not modified."""
        import json

        spdx_file = tmp_path / "test.spdx.json"
        spdx_data = {
            "spdxVersion": "SPDX-2.3",
            "packages": [
                {
                    "SPDXID": "SPDXRef-Package-debian",
                    "name": "debian",
                    "primaryPackagePurpose": "OPERATING-SYSTEM",
                },
                {
                    "SPDXID": "SPDXRef-Package-mylib",
                    "name": "mylib",
                    "primaryPackagePurpose": "LIBRARY",
                },
            ],
        }
        original_content = json.dumps(spdx_data)
        spdx_file.write_text(original_content)

        fixed_count = sanitize_spdx_json_file(str(spdx_file))

        assert fixed_count == 0

        # File should not have been rewritten
        assert spdx_file.read_text() == original_content

    def test_fixes_multiple_packages(self, tmp_path):
        """Test that multiple packages with OPERATING_SYSTEM are fixed."""
        import json

        spdx_file = tmp_path / "test.spdx.json"
        spdx_data = {
            "spdxVersion": "SPDX-2.3",
            "packages": [
                {
                    "SPDXID": "SPDXRef-Package-debian",
                    "name": "debian",
                    "primaryPackagePurpose": "OPERATING_SYSTEM",
                },
                {
                    "SPDXID": "SPDXRef-Package-alpine",
                    "name": "alpine",
                    "primaryPackagePurpose": "OPERATING_SYSTEM",
                },
                {
                    "SPDXID": "SPDXRef-Package-mylib",
                    "name": "mylib",
                    "primaryPackagePurpose": "LIBRARY",
                },
            ],
        }
        spdx_file.write_text(json.dumps(spdx_data))

        fixed_count = sanitize_spdx_json_file(str(spdx_file))

        assert fixed_count == 2

        # Verify both were fixed
        with open(spdx_file) as f:
            result = json.load(f)
        assert result["packages"][0]["primaryPackagePurpose"] == "OPERATING-SYSTEM"
        assert result["packages"][1]["primaryPackagePurpose"] == "OPERATING-SYSTEM"
        assert result["packages"][2]["primaryPackagePurpose"] == "LIBRARY"

    def test_nonexistent_file_returns_zero(self, tmp_path, caplog):
        """Test that nonexistent file returns 0 with warning."""
        import logging

        nonexistent = tmp_path / "nonexistent.spdx.json"

        with caplog.at_level(logging.WARNING):
            fixed_count = sanitize_spdx_json_file(str(nonexistent))

        assert fixed_count == 0
        assert any("Failed to read SPDX file" in record.message for record in caplog.records)

    def test_invalid_json_returns_zero(self, tmp_path, caplog):
        """Test that invalid JSON file returns 0 with warning."""
        import logging

        invalid_file = tmp_path / "invalid.spdx.json"
        invalid_file.write_text("{ this is not valid json }")

        with caplog.at_level(logging.WARNING):
            fixed_count = sanitize_spdx_json_file(str(invalid_file))

        assert fixed_count == 0
        assert any("Failed to read SPDX file" in record.message for record in caplog.records)

    def test_preserves_unicode_characters(self, tmp_path):
        """Test that Unicode characters in package names are preserved."""
        import json

        spdx_file = tmp_path / "test.spdx.json"
        spdx_data = {
            "spdxVersion": "SPDX-2.3",
            "packages": [
                {
                    "SPDXID": "SPDXRef-Package-unicode",
                    "name": "日本語パッケージ",
                    "description": "Пакет с описанием на русском языке",
                    "primaryPackagePurpose": "OPERATING_SYSTEM",
                }
            ],
        }
        spdx_file.write_text(json.dumps(spdx_data, ensure_ascii=False))

        fixed_count = sanitize_spdx_json_file(str(spdx_file))

        assert fixed_count == 1

        # Verify Unicode is preserved
        with open(spdx_file, encoding="utf-8") as f:
            result = json.load(f)
        assert result["packages"][0]["name"] == "日本語パッケージ"
        assert result["packages"][0]["description"] == "Пакет с описанием на русском языке"
        assert result["packages"][0]["primaryPackagePurpose"] == "OPERATING-SYSTEM"

    def test_empty_packages_array(self, tmp_path):
        """Test that empty packages array is handled correctly."""
        import json

        spdx_file = tmp_path / "test.spdx.json"
        spdx_data = {
            "spdxVersion": "SPDX-2.3",
            "packages": [],
        }
        original_content = json.dumps(spdx_data)
        spdx_file.write_text(original_content)

        fixed_count = sanitize_spdx_json_file(str(spdx_file))

        assert fixed_count == 0
        # File should not have been rewritten
        assert spdx_file.read_text() == original_content

    def test_missing_packages_field(self, tmp_path):
        """Test that missing packages field is handled correctly."""
        import json

        spdx_file = tmp_path / "test.spdx.json"
        spdx_data = {
            "spdxVersion": "SPDX-2.3",
        }
        original_content = json.dumps(spdx_data)
        spdx_file.write_text(original_content)

        fixed_count = sanitize_spdx_json_file(str(spdx_file))

        assert fixed_count == 0
        # File should not have been rewritten
        assert spdx_file.read_text() == original_content

    def test_package_without_purpose_field(self, tmp_path):
        """Test that packages without primaryPackagePurpose are handled correctly."""
        import json

        spdx_file = tmp_path / "test.spdx.json"
        spdx_data = {
            "spdxVersion": "SPDX-2.3",
            "packages": [
                {
                    "SPDXID": "SPDXRef-Package-mylib",
                    "name": "mylib",
                    # No primaryPackagePurpose field
                }
            ],
        }
        original_content = json.dumps(spdx_data)
        spdx_file.write_text(original_content)

        fixed_count = sanitize_spdx_json_file(str(spdx_file))

        assert fixed_count == 0
        # File should not have been rewritten
        assert spdx_file.read_text() == original_content

    def test_spdx_package_purpose_fixes_map(self):
        """Test that the SPDX_PACKAGE_PURPOSE_FIXES map contains expected entries."""
        # This tests that the fix map is properly defined
        assert "OPERATING_SYSTEM" in SPDX_PACKAGE_PURPOSE_FIXES
        assert SPDX_PACKAGE_PURPOSE_FIXES["OPERATING_SYSTEM"] == "OPERATING-SYSTEM"
        # Additional SPDX enum fixes may be added in the future; we only require
        # that known values like OPERATING_SYSTEM are mapped correctly.


class TestFixPurlEncodingBugsInJson:
    """Tests for JSON PURL encoding bug fix function."""

    def test_preserves_valid_encoded_purl(self):
        """Test that valid %40-encoded PURLs are preserved (canonical form)."""
        json_str = '{"metadata":{"tools":{"components":[{"purl":"pkg:npm/%40cyclonedx/cdxgen@12.0.0"}]}}}'
        result = _fix_purl_encoding_bugs_in_json(json_str)
        # Verify JSON structure is valid
        data = json.loads(result)
        purl = data["metadata"]["tools"]["components"][0]["purl"]
        # Canonical %40 encoding should be preserved
        assert purl == "pkg:npm/%40cyclonedx/cdxgen@12.0.0"

    def test_fixes_double_encoded_at(self):
        """Test that double-encoded %40%40 is fixed to single %40."""
        json_str = '{"components":[{"purl":"pkg:npm/%40%40scope/package@1.0.0"}]}'
        result = _fix_purl_encoding_bugs_in_json(json_str)
        # Verify JSON structure is valid
        data = json.loads(result)
        purl = data["components"][0]["purl"]
        assert purl == "pkg:npm/%40scope/package@1.0.0"
        assert "%40%40" not in purl

    def test_fixes_double_at_symbol(self):
        """Test that double @@ is fixed to single @."""
        json_str = '{"components":[{"purl":"pkg:npm/@scope/pkg@@1.0.0"}]}'
        result = _fix_purl_encoding_bugs_in_json(json_str)
        # Verify JSON structure is valid
        data = json.loads(result)
        purl = data["components"][0]["purl"]
        assert "@@" not in purl
        assert purl == "pkg:npm/@scope/pkg@1.0.0"

    def test_leaves_non_scoped_purls_unchanged(self):
        """Test that PURLs without scoped namespace are unchanged."""
        json_str = '{"components":[{"purl":"pkg:pypi/requests@2.28.0"}]}'
        result = _fix_purl_encoding_bugs_in_json(json_str)
        # Verify JSON structure is valid
        data = json.loads(result)
        purl = data["components"][0]["purl"]
        assert purl == "pkg:pypi/requests@2.28.0"

    def test_preserves_non_purl_content(self):
        """Test that non-PURL content is preserved."""
        json_str = '{"name":"test","version":"1.0","purl":"pkg:npm/%40scope/pkg@1.0.0"}'
        result = _fix_purl_encoding_bugs_in_json(json_str)
        # Verify JSON structure is valid
        data = json.loads(result)
        assert data["name"] == "test"
        assert data["version"] == "1.0"
        # Canonical encoding preserved
        assert data["purl"] == "pkg:npm/%40scope/pkg@1.0.0"


class TestSanitizeSpdxLicenses:
    """Tests for sanitize_spdx_licenses with various invalid license formats."""

    @pytest.mark.parametrize(
        "invalid_license",
        [
            "GPLv2+",
            "LGPLv2+",
            "ASL 2.0",
            "GPLv2+ or Artistic",
            "Public Domain",
            "BSD-like",
        ],
        ids=[
            "rpm-gplv2-plus",
            "rpm-lgplv2-plus",
            "rpm-asl-2.0",
            "rpm-compound-expression",
            "public-domain",
            "bsd-like-suffix",
        ],
    )
    def test_sanitizes_invalid_license_concluded(self, invalid_license):
        """Invalid license strings in licenseConcluded should be sanitized to LicenseRef-* format."""
        data = {
            "packages": [
                {"licenseConcluded": invalid_license},
            ]
        }
        count = sanitize_spdx_licenses(data)
        assert count >= 1
        result = data["packages"][0]["licenseConcluded"]
        assert result.startswith("LicenseRef-"), (
            f"Expected '{invalid_license}' to be sanitized to LicenseRef-*, got '{result}'"
        )

    def test_preserves_valid_spdx_licenses(self):
        """Valid SPDX license IDs should not be modified."""
        data = {
            "packages": [
                {"licenseConcluded": "MIT", "licenseDeclared": "Apache-2.0"},
            ]
        }
        count = sanitize_spdx_licenses(data)
        assert count == 0
        assert data["packages"][0]["licenseConcluded"] == "MIT"
        assert data["packages"][0]["licenseDeclared"] == "Apache-2.0"

    def test_sanitizes_both_concluded_and_declared(self):
        """Both licenseConcluded and licenseDeclared should be sanitized."""
        data = {
            "packages": [
                {"licenseConcluded": "GPLv2+", "licenseDeclared": "LGPLv2+"},
            ]
        }
        count = sanitize_spdx_licenses(data)
        assert count == 2
        assert data["packages"][0]["licenseConcluded"].startswith("LicenseRef-")
        assert data["packages"][0]["licenseDeclared"].startswith("LicenseRef-")

    def test_sanitizes_multiple_packages(self):
        """All packages in the SBOM should have their licenses sanitized."""
        data = {
            "packages": [
                {"licenseConcluded": "GPLv2+"},
                {"licenseConcluded": "ASL 2.0"},
            ]
        }
        count = sanitize_spdx_licenses(data)
        assert count == 2
        for pkg in data["packages"]:
            assert pkg["licenseConcluded"].startswith("LicenseRef-")

    def test_preserves_valid_alongside_invalid(self):
        """Valid SPDX licenses should be preserved when other packages have invalid ones."""
        data = {
            "packages": [
                {"licenseConcluded": "MIT"},
                {"licenseConcluded": "GPLv2+"},
            ]
        }
        count = sanitize_spdx_licenses(data)
        assert count == 1
        assert data["packages"][0]["licenseConcluded"] == "MIT"
        assert data["packages"][1]["licenseConcluded"].startswith("LicenseRef-")

    def test_sanitizes_license_info_from_files(self):
        """licenseInfoFromFiles list should be sanitized."""
        data = {
            "packages": [
                {"licenseInfoFromFiles": ["GPLv2+", "MIT", "ASL 2.0"]},
            ]
        }
        count = sanitize_spdx_licenses(data)
        assert count == 2
        results = data["packages"][0]["licenseInfoFromFiles"]
        assert results[0].startswith("LicenseRef-")  # GPLv2+ sanitized
        assert results[1] == "MIT"  # MIT preserved
        assert results[2].startswith("LicenseRef-")  # ASL 2.0 sanitized

    def test_noassertion_and_none_preserved(self):
        """NOASSERTION and NONE should not be sanitized."""
        data = {
            "packages": [
                {"licenseConcluded": "NOASSERTION", "licenseDeclared": "NONE"},
            ]
        }
        count = sanitize_spdx_licenses(data)
        assert count == 0

    def test_empty_packages(self):
        """Empty packages list should not cause errors."""
        data = {"packages": []}
        count = sanitize_spdx_licenses(data)
        assert count == 0

    def test_sanitizes_file_licenses(self):
        """File-level licenses should be sanitized."""
        data = {
            "packages": [],
            "files": [
                {"licenseConcluded": "GPLv2+"},
            ],
        }
        count = sanitize_spdx_licenses(data)
        assert count == 1
        assert data["files"][0]["licenseConcluded"].startswith("LicenseRef-")

    def test_sanitizes_snippet_license_concluded(self):
        """Snippet-level licenseConcluded should be sanitized."""
        data = {
            "packages": [],
            "snippets": [
                {"licenseConcluded": "GPLv2+"},
            ],
        }
        count = sanitize_spdx_licenses(data)
        assert count == 1
        assert data["snippets"][0]["licenseConcluded"].startswith("LicenseRef-")

    def test_sanitizes_license_info_in_snippets(self):
        """licenseInfoInSnippets list should be sanitized."""
        data = {
            "snippets": [
                {"licenseInfoInSnippets": ["GPLv2+", "MIT"]},
            ]
        }
        count = sanitize_spdx_licenses(data)
        assert count == 1
        results = data["snippets"][0]["licenseInfoInSnippets"]
        assert results[0].startswith("LicenseRef-")
        assert results[1] == "MIT"

    def test_unparseable_expression_becomes_license_ref(self):
        """Completely unparseable expressions should fall back to LicenseRef-* conversion."""
        data = {
            "packages": [
                {"licenseConcluded": "LGPL2.1+ (the library), GPL2+ (tests OR examples)"},
            ]
        }
        count = sanitize_spdx_licenses(data)
        assert count == 1
        assert data["packages"][0]["licenseConcluded"].startswith("LicenseRef-")

    def test_sanitizes_unknown_license_with_exception(self):
        """Unknown license in a WITH expression should be sanitized without crashing."""
        data = {
            "packages": [
                {"licenseConcluded": "FakeLicense WITH Classpath-exception-2.0"},
            ]
        }
        count = sanitize_spdx_licenses(data)
        assert count == 1
        result = data["packages"][0]["licenseConcluded"]
        assert "LicenseRef-FakeLicense" in result
        assert "Classpath-exception-2.0" in result

    def test_preserves_valid_license_with_exception(self):
        """Valid license WITH exception should not be modified."""
        data = {
            "packages": [
                {"licenseConcluded": "GPL-2.0-only WITH Classpath-exception-2.0"},
            ]
        }
        count = sanitize_spdx_licenses(data)
        assert count == 0
        assert data["packages"][0]["licenseConcluded"] == "GPL-2.0-only WITH Classpath-exception-2.0"

    def test_the_license_list_is_loaded_once(self, monkeypatch):
        """Loading it takes milliseconds, and a document has a license field or two per package."""
        loads = []

        def load():
            loads.append(1)
            return get_spdx_licensing()

        monkeypatch.setattr("license_expression.get_spdx_licensing", load)
        monkeypatch.setattr("sbomify_action.serialization.get_spdx_licensing", load)
        _spdx_licensing_singleton.cache_clear()
        data = {"packages": [{"licenseConcluded": value} for value in ("MIT", "FakeLicense", "FakeLicense")]}

        assert sanitize_spdx_licenses(data) == 2, "an unknown license must stay unknown the second time"
        assert len(loads) == 1


class TestRestoreSpdxDocumentDescribes:
    """Tests for restore_spdx_document_describes function."""

    def test_restores_document_describes_from_describes_relationships(self, tmp_path):
        """Test that documentDescribes is reconstructed from DESCRIBES relationships."""
        spdx_file = tmp_path / "test.spdx.json"
        data = {
            "spdxVersion": "SPDX-2.3",
            "SPDXID": "SPDXRef-DOCUMENT",
            "name": "test-doc",
            "packages": [{"SPDXID": "SPDXRef-Package", "name": "test-pkg"}],
            "relationships": [
                {
                    "spdxElementId": "SPDXRef-DOCUMENT",
                    "relationshipType": "DESCRIBES",
                    "relatedSpdxElement": "SPDXRef-Package",
                },
            ],
        }
        spdx_file.write_text(json.dumps(data))

        count = restore_spdx_document_describes(str(spdx_file))
        assert count == 1

        result = json.loads(spdx_file.read_text())
        assert result["documentDescribes"] == ["SPDXRef-Package"]
        # Relationships should still be present
        assert len(result["relationships"]) == 1

    def test_multiple_describes_relationships(self, tmp_path):
        """Test with multiple DESCRIBES relationships."""
        spdx_file = tmp_path / "test.spdx.json"
        data = {
            "spdxVersion": "SPDX-2.3",
            "relationships": [
                {
                    "spdxElementId": "SPDXRef-DOCUMENT",
                    "relationshipType": "DESCRIBES",
                    "relatedSpdxElement": "SPDXRef-Package1",
                },
                {
                    "spdxElementId": "SPDXRef-DOCUMENT",
                    "relationshipType": "DESCRIBES",
                    "relatedSpdxElement": "SPDXRef-Package2",
                },
                {
                    "spdxElementId": "SPDXRef-Package1",
                    "relationshipType": "DEPENDS_ON",
                    "relatedSpdxElement": "SPDXRef-Package2",
                },
            ],
        }
        spdx_file.write_text(json.dumps(data))

        count = restore_spdx_document_describes(str(spdx_file))
        assert count == 2

        result = json.loads(spdx_file.read_text())
        assert set(result["documentDescribes"]) == {"SPDXRef-Package1", "SPDXRef-Package2"}

    def test_no_describes_relationships_is_noop(self, tmp_path):
        """Test that no DESCRIBES relationships results in no changes."""
        spdx_file = tmp_path / "test.spdx.json"
        data = {
            "spdxVersion": "SPDX-2.3",
            "relationships": [
                {
                    "spdxElementId": "SPDXRef-Package1",
                    "relationshipType": "DEPENDS_ON",
                    "relatedSpdxElement": "SPDXRef-Package2",
                },
            ],
        }
        original = json.dumps(data)
        spdx_file.write_text(original)

        count = restore_spdx_document_describes(str(spdx_file))
        assert count == 0
        assert spdx_file.read_text() == original

    def test_no_relationships_key_is_noop(self, tmp_path):
        """Test that missing relationships key is a no-op."""
        spdx_file = tmp_path / "test.spdx.json"
        data = {"spdxVersion": "SPDX-2.3", "name": "test"}
        original = json.dumps(data)
        spdx_file.write_text(original)

        count = restore_spdx_document_describes(str(spdx_file))
        assert count == 0
        assert spdx_file.read_text() == original

    def test_nonexistent_file_returns_zero(self):
        """Test that a nonexistent file returns 0."""
        count = restore_spdx_document_describes("/nonexistent/path.json")
        assert count == 0

    def test_invalid_json_returns_zero(self, tmp_path):
        """Test that invalid JSON returns 0."""
        bad_file = tmp_path / "bad.json"
        bad_file.write_text("not json")

        count = restore_spdx_document_describes(str(bad_file))
        assert count == 0

    def test_merges_with_existing_document_describes(self, tmp_path):
        """Test that existing documentDescribes entries are preserved and new ones merged."""
        spdx_file = tmp_path / "test.spdx.json"
        data = {
            "spdxVersion": "SPDX-2.3",
            "documentDescribes": ["SPDXRef-Existing"],
            "relationships": [
                {
                    "spdxElementId": "SPDXRef-DOCUMENT",
                    "relationshipType": "DESCRIBES",
                    "relatedSpdxElement": "SPDXRef-Existing",
                },
                {
                    "spdxElementId": "SPDXRef-DOCUMENT",
                    "relationshipType": "DESCRIBES",
                    "relatedSpdxElement": "SPDXRef-New",
                },
            ],
        }
        spdx_file.write_text(json.dumps(data))

        count = restore_spdx_document_describes(str(spdx_file))
        assert count == 1  # Only the new one

        result = json.loads(spdx_file.read_text())
        assert result["documentDescribes"] == ["SPDXRef-Existing", "SPDXRef-New"]

    def test_noop_when_existing_already_complete(self, tmp_path):
        """Test no-op when existing documentDescribes already has all entries."""
        spdx_file = tmp_path / "test.spdx.json"
        data = {
            "spdxVersion": "SPDX-2.3",
            "documentDescribes": ["SPDXRef-Package"],
            "relationships": [
                {
                    "spdxElementId": "SPDXRef-DOCUMENT",
                    "relationshipType": "DESCRIBES",
                    "relatedSpdxElement": "SPDXRef-Package",
                },
            ],
        }
        original = json.dumps(data)
        spdx_file.write_text(original)

        count = restore_spdx_document_describes(str(spdx_file))
        assert count == 0
        # File should not be rewritten
        assert spdx_file.read_text() == original

    def test_ignores_non_document_describes(self, tmp_path):
        """Test that DESCRIBES from non-DOCUMENT elements are ignored."""
        spdx_file = tmp_path / "test.spdx.json"
        data = {
            "spdxVersion": "SPDX-2.3",
            "relationships": [
                {
                    "spdxElementId": "SPDXRef-Package1",
                    "relationshipType": "DESCRIBES",
                    "relatedSpdxElement": "SPDXRef-Package2",
                },
            ],
        }
        original = json.dumps(data)
        spdx_file.write_text(original)

        count = restore_spdx_document_describes(str(spdx_file))
        assert count == 0
        # File should not be rewritten
        assert spdx_file.read_text() == original


class TestAddCompositionsIfMissing:
    """Tests for _add_compositions_if_missing post-processing."""

    def test_adds_compositions_when_missing(self):
        """Compositions should be injected with aggregate=incomplete."""
        from sbomify_action.serialization import _add_compositions_if_missing

        sbom = {
            "bomFormat": "CycloneDX",
            "specVersion": "1.6",
            "metadata": {"component": {"name": "app", "bom-ref": "app-ref"}},
            "components": [],
        }
        result = json.loads(_add_compositions_if_missing(json.dumps(sbom)))
        assert result["compositions"] == [{"aggregate": "incomplete", "assemblies": ["app-ref"]}]

    def test_preserves_existing_compositions(self):
        """Should not overwrite existing compositions."""
        from sbomify_action.serialization import _add_compositions_if_missing

        sbom = {
            "bomFormat": "CycloneDX",
            "specVersion": "1.6",
            "compositions": [{"aggregate": "complete"}],
        }
        result = json.loads(_add_compositions_if_missing(json.dumps(sbom)))
        assert result["compositions"] == [{"aggregate": "complete"}]

    def test_skips_old_cyclonedx_versions(self):
        """Should not add compositions for CycloneDX < 1.5."""
        from sbomify_action.serialization import _add_compositions_if_missing

        sbom = {
            "bomFormat": "CycloneDX",
            "specVersion": "1.4",
            "metadata": {"component": {"name": "app"}},
        }
        result = json.loads(_add_compositions_if_missing(json.dumps(sbom)))
        assert "compositions" not in result

    def test_no_bom_ref_omits_assemblies(self):
        """Without bom-ref, composition has no assemblies."""
        from sbomify_action.serialization import _add_compositions_if_missing

        sbom = {
            "bomFormat": "CycloneDX",
            "specVersion": "1.6",
            "metadata": {"component": {"name": "app"}},
        }
        result = json.loads(_add_compositions_if_missing(json.dumps(sbom)))
        assert result["compositions"] == [{"aggregate": "incomplete"}]

    def test_invalid_json_returns_unchanged(self):
        """Invalid JSON should be returned as-is."""
        from sbomify_action.serialization import _add_compositions_if_missing

        assert _add_compositions_if_missing("not json") == "not json"


class TestSanitizeCycloneDXLicenses:
    """Tests for sanitize_cyclonedx_licenses — compound expression handling."""

    def test_compound_or_expression_moved_from_id_to_expression(self):
        """A compound OR expression in license.id should move to expression field."""
        data = {
            "components": [
                {
                    "name": "certifi",
                    "licenses": [{"license": {"id": "GPL-2.0-only OR MPL-2.0"}}],
                }
            ]
        }
        count = sanitize_cyclonedx_licenses(data)
        assert count == 1
        licenses = data["components"][0]["licenses"]
        assert len(licenses) == 1
        assert "license" not in licenses[0]
        assert licenses[0]["expression"] == "GPL-2.0-only OR MPL-2.0"

    def test_compound_and_expression_moved_from_id_to_expression(self):
        """A compound AND expression in license.id should move to expression field."""
        data = {
            "components": [
                {
                    "name": "pkg",
                    "licenses": [{"license": {"id": "MIT AND Apache-2.0"}}],
                }
            ]
        }
        count = sanitize_cyclonedx_licenses(data)
        assert count == 1
        assert data["components"][0]["licenses"][0]["expression"] == "MIT AND Apache-2.0"

    def test_single_license_id_not_moved(self):
        """A single valid SPDX ID should stay in license.id."""
        data = {
            "components": [
                {
                    "name": "pkg",
                    "licenses": [{"license": {"id": "MIT"}}],
                }
            ]
        }
        count = sanitize_cyclonedx_licenses(data)
        assert count == 0
        assert data["components"][0]["licenses"][0]["license"]["id"] == "MIT"

    def test_with_clause_moved_to_expression(self):
        """A WITH clause is an expression, not a bare ID — should move to expression."""
        data = {
            "components": [
                {
                    "name": "pkg",
                    "licenses": [{"license": {"id": "Apache-2.0 WITH LLVM-exception"}}],
                }
            ]
        }
        count = sanitize_cyclonedx_licenses(data)
        assert count == 1
        assert data["components"][0]["licenses"][0]["expression"] == "Apache-2.0 WITH LLVM-exception"
        assert "license" not in data["components"][0]["licenses"][0]

    def test_invalid_license_id_moved_to_name(self):
        """An invalid (non-SPDX) license ID should move to license.name."""
        data = {
            "components": [
                {
                    "name": "pkg",
                    "licenses": [{"license": {"id": "Some Custom License"}}],
                }
            ]
        }
        count = sanitize_cyclonedx_licenses(data)
        assert count == 1
        license_obj = data["components"][0]["licenses"][0]["license"]
        assert "id" not in license_obj
        assert license_obj["name"] == "Some Custom License"

    def test_metadata_licenses_also_sanitized(self):
        """Compound expressions in metadata.licenses should also be fixed."""
        data = {
            "metadata": {
                "licenses": [{"license": {"id": "GPL-2.0-only OR MIT"}}],
            },
            "components": [],
        }
        count = sanitize_cyclonedx_licenses(data)
        assert count == 1
        assert data["metadata"]["licenses"][0]["expression"] == "GPL-2.0-only OR MIT"

    def test_three_way_or_expression(self):
        """Real-world case from issue #211: certifi with three-way OR."""
        data = {
            "components": [
                {
                    "name": "certifi",
                    "licenses": [{"license": {"id": "GPL-2.0-only OR GPL-2.0-or-later OR MPL-2.0"}}],
                }
            ]
        }
        count = sanitize_cyclonedx_licenses(data)
        assert count == 1
        assert data["components"][0]["licenses"][0]["expression"] == "GPL-2.0-only OR GPL-2.0-or-later OR MPL-2.0"
        assert "license" not in data["components"][0]["licenses"][0]

    def test_services_licenses_also_sanitized(self):
        """Compound expressions in services[*].licenses should also be fixed."""
        data = {
            "components": [],
            "services": [
                {
                    "name": "my-service",
                    "licenses": [{"license": {"id": "MIT OR Apache-2.0"}}],
                }
            ],
        }
        count = sanitize_cyclonedx_licenses(data)
        assert count == 1
        assert data["services"][0]["licenses"][0]["expression"] == "MIT OR Apache-2.0"

    def test_dual_field_preserves_existing_expression(self):
        """When both license.id (compound) and expression exist, keep existing expression."""
        data = {
            "components": [
                {
                    "name": "pkg",
                    "licenses": [
                        {
                            "license": {"id": "GPL-3.0-only OR AGPL-3.0-only"},
                            "expression": "MIT",
                        }
                    ],
                }
            ]
        }
        count = sanitize_cyclonedx_licenses(data)
        assert count == 1
        # Existing expression is preserved, compound license.id is discarded
        assert data["components"][0]["licenses"][0]["expression"] == "MIT"
        assert "license" not in data["components"][0]["licenses"][0]

    def test_mixed_metadata_licenses_are_listed(self):
        """An expression next to a listed licence is listed by name: the document
        gives no operator between the two."""
        data = {
            "metadata": {
                "licenses": [
                    {"license": {"id": "MIT"}},
                    {"license": {"id": "GPL-2.0-only OR Apache-2.0"}},
                ],
            },
            "components": [],
        }
        count = sanitize_cyclonedx_licenses(data)
        assert count >= 2
        assert data["metadata"]["licenses"] == [
            {"license": {"id": "MIT"}},
            {"license": {"name": "GPL-2.0-only OR Apache-2.0"}},
        ]

    def test_nested_compound_with_parentheses(self):
        """Nested compound like (MIT OR BSD) AND Apache should move to expression."""
        data = {
            "components": [
                {
                    "name": "pkg",
                    "licenses": [{"license": {"id": "(MIT OR BSD-2-Clause) AND Apache-2.0"}}],
                }
            ]
        }
        count = sanitize_cyclonedx_licenses(data)
        assert count == 1
        assert data["components"][0]["licenses"][0]["expression"] == "(MIT OR BSD-2-Clause) AND Apache-2.0"

    @pytest.mark.parametrize("version", ["1.4", "1.6"])
    def test_mixed_licenses_keep_all_they_say(self, version):
        """A listed licence, an expression, a compound id with a text, and a custom one."""
        text = {"content": "The text"}
        data = {
            "bomFormat": "CycloneDX",
            "specVersion": version,
            "version": 1,
            "components": [
                {
                    "type": "library",
                    "name": "pkg",
                    "version": "1",
                    "licenses": [
                        {"license": {"id": "MIT", "url": "https://mit.test"}},
                        {"expression": "GPL-3.0-only AND LGPL-3.0-only"},
                        {"license": {"id": "Zlib OR ISC", "text": text}},
                        {"license": {"id": "Custom License XYZ"}},
                    ],
                }
            ],
        }
        written = json.loads(serialize_cyclonedx_bom(load_cyclonedx_bom(data), version))
        assert written["components"][0]["licenses"] == [
            {"license": {"id": "MIT", "url": "https://mit.test"}},
            {"license": {"name": "GPL-3.0-only AND LGPL-3.0-only"}},
            {"license": {"name": "Zlib OR ISC", "text": text}},
            {"license": {"name": "Custom License XYZ"}},
        ]
        assert validate_sbom_data(written, "cyclonedx", version).valid

    def test_a_listed_expression_keeps_the_names_in_it(self):
        data = {
            "components": [
                {"name": "pkg", "licenses": [{"license": {"id": "MIT"}}, {"expression": "GPLv2+ AND ISC"}]},
            ]
        }
        sanitize_cyclonedx_licenses(data)
        assert data["components"] == [
            {"name": "pkg", "licenses": [{"license": {"id": "MIT"}}, {"license": {"name": "GPLv2+ AND ISC"}}]}
        ]

    def test_two_expressions_are_listed_too(self):
        data = {"components": [{"name": "pkg", "licenses": [{"expression": "MIT OR ISC"}, {"expression": "Zlib"}]}]}
        sanitize_cyclonedx_licenses(data)
        assert data["components"][0]["licenses"] == [{"license": {"name": "MIT OR ISC"}}, {"license": {"name": "Zlib"}}]

    def test_mixed_licenses_stay_as_they_are_in_1_7(self):
        """1.7 allows an expression next to a listed licence."""
        licenses = [{"license": {"id": "MIT"}}, {"expression": "Zlib OR ISC"}]
        data = {
            "bomFormat": "CycloneDX",
            "specVersion": "1.7",
            "version": 1,
            "components": [{"type": "library", "name": "pkg", "licenses": copy.deepcopy(licenses)}],
        }
        written = json.loads(serialize_cyclonedx_bom(load_cyclonedx_bom(data), "1.7"))
        assert written["components"][0]["licenses"] == licenses
        assert validate_sbom_data(written, "cyclonedx", "1.7").valid

    def test_a_compound_id_keeps_its_ref_and_acknowledgement(self):
        rest = {"bom-ref": "lic", "acknowledgement": "declared"}
        data = {"components": [{"name": "pkg", "licenses": [{"license": {"id": "MIT OR ISC", **rest}}]}]}
        sanitize_cyclonedx_licenses(data)
        assert data["components"][0]["licenses"] == [{"expression": "MIT OR ISC", **rest}]

    def test_multiple_valid_ids_not_consolidated(self):
        """Multiple valid single IDs should NOT be consolidated (no mixing)."""
        data = {
            "components": [
                {
                    "name": "pkg",
                    "licenses": [
                        {"license": {"id": "MIT"}},
                        {"license": {"id": "Apache-2.0"}},
                    ],
                }
            ]
        }
        count = sanitize_cyclonedx_licenses(data)
        assert count == 0
        licenses = data["components"][0]["licenses"]
        assert len(licenses) == 2
        assert licenses[0]["license"]["id"] == "MIT"
        assert licenses[1]["license"]["id"] == "Apache-2.0"

    def test_already_expression_not_modified(self):
        """An existing expression field should pass through unchanged."""
        data = {
            "components": [
                {
                    "name": "pkg",
                    "licenses": [{"expression": "MIT OR Apache-2.0"}],
                }
            ]
        }
        count = sanitize_cyclonedx_licenses(data)
        assert count == 0
        assert data["components"][0]["licenses"][0]["expression"] == "MIT OR Apache-2.0"

    def test_long_license_id_not_treated_as_compound(self):
        """License IDs exceeding 1024 chars should not be parsed for compound detection."""
        long_id = "MIT OR " + "A" * 1020
        data = {
            "components": [
                {
                    "name": "pkg",
                    "licenses": [{"license": {"id": long_id}}],
                }
            ]
        }
        count = sanitize_cyclonedx_licenses(data)
        # Should be treated as invalid ID (moved to name), not compound
        assert count == 1
        assert "name" in data["components"][0]["licenses"][0]["license"]

    def test_bare_license_text_string_wrapped_in_attached_text(self):
        """license.text as a bare string must become an attachedText object.

        cdxgen emits `"text": "Copyright 2022 Google"`; cyclonedx-python-lib
        calls .items() on it and the AttributeError aborts the whole run.
        """
        data = {
            "components": [
                {
                    "name": "pkg",
                    "licenses": [{"license": {"name": "Copyright", "text": "Copyright 2022 Google"}}],
                }
            ]
        }
        count = sanitize_cyclonedx_licenses(data)
        assert count == 1
        assert data["components"][0]["licenses"][0]["license"]["text"] == {"content": "Copyright 2022 Google"}

    def test_bare_license_text_lets_the_bom_deserialize(self):
        """The repaired document must survive Bom.from_json, which is the point."""
        data = {
            "bomFormat": "CycloneDX",
            "specVersion": "1.6",
            "version": 1,
            "components": [
                {
                    "type": "library",
                    "name": "pkg",
                    "version": "1.0",
                    "licenses": [{"license": {"name": "Copyright", "text": "Copyright 2022 Google"}}],
                }
            ],
        }
        with pytest.raises(AttributeError):
            Bom.from_json(copy.deepcopy(data))

        sanitize_cyclonedx_licenses(data)
        bom = Bom.from_json(data)
        assert len(bom.components) == 1

    def test_attached_text_object_left_alone(self):
        """A spec-compliant attachedText object is not a defect and is untouched."""
        data = {
            "components": [
                {
                    "name": "pkg",
                    "licenses": [
                        {"license": {"name": "Copyright", "text": {"content": "body", "contentType": "text/plain"}}}
                    ],
                }
            ]
        }
        count = sanitize_cyclonedx_licenses(data)
        assert count == 0
        assert data["components"][0]["licenses"][0]["license"]["text"]["content"] == "body"

    def test_nested_component_licenses_sanitized(self):
        """Sub-components nest arbitrarily deep and are just as fatal to validation."""
        data = {
            "components": [
                {
                    "name": "image",
                    "components": [
                        {
                            "name": "inner",
                            "components": [
                                {
                                    "name": "deeper",
                                    "licenses": [{"license": {"id": "Some Custom License"}}],
                                }
                            ],
                        }
                    ],
                }
            ]
        }
        count = sanitize_cyclonedx_licenses(data)
        assert count == 1
        deeper = data["components"][0]["components"][0]["components"][0]
        assert deeper["licenses"][0]["license"]["name"] == "Some Custom License"

    def test_nested_component_license_casing_corrected(self):
        """The GITHUB-ACTION-F1 shape: a case-variant SPDX id on a nested component."""
        data = {
            "components": [
                {
                    "name": "image",
                    "components": [
                        {
                            "name": "libselinux",
                            "licenses": [{"license": {"id": "Libselinux-1.0"}}],
                        }
                    ],
                }
            ]
        }
        count = sanitize_cyclonedx_licenses(data)
        assert count == 1
        assert data["components"][0]["components"][0]["licenses"][0]["license"]["id"] == "libselinux-1.0"

    def test_root_component_licenses_sanitized(self):
        """metadata.component carries licenses too, and they reach the same enum."""
        data = {
            "metadata": {
                "component": {
                    "name": "root",
                    "licenses": [{"license": {"id": "apache-2.0"}}],
                }
            },
            "components": [],
        }
        count = sanitize_cyclonedx_licenses(data)
        assert count == 1
        assert data["metadata"]["component"]["licenses"][0]["license"]["id"] == "Apache-2.0"

    def test_nested_services_sanitized(self):
        """Services nest the same way components do."""
        data = {
            "services": [
                {
                    "name": "outer",
                    "services": [
                        {
                            "name": "inner",
                            "licenses": [{"license": {"id": "Some Custom License"}}],
                        }
                    ],
                }
            ]
        }
        count = sanitize_cyclonedx_licenses(data)
        assert count == 1
        assert data["services"][0]["services"][0]["licenses"][0]["license"]["name"] == "Some Custom License"

    def test_evidence_licenses_are_sanitized(self):
        """evidence.licenses reaches the same enum and the same deserializer.

        cdxgen -- the generator that emits the bare license.text -- is also
        the one that populates licence evidence, so this is the same defect
        one level over.
        """
        data = {
            "bomFormat": "CycloneDX",
            "specVersion": "1.6",
            "version": 1,
            "components": [
                {
                    "type": "library",
                    "name": "pkg",
                    "version": "1.0",
                    "evidence": {
                        "licenses": [{"license": {"name": "Copyright", "text": "Copyright 2022 Google"}}],
                    },
                }
            ],
        }
        with pytest.raises(AttributeError):
            Bom.from_json(copy.deepcopy(data))

        count = sanitize_cyclonedx_licenses(data)
        assert count == 1
        assert Bom.from_json(data) is not None

    def test_evidence_license_id_is_sanitized(self):
        """An unlisted id under evidence fails schema validation just the same."""
        data = {
            "components": [
                {
                    "name": "pkg",
                    "evidence": {"licenses": [{"license": {"id": "Some Custom License"}}]},
                }
            ]
        }
        count = sanitize_cyclonedx_licenses(data)
        assert count == 1
        assert data["components"][0]["evidence"]["licenses"][0]["license"]["name"] == "Some Custom License"

    def test_nested_component_evidence_is_sanitized(self):
        """Evidence on a sub-component is reached by the same walk."""
        data = {
            "components": [
                {
                    "name": "image",
                    "components": [
                        {
                            "name": "inner",
                            "evidence": {"licenses": [{"license": {"id": "apache-2.0"}}]},
                        }
                    ],
                }
            ]
        }
        count = sanitize_cyclonedx_licenses(data)
        assert count == 1
        inner = data["components"][0]["components"][0]
        assert inner["evidence"]["licenses"][0]["license"]["id"] == "Apache-2.0"

    def test_non_dict_evidence_is_ignored(self):
        data = {"components": [{"name": "pkg", "evidence": "not-a-dict"}]}
        assert sanitize_cyclonedx_licenses(data) == 0

    def test_non_dict_entries_do_not_break_the_walk(self):
        """Malformed input should degrade, not raise."""
        data = {
            "components": [
                None,
                "not-a-component",
                {"name": "pkg", "components": "not-a-list", "licenses": [{"license": {"id": "apache-2.0"}}]},
            ]
        }
        count = sanitize_cyclonedx_licenses(data)
        assert count == 1


class TestSanitizeSpdx3Licenses:
    """An SPDX 3 document has no `packages[]`, `files[]` or `snippets[]`.

    It states a licence as a Relationship to a
    `simplelicensing_LicenseExpression` element in `@graph`, so walked the 2.x
    way this function returned 0 having looked at nothing. Zero reads as
    "nothing to fix" at both call sites: on ingest for any SPDX input, and
    before validating generated SPDX.
    """

    #: The published Yocto SBOMs, if whoever is running this has them. They are
    #: release artefacts of tens of megabytes and are not in the repo, so the
    #: guard points at a directory instead of hardcoding one machine's layout:
    #: set SBOMIFY_YOCTO_CORPUS, or drop them in tests/test-data/yocto. Without
    #: either the test skips, and says why.
    YOCTO = Path(os.environ.get("SBOMIFY_YOCTO_CORPUS") or Path(__file__).parent / "test-data" / "yocto")

    @staticmethod
    def _document(*expressions: str) -> dict:
        return {
            "@context": "https://spdx.org/rdf/3.0.1/spdx-context.jsonld",
            "@graph": [
                {
                    "type": "simplelicensing_LicenseExpression",
                    "spdxId": f"urn:lic:{index}",
                    "simplelicensing_licenseExpression": expression,
                }
                for index, expression in enumerate(expressions)
            ],
        }

    @staticmethod
    def _expressions(document: dict) -> list[str]:
        return [
            e["simplelicensing_licenseExpression"]
            for e in document["@graph"]
            if e["type"] == "simplelicensing_LicenseExpression"
        ]

    @pytest.mark.parametrize("invalid", ["GPLv2+", "ASL 2.0", "Public Domain", "BSD-like"])
    def test_an_invalid_expression_is_repaired(self, invalid):
        document = self._document(invalid)

        assert sanitize_spdx_licenses(document) == 1
        assert self._expressions(document)[0].startswith("LicenseRef-")

    def test_a_valid_expression_is_left_alone(self):
        document = self._document("MIT", "Apache-2.0 AND MIT")

        assert sanitize_spdx_licenses(document) == 0
        assert self._expressions(document) == ["MIT", "Apache-2.0 AND MIT"]

    def test_only_the_invalid_one_moves(self):
        document = self._document("MIT", "GPLv2+", "Apache-2.0")

        assert sanitize_spdx_licenses(document) == 1
        assert self._expressions(document)[0::2] == ["MIT", "Apache-2.0"]

    def test_other_element_types_are_not_touched(self):
        """Only the licensing elements carry an expression to repair."""
        document = self._document("MIT")
        document["@graph"].append(
            {"type": "software_Package", "spdxId": "urn:pkg", "simplelicensing_licenseExpression": "GPLv2+"}
        )

        assert sanitize_spdx_licenses(document) == 0

    def test_an_element_typed_the_expanded_json_ld_way(self):
        """`@type` and `@id` are the expanded JSON-LD spellings of `type` and
        `spdxId`. A document using them is conforming, and reading only the
        compact spelling walks past it and reports nothing to fix."""
        document = {
            "@context": "https://spdx.org/rdf/3.0.1/spdx-context.jsonld",
            "@graph": [
                {
                    "@type": "simplelicensing_LicenseExpression",
                    "@id": "urn:lic",
                    "simplelicensing_licenseExpression": "GPLv2+",
                }
            ],
        }

        assert sanitize_spdx_licenses(document) == 1
        assert document["@graph"][0]["simplelicensing_licenseExpression"].startswith("LicenseRef-")

    def test_a_graph_that_is_one_object_rather_than_an_array(self):
        """JSON-LD allows @graph to be a single node object. The SPDX 3
        schemas pin it to an array, so a document shaped that way fails
        validation either way, but iterating a dict walks its keys and
        reports "nothing to fix" about a document nobody looked at."""
        document = {
            "@context": "https://spdx.org/rdf/3.0.1/spdx-context.jsonld",
            "@graph": {
                "type": "simplelicensing_LicenseExpression",
                "spdxId": "urn:lic",
                "simplelicensing_licenseExpression": "GPLv2+",
            },
        }

        assert sanitize_spdx_licenses(document) == 1
        assert document["@graph"]["simplelicensing_licenseExpression"].startswith("LicenseRef-")

    def test_spdx2_still_works(self):
        """The SPDX 3 walk is additive; nothing about the 2.x path changed."""
        data = {"spdxVersion": "SPDX-2.3", "packages": [{"name": "p", "licenseDeclared": "GPLv2+"}]}

        assert sanitize_spdx_licenses(data) == 1
        assert data["packages"][0]["licenseDeclared"].startswith("LicenseRef-")

    #: Matched on what the test needs rather than on a directory existing. The
    #: in-repo corpus is real Yocto output but named per recipe
    #: (busybox.spdx.json), so a glob written for the release-tarball names
    #: found a directory, skipped nothing, and then had nothing to check.
    DOCUMENTS = sorted(YOCTO.glob("*.spdx.json")) if YOCTO.is_dir() else []

    @pytest.mark.skipif(
        not DOCUMENTS,
        reason="no Yocto SBOMs to check; set SBOMIFY_YOCTO_CORPUS to a directory holding some",
    )
    def test_the_real_yocto_documents_do_not_move(self):
        """The issue says RPM-style strings matter most for the Yocto path.
        They do not appear there: Yocto normalises licences itself, so every
        expression it writes is already valid, and this is the guard that a
        future change to the sanitizer does not start rewriting somebody's
        correct licences.

        What runs by default is the in-repo corpus, six per-recipe SPDX 2.2
        documents carrying six expressions between them. That is thin, and it
        is real Yocto output rather than something written to pass. The
        measurement the issue quotes, 200 expressions all already valid, came
        from the three published SPDX 3 images; point SBOMIFY_YOCTO_CORPUS at
        a directory holding those to run the guard over them instead.
        """
        # Asserted as well as skipped on: a guard that iterates an empty list
        # reports green precisely when it is not guarding.
        assert self.DOCUMENTS, f"{self.YOCTO} holds no *.spdx.json to check"
        for path in self.DOCUMENTS:
            document = json.loads(path.read_text())
            before = json.dumps(document, sort_keys=True)

            with subtests_or_context(path.name):
                assert sanitize_spdx_licenses(document) == 0
                assert json.dumps(document, sort_keys=True) == before


@contextlib.contextmanager
def subtests_or_context(label: str):
    """Name the fixture in a failure without depending on pytest-subtests."""
    try:
        yield
    except AssertionError as error:  # pragma: no cover - only on failure
        raise AssertionError(f"{label}: {error}") from error
