"""What a run says about the metadata it added: the summary, the audit trail and the SBOM itself."""

from datetime import datetime
from functools import reduce

import pytest
from cyclonedx.model.bom import Bom
from cyclonedx.model.component import Component, ComponentType
from cyclonedx.model.contact import OrganizationalEntity
from packageurl import PackageURL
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

from sbomify_action._enrichment.metadata import NormalizedMetadata
from sbomify_action.console import get_audit_trail, reset_audit_trail
from sbomify_action.enrichment import (
    _apply_metadata_to_cyclonedx_component,
    _apply_metadata_to_spdx_package,
    _enrich_cyclonedx_bom_with_plugin_architecture,
    _enrich_spdx_document_with_plugin_architecture,
    _extract_components_from_cyclonedx,
)

PURL = "pkg:npm/lib@1"


class _Enricher:
    def __init__(self, metadata: NormalizedMetadata) -> None:
        self.metadata = metadata

    def fetch_all_metadata(self, purls):
        return dict.fromkeys(purls, self.metadata)


def _bom() -> Bom:
    return Bom(components=[Component(name="lib", version="1", purl=PackageURL.from_string(PURL))])


def test_the_summary_counts_each_field_as_what_it_is():
    metadata = NormalizedMetadata(
        description="a library",
        licenses=["MIT"],
        supplier="npm",
        maintainer_name="Jane",
        homepage="https://lib.example",
        repository_url="https://github.com/acme/lib",
        registry_url="https://www.npmjs.com/package/lib",
        issue_tracker_url="https://github.com/acme/lib/issues",
        source="ecosyste.ms",
    )

    stats = _enrich_cyclonedx_bom_with_plugin_architecture(_bom(), _Enricher(metadata))

    assert {name: count for name, count in stats.items() if name.endswith("_added")} == {
        "descriptions_added": 1,
        "licenses_added": 1,
        "publishers_added": 1,
        "suppliers_added": 1,
        "homepages_added": 1,
        "repositories_added": 1,
        "distributions_added": 1,
        "issue_trackers_added": 1,
    }


def test_a_component_inside_another_is_enriched_too():
    def component(name, *inside):
        purl = PackageURL.from_string(f"pkg:npm/{name}@1")
        return Component(name=name, version="1", purl=purl, components=inside)

    image = component("image", component("lib-a", component("lib-b")), component("lib-c"))
    bom = Bom(components=[image, component("other")])
    metadata = NormalizedMetadata(description="a library", source="ecosyste.ms")

    stats = _enrich_cyclonedx_bom_with_plugin_architecture(bom, _Enricher(metadata))

    assert stats["descriptions_added"] == len(_extract_components_from_cyclonedx(bom)) == 5
    assert {c.name: c.description for c in image.get_all_nested_components(include_self=True)} == dict.fromkeys(
        ["image", "lib-a", "lib-b", "lib-c"], "a library"
    )


# --- which source a field is from -----------------------------------------

VALUES = {
    "description": "a library",
    "licenses": ["MIT"],
    "supplier": "npm",
    "maintainer_name": "Jane",
    "maintainer_email": "jane@lib.example",
    "homepage": "https://lib.example",
    "repository_url": "https://github.com/acme/lib",
    "documentation_url": "https://docs.lib.example",
    "registry_url": "https://www.npmjs.com/package/lib",
    "issue_tracker_url": "https://github.com/acme/lib/issues",
    "distribution_filename": "lib-1.tgz",
    "hashes": {"sha256": "a1" * 32},
    "cle_eol": "2030-01-01",
}


def _one_source_for_each_field() -> NormalizedMetadata:
    """Merged from as many answers as there are fields, each from the source "of <field>"."""
    answers = [NormalizedMetadata(source=f"of {name}", **{name: value}) for name, value in VALUES.items()]
    return reduce(NormalizedMetadata.merge, answers)


def _recorded() -> dict[str, str]:
    return {entry.field: entry.source for entry in get_audit_trail().entries}


def test_the_audit_trail_names_the_source_of_each_field_of_a_component():
    reset_audit_trail()
    _apply_metadata_to_cyclonedx_component(next(iter(_bom().components)), _one_source_for_each_field())

    assert _recorded() == {
        "description": "of description",
        "license": "of licenses",
        "publisher": "of maintainer_name",
        "manufacturer": "of maintainer_name",
        "supplier": "of supplier",
        "filename": "of distribution_filename",
        "bsi:component:archive": "of distribution_filename",
        "bsi:component:executable": "of distribution_filename",
        "bsi:component:structured": "of distribution_filename",
        "hash:sha256": "of hashes",
        "homepage": "of homepage",
        "repository": "of repository_url",
        "distribution": "of registry_url",
        "issue-tracker": "of issue_tracker_url",
        "cdx:lifecycle:milestone:endOfLife": "of cle_eol",
    }


def test_the_audit_trail_names_the_source_of_each_field_of_a_package():
    reset_audit_trail()
    package = Package(spdx_id="SPDXRef-lib", name="lib", download_location=SpdxNoAssertion())
    _apply_metadata_to_spdx_package(package, _one_source_for_each_field())

    assert _recorded() == {
        "description": "of description",
        "homepage": "of homepage",
        "downloadLocation": "of registry_url",
        "checksum:sha256": "of hashes",
        "license_declared (MIT)": "of licenses",
        "sourceInfo": "of repository_url",
        "originator (Jane)": "of maintainer_name",
        "supplier (npm)": "of supplier",
        "externalRef (registry)": "of registry_url",
        "externalRef (documentation)": "of documentation_url",
        "externalRef (issue-tracker)": "of issue_tracker_url",
        "externalRef (vcs)": "of repository_url",
        "comment (CLE)": "of cle_eol",
    }


MERGED = NormalizedMetadata(source="license-db", licenses=["MIT"], homepage="https://lib.example").merge(
    NormalizedMetadata(source="purl", supplier="Alpine Linux", homepage="https://other.example")
)
each_supplier = pytest.mark.parametrize("supplier, sources", [(None, ["license-db", "purl"]), ("Acme", ["license-db"])])


@each_supplier
def test_a_component_names_each_source_that_gave_it_a_field(supplier, sources):
    bom = _bom()
    component = next(iter(bom.components))
    component.supplier = supplier and OrganizationalEntity(name=supplier)

    _enrich_cyclonedx_bom_with_plugin_architecture(bom, _Enricher(MERGED))

    assert [p.value for p in component.properties if p.name == "sbomify:enrichment:source"] == sources


def test_no_source_is_named_for_what_follows_from_the_type_of_a_component():
    reset_audit_trail()
    bom = _bom()
    component = next(iter(bom.components))
    component.type = ComponentType.APPLICATION
    component.description = "an application"
    metadata = NormalizedMetadata(source="deps.dev", description="a library").merge(
        NormalizedMetadata(source="ecosyste.ms", homepage="https://lib.example")
    )

    _enrich_cyclonedx_bom_with_plugin_architecture(bom, _Enricher(metadata))

    assert _recorded() == {
        "homepage": "ecosyste.ms",
        "bsi:component:archive": "sbomify",
        "bsi:component:executable": "sbomify",
        "bsi:component:structured": "sbomify",
    }
    assert [p.value for p in component.properties if p.name == "sbomify:enrichment:source"] == ["ecosyste.ms"]


@each_supplier
def test_a_package_names_each_source_that_gave_it_a_field(supplier, sources):
    package = Package(
        spdx_id="SPDXRef-lib",
        name="lib",
        download_location=SpdxNoAssertion(),
        supplier=supplier and Actor(ActorType.ORGANIZATION, supplier),
        external_references=[ExternalPackageRef(ExternalPackageRefCategory.PACKAGE_MANAGER, "purl", PURL)],
    )
    info = CreationInfo("SPDX-2.3", "SPDXRef-DOCUMENT", "lib", "https://lib.example/sbom", [], datetime(2026, 1, 1))

    _enrich_spdx_document_with_plugin_architecture(Document(info, [package]), _Enricher(MERGED))

    assert package.comment == " | ".join(f"Enriched by sbomify from {source}" for source in sources)
