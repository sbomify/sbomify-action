"""What a run says about the metadata it added: the summary, the audit trail and the SBOM itself."""

from cyclonedx.model.bom import Bom
from cyclonedx.model.component import Component
from packageurl import PackageURL

from sbomify_action._enrichment.metadata import NormalizedMetadata
from sbomify_action.enrichment import _enrich_cyclonedx_bom_with_plugin_architecture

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
