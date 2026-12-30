"""Tests for license_utils normalize functions."""

import pytest

from sbomify_action._enrichment.license_utils import (
    get_spdx_license_info,
    is_license_text,
    is_spdx_identifier,
    normalize_license,
    normalize_license_list,
    validate_spdx_expression,
)


class TestNormalizeLicenseListSplitting:
    """Tests for normalize_license_list with strings that name several licenses."""

    @pytest.mark.parametrize(
        ("raw", "expected"),
        [
            # The operator the source states is the operator we pass on
            ("GPL-2.0-only and MIT", ["GPL-2.0-only AND MIT"]),
            ("GPLv2+ or LGPLv3+", ["GPL-2.0-or-later OR LGPL-3.0-or-later"]),
            ("GPL-2.0-only AND MIT", ["GPL-2.0-only AND MIT"]),
            ("MIT OR Apache-2.0", ["MIT OR Apache-2.0"]),
            ("GPL-2.0-only AND MIT OR ISC", ["GPL-2.0-only AND MIT OR ISC"]),
            ("(GPL-2 and MIT) or ISC", ["(GPL-2.0-only AND MIT) OR ISC"]),
            (
                "GPL-2.0-only WITH Classpath-exception-2.0 and MIT",
                ["GPL-2.0-only WITH Classpath-exception-2.0 AND MIT"],
            ),
            # A comma stands for the operator that ends the list
            ("MPL-1.1, GPL-2 and LGPL-2.1", ["MPL-1.1 AND GPL-2.0-only AND LGPL-2.1"]),
            ("MPL-1.1, GPL-2, or LGPL-2.1", ["MPL-1.1 OR GPL-2.0-only OR LGPL-2.1"]),
            # and for none if there is no other
            ("Apache-2.0, MIT", ["Apache-2.0", "MIT"]),
            ("  MIT ,  Apache-2.0  ", ["MIT", "Apache-2.0"]),
            # Parentheses group, or describe
            ("GPLv2+ and (MIT or BSD)", ["GPL-2.0-or-later AND (MIT OR BSD-3-Clause)"]),
            ("LGPL2.1+ (the library) and GPL2 (the rest)", ["LGPL-2.1-or-later AND GPL-2.0-only"]),
            ("Expat (MIT) and ISC", ["MIT AND ISC"]),
        ],
    )
    def test_how_licenses_combine_is_kept(self, raw, expected):
        assert normalize_license_list([raw]) == (expected, {})

    @pytest.mark.parametrize(
        "raw",
        [
            "GPL-2.0-only and Some Weird License",
            "GNU General Public License v2 or later (GPLv2+)",
            "GPL v2 or any later version",
            "GPL-2.0-only and MIT or ISC",
            "MIT, ISC and Zlib or BSD",
            "Acme License, Version 3",
            "NOASSERTION and MIT",
            "MIT and and ISC",
            "MIT AND (ISC",
            "StandardLicense",
            "MIT,",
        ],
    )
    def test_what_we_cannot_read_is_passed_on_whole(self, raw):
        """Any part of it alone would be another statement than the one the source made."""
        assert normalize_license_list([raw]) == ([raw], {})

    def test_a_comma_in_a_known_name_does_not_split_it(self):
        assert normalize_license_list(["Apache License, Version 2.0"]) == (["Apache-2.0"], {})

    @pytest.mark.parametrize("nothing", ["", "   ", "NOASSERTION", "NONE", None])
    def test_no_value_is_no_license(self, nothing):
        assert normalize_license_list([nothing, "MIT"]) == (["MIT"], {})

    def test_single_license_unchanged(self):
        licenses, _texts = normalize_license_list(["MIT"])
        assert licenses == ["MIT"]

    def test_alias_normalization(self):
        """Common non-SPDX shorthand IDs should be normalized."""
        licenses, _texts = normalize_license_list(["GPL-2"])
        assert licenses == ["GPL-2.0-only"]

        licenses, _texts = normalize_license_list(["GPL-3"])
        assert licenses == ["GPL-3.0-only"]

    def test_empty_list(self):
        licenses, texts = normalize_license_list([])
        assert licenses == []
        assert texts == {}

    def test_rpm_style_aliases(self):
        """RPM-style license identifiers should be normalized."""
        licenses, _texts = normalize_license_list(["GPLv2+", "LGPLv3+"])
        assert licenses == ["GPL-2.0-or-later", "LGPL-3.0-or-later"]

    def test_expat_alias(self):
        """Expat (Debian convention for MIT) should normalize to MIT."""
        licenses, _texts = normalize_license_list(["Expat"])
        assert licenses == ["MIT"]

    def test_full_license_text_not_split(self):
        """Full license text with commas and 'and' should not be split."""
        long_text = (
            "Permission is hereby granted, free of charge, to any person "
            "obtaining a copy of this software and associated documentation "
            "files, to deal in the Software without restriction."
        )
        licenses, texts = normalize_license_list([long_text])
        assert len(licenses) == 1
        assert licenses[0].startswith("LicenseRef-Custom-")
        assert long_text.strip() in texts.values()

    def test_multiple_full_license_texts_unique_keys(self):
        """Multiple full license texts should get unique LicenseRef keys."""
        text_a = "A " * 60  # >100 chars
        text_b = "B " * 60
        licenses, texts = normalize_license_list([text_a, text_b])
        assert len(licenses) == 2
        assert licenses[0] != licenses[1]
        assert len(texts) == 2


class TestNormalizeLicenseParenthesized:
    """Tests for parenthesized description stripping."""

    def test_strip_parenthesized_description(self):
        """'LGPL2.1+ (the library)' should normalize to LGPL-2.1-or-later."""
        spdx_id, _text = normalize_license("LGPL2.1+ (the library)")
        assert spdx_id == "LGPL-2.1-or-later"

    def test_strip_parenthesized_expat(self):
        """'Expat (MIT/X11)' should normalize to MIT."""
        spdx_id, _text = normalize_license("Expat (MIT/X11)")
        assert spdx_id == "MIT"

    def test_valid_spdx_not_stripped(self):
        """Valid SPDX ID should be returned as-is without modification."""
        spdx_id, _text = normalize_license("MIT")
        assert spdx_id == "MIT"

    def test_gpl2_plus_parenthesized(self):
        """'GPL2+ (tests and examples)' should normalize to GPL-2.0-or-later."""
        spdx_id, _text = normalize_license("GPL2+ (tests and examples)")
        assert spdx_id == "GPL-2.0-or-later"

    def test_unknown_license_with_parens_preserves_original(self):
        """Unknown license with parenthesized description should not lose information."""
        spdx_id, _text = normalize_license("CustomLicense (foo)")
        # The original string should be preserved since stripping doesn't yield
        # a valid SPDX ID or known alias
        assert spdx_id == "CustomLicense (foo)"


class TestValidateSpdxExpression:
    """What counts as an SPDX identifier for schema purposes."""

    def test_empty_is_not_valid(self):
        assert validate_spdx_expression("") is False

    @pytest.mark.parametrize("value", ["NOASSERTION", "NONE"])
    def test_the_special_values_are_accepted(self, value):
        assert validate_spdx_expression(value) is True

    @pytest.mark.parametrize("value", ["Artistic-dist", "ClArtistic"])
    def test_scancode_only_keys_are_rejected(self, value):
        """license-expression knows these; the SPDX list does not."""
        assert validate_spdx_expression(value) is False

    def test_a_well_formed_license_ref_is_accepted(self):
        assert validate_spdx_expression("LicenseRef-Acme-1.0") is True

    @pytest.mark.parametrize("value", ["LicenseRef-", "LicenseRef-has spaces", "LicenseRef-under_score"])
    def test_a_malformed_license_ref_is_rejected(self, value):
        assert validate_spdx_expression(value) is False

    def test_a_compound_expression_is_valid(self):
        assert validate_spdx_expression("MIT OR Apache-2.0") is True

    def test_an_unparseable_expression_is_rejected(self):
        assert validate_spdx_expression("MIT OR OR") is False


class TestIsSpdxIdentifier:
    """Identifier-shaped, as opposed to a wall of licence text."""

    def test_empty_is_not_an_identifier(self):
        assert is_spdx_identifier("") is False

    def test_a_long_string_is_not_an_identifier(self):
        assert is_spdx_identifier("MIT " * 40) is False

    def test_a_multiline_string_is_not_an_identifier(self):
        assert is_spdx_identifier("MIT\nand\nmore\ntext") is False

    def test_a_real_id_is(self):
        assert is_spdx_identifier("Apache-2.0") is True


class TestIsLicenseText:
    def test_empty_is_not_text(self):
        assert is_license_text("") is False

    def test_a_short_identifier_is_not_text(self):
        assert is_license_text("MIT") is False

    def test_a_long_body_is_text(self):
        assert is_license_text("x" * 200) is True

    def test_several_newlines_make_it_text(self):
        assert is_license_text("a\nb\nc\nd") is True


class TestNormalizeLicenseListTexts:
    """Full licence bodies are kept whole and given unique keys."""

    def test_empty_entries_are_dropped(self):
        assert normalize_license_list(["", None or ""]) == ([], {})

    def test_a_full_text_is_not_split_on_its_commas(self):
        body = "Copyright notice, with commas, and the word and inside it. " + ("x" * 120)
        normalized, texts = normalize_license_list([body])
        assert texts == {normalized[0]: body.strip()}

    def test_two_distinct_bodies_get_distinct_keys(self):
        first = "First licence body. " + ("a" * 120)
        second = "Second licence body. " + ("b" * 120)
        normalized, texts = normalize_license_list([first, second])
        assert len(set(normalized)) == 2, normalized
        assert len(texts) == 2
        assert sorted(texts) == sorted(normalized)

    def test_a_body_has_the_same_key_wherever_it_is_found(self):
        """Packages of one document share its references, so another body may not have it."""
        bodies = [f"Body number {n}. " + ("z" * 120) for n in range(3)]
        together, _ = normalize_license_list([*bodies, bodies[0]])
        apart = [normalize_license_list([body])[0][0] for body in bodies]
        assert together == apart
        assert len(set(apart)) == 3

    def test_a_long_expression_is_not_a_text(self):
        expression = " AND ".join(["GPL-2.0-or-later", "LGPL-2.1-or-later", "BSD-3-Clause"] * 4)
        assert normalize_license_list([expression]) == ([expression], {})


class TestGetSpdxLicenseInfo:
    def test_empty_is_none(self):
        assert get_spdx_license_info("") is None

    @pytest.mark.parametrize("value", ["NOASSERTION", "NONE"])
    def test_special_values_are_flagged_as_special(self, value):
        info = get_spdx_license_info(value)
        assert info == {"id": value, "name": value, "is_special": True}

    def test_a_license_ref_is_flagged_as_custom(self):
        info = get_spdx_license_info("LicenseRef-Acme")
        assert info is not None and info["is_custom"] is True

    @pytest.mark.parametrize("spelling", ["Apache-2.0", "apache-2.0", "APACHE-2.0"])
    def test_a_known_id_comes_back_canonicalised(self, spelling):
        """Regression: the table is keyed by canonical spelling.

        Lowercasing the input before the lookup matched only the 65 ids that
        are already lowercase, so MIT, Apache-2.0 and 2380 others returned
        None from a function documented as case-insensitive.
        """
        info = get_spdx_license_info(spelling)
        assert info is not None, spelling
        assert info["id"] == "Apache-2.0"
        assert info["is_custom"] is False

    def test_the_common_ids_are_all_found(self):
        for spdx_id in ("MIT", "BSD-3-Clause", "GPL-2.0-only", "ISC"):
            assert get_spdx_license_info(spdx_id) is not None, spdx_id

    def test_an_unknown_id_is_none(self):
        assert get_spdx_license_info("Totally-Made-Up-9.9") is None
