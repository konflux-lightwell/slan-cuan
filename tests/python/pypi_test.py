"""Tests for the PyPI filename/PURL kernel (slan_cuan.python.pypi)."""

from __future__ import annotations

from slan_cuan.python.pypi import (
    canonicalize_name,
    get_base_artifact_filename,
    is_distribution_filename,
    matches_distribution_filename,
    parse_pypi_purl,
    purl_is_supported,
)


class TestHelpers:
    """Tests for coordinate and purl parsing helper functions."""

    def test_canonicalize_name(self) -> None:
        """Canonicalize package names per PEP 503."""
        assert canonicalize_name("Foo_Bar.Baz") == "foo-bar-baz"
        assert canonicalize_name("my--package..name") == "my-package-name"
        assert canonicalize_name("simple") == "simple"

    def test_parse_pypi_purl(self) -> None:
        """Parse PyPI PURLs into PURL name, canonical name, and version."""
        # PURL name: lowercase, underscores to hyphens, dots preserved
        assert parse_pypi_purl("pkg:pypi/Flask@2.0.1") == (
            "flask",
            "flask",
            "2.0.1",
        )
        assert parse_pypi_purl("pkg:pypi/zope.interface@6.1") == (
            "zope.interface",
            "zope-interface",
            "6.1",
        )
        assert parse_pypi_purl("pkg:pypi/my_pkg@1.0.0?extension=whl") == (
            "my-pkg",
            "my-pkg",
            "1.0.0",
        )
        assert parse_pypi_purl("pkg:maven/org.example/artifact@1.0.0") is None
        assert parse_pypi_purl("invalid-purl") is None

    def test_get_base_artifact_filename(self) -> None:
        """Strip checksum and signature sidecar extensions."""
        assert (
            get_base_artifact_filename("foo-1.0-py3-none-any.whl.sha256")
            == "foo-1.0-py3-none-any.whl"
        )
        assert (
            get_base_artifact_filename("foo-1.0.tar.gz.asc") == "foo-1.0.tar.gz"
        )
        assert (
            get_base_artifact_filename("foo-1.0-py3-none-any.whl")
            == "foo-1.0-py3-none-any.whl"
        )

    def test_get_base_artifact_filename_strips_chained_suffixes(self) -> None:
        """Chained sidecar extensions (checksum of a signature) strip fully."""
        assert (
            get_base_artifact_filename("foo-1.0-py3-none-any.whl.asc.sha256")
            == "foo-1.0-py3-none-any.whl"
        )
        assert (
            get_base_artifact_filename("foo-1.0.tar.gz.sig.md5")
            == "foo-1.0.tar.gz"
        )

    def test_matches_distribution_across_pep_427_440_variants(self) -> None:
        """Coordinate equality across PEP 427/440 variants."""
        purl = "pkg:pypi/foo-bar@1.2.3"
        assert matches_distribution_filename(
            "foo_bar-1.2.3-py3-none-any.whl", purl
        )
        assert matches_distribution_filename(
            "foo_bar-1.2.3-py3-none-any.whl.sha512", purl
        )
        assert matches_distribution_filename("foo-bar-1.2.3.tar.gz", purl)
        assert matches_distribution_filename("foo_bar-1.2.3.tar.gz.sig", purl)

        # PEP 440-normalized beta (1.0.0-beta == 1.0.0b0)
        purl_beta = "pkg:pypi/my-pkg@1.0.0-beta"
        assert matches_distribution_filename("my-pkg-1.0.0b0.tar.gz", purl_beta)
        assert matches_distribution_filename("my_pkg-1.0.0b0.tar.gz", purl_beta)
        assert matches_distribution_filename(
            "my_pkg-1.0.0b0-py3-none-any.whl", purl_beta
        )

        # Local version wheels preserve the '+' separator and dots.
        purl_local = "pkg:pypi/my-pkg@1.0.0+rhlw.1"
        assert matches_distribution_filename(
            "my_pkg-1.0.0+rhlw.1-py3-none-any.whl", purl_local
        )
        assert matches_distribution_filename(
            "my_pkg-1.0.0+rhlw.1-cp39-cp39-linux_x86_64.whl",
            purl_local,
        )

        # Case variants
        assert matches_distribution_filename(
            "Foo_Bar-1.2.3-py3-none-any.whl", purl
        )
        assert matches_distribution_filename("FOO-BAR-1.2.3.TAR.GZ", purl)

        # Multi-tag wheels
        assert matches_distribution_filename(
            "foo_bar-1.2.3-cp311-cp311-manylinux_2_17_x86_64.whl",
            purl,
        )

        # Unmatched / unknown files
        assert not matches_distribution_filename("random-file.txt", purl)
        assert not matches_distribution_filename("invalid.whl", purl)
        assert not matches_distribution_filename("other-1.2.3.tar.gz", purl)
        assert not matches_distribution_filename(
            "other_bar-1.2.3-py3-none-any.whl", purl
        )

    def test_dotted_name_sdist_matching(self) -> None:
        """Dotted PyPI names keep the dot in their sdist filenames.

        zope.interface and friends publish sdists whose filename keeps
        the literal dot; PEP 503 canonicalization would collapse it and
        wrongly filter the sdist out as out-of-scope.
        """
        purl = "pkg:pypi/zope.interface@6.1"
        assert matches_distribution_filename(
            "zope_interface-6.1-py3-none-any.whl", purl
        )
        assert matches_distribution_filename("zope.interface-6.1.tar.gz", purl)
        assert matches_distribution_filename(
            "zope.interface-6.1.tar.gz.asc", purl
        )
        assert matches_distribution_filename("zope_interface-6.1.tar.gz", purl)
        assert matches_distribution_filename("zope-interface-6.1.tar.gz", purl)
        # Another dotted project: ruamel.yaml
        assert matches_distribution_filename(
            "ruamel.yaml-0.18.6.tar.gz", "pkg:pypi/ruamel.yaml@0.18.6"
        )


class TestIsDistributionFilename:
    """Tests for the distribution-shape removal predicate."""

    def test_distribution_shapes(self) -> None:
        """Wheels, sdists, and zips are distribution files."""
        assert is_distribution_filename("foo-1.0-py3-none-any.whl")
        assert is_distribution_filename("foo-1.0.tar.gz")
        assert is_distribution_filename("foo-1.0.tar.bz2")
        assert is_distribution_filename("foo-1.0.tar.xz")
        assert is_distribution_filename("foo-1.0.zip")
        assert is_distribution_filename("FOO-1.0.TAR.GZ")

    def test_sidecars_are_distribution_files(self) -> None:
        """Checksum/signature sidecars follow their base artifact."""
        assert is_distribution_filename("foo-1.0-py3-none-any.whl.sha256")
        assert is_distribution_filename("foo-1.0.tar.gz.asc")
        assert is_distribution_filename("foo-1.0-py3-none-any.whl.sig")

    def test_chained_sidecars_are_distribution_files(self) -> None:
        """Checksums of detached signatures follow their base artifact."""
        assert is_distribution_filename("foo-1.0-py3-none-any.whl.asc.sha256")
        assert is_distribution_filename("foo-1.0.tar.gz.sig.md5")

    def test_metadata_is_not_distribution(self) -> None:
        """Metadata files (provenance, JSON) must never match."""
        assert not is_distribution_filename("sha256:abc123.json")
        assert not is_distribution_filename("data.json")
        assert not is_distribution_filename("README.md")
        assert not is_distribution_filename("foo-1.0-py3-none-any.whl.json")


class TestSdistMatching:
    """Sdist matching covers every distribution source-archive suffix."""

    def test_all_sdist_suffixes_match(self) -> None:
        """Every non-wheel suffix in _DIST_FILENAME_SUFFIXES matches."""
        from slan_cuan.python import pypi

        purl = "pkg:pypi/foo-bar@1.2.3"
        for suffix in pypi._SDIST_FILENAME_SUFFIXES:
            if suffix.endswith(".whl"):
                continue
            assert is_distribution_filename(f"foo-bar-1.2.3{suffix}")
            assert matches_distribution_filename(f"foo-bar-1.2.3{suffix}", purl)
        assert ".whl" not in pypi._SDIST_FILENAME_SUFFIXES

    def test_zip_only_purl_matches_all_sdist_formats(self) -> None:
        """A PURL for a zip-only package matches every sdist format."""
        purl = "pkg:pypi/azure-data-tables@12.4.0"
        assert matches_distribution_filename("azure-data-tables-12.4.0.zip", purl)
        assert matches_distribution_filename("azure_data_tables-12.4.0.zip", purl)
        assert matches_distribution_filename(
            "azure-data-tables-12.4.0.tar.bz2", purl
        )
        assert matches_distribution_filename(
            "azure-data-tables-12.4.0.tar.xz", purl
        )

    def test_is_distribution_filename_consistent_with_suffixes(self) -> None:
        """Distribution predicate covers every listed suffix."""
        from slan_cuan.python import pypi

        for suffix in pypi._SDIST_FILENAME_SUFFIXES:
            assert is_distribution_filename(f"foo-1.0{suffix}")


class TestNameValidation:
    """Decoded purl names must match the PyPI project-name grammar."""

    def test_glob_name_matches_nothing(self) -> None:
        """A wildcard in the name cannot widen the filename match."""
        assert not purl_is_supported("pkg:pypi/%2A@1.0")
        assert not matches_distribution_filename(
            "unrelated-1.0-py3-none-any.whl", "pkg:pypi/%2A@1.0"
        )

    def test_leading_and_trailing_dash_names_not_supported(self) -> None:
        """Names outside the grammar are not supported (fail closed)."""
        assert not purl_is_supported("pkg:pypi/-foo@1.0")
        assert not purl_is_supported("pkg:pypi/foo-@1.0")

    def test_valid_names_are_supported(self) -> None:
        """Typical PEP 508 names are unaffected by the validation."""
        assert purl_is_supported("pkg:pypi/azure-data-tables@12.4.0")
        assert matches_distribution_filename(
            "azure-data-tables-12.4.0.zip", "pkg:pypi/azure-data-tables@12.4.0"
        )


class TestPep440Normalization:
    """PEP 440-equivalent coordinates match the same artifacts."""

    def test_dash_version_matches_post_release(self) -> None:
        """1.0-1 normalizes to 1.0.post1 for both wheels and sdists."""
        purl = "pkg:pypi/demo@1.0-1"
        assert matches_distribution_filename(
            "demo-1.0.post1-py3-none-any.whl", purl
        )
        assert matches_distribution_filename("demo-1.0.post1.tar.gz", purl)

    def test_epoch_and_local_version_normalize(self) -> None:
        """Epochs keep the '!' separator; local versions keep '+'."""
        purl = "pkg:pypi/demo@1!2.0+local"
        assert matches_distribution_filename(
            "demo-1!2.0+local-py3-none-any.whl", purl
        )
        assert (
            matches_distribution_filename(
                "demo-1!2.0+local-1.0.0.tar.gz", "pkg:pypi/demo@1!2.0+local"
            )
            is False
        )

    def test_invalid_version_not_supported(self) -> None:
        """Coordinates that do not parse as PEP 440 fail closed."""
        assert not purl_is_supported("pkg:pypi/demo@notaversion!")
        assert not matches_distribution_filename(
            "demo-1.0-py3-none-any.whl", "pkg:pypi/demo@notaversion!"
        )

    def test_leading_v_strips(self) -> None:
        """A leading v is normalized away per PEP 440."""
        purl = "pkg:pypi/demo@v1.0"
        assert matches_distribution_filename("demo-1.0-py3-none-any.whl", purl)


class TestLiteralAndNormalizedSpellings:
    """Legacy literal spellings match alongside PEP 440-normalized ones."""

    def test_rev_spelling_matches_both_directions(self) -> None:
        """pkg:pypi/widget@1.0rev1 matches 1.0rev1 and 1.0.post1 archives."""
        purl = "pkg:pypi/widget@1.0rev1"
        assert matches_distribution_filename("widget-1.0rev1.tar.gz", purl)
        assert matches_distribution_filename("widget-1.0.post1.tar.gz", purl)
        purl = "pkg:pypi/widget@1.0.post1"
        assert matches_distribution_filename("widget-1.0rev1.tar.gz", purl)
        assert matches_distribution_filename("widget-1.0.post1.tar.gz", purl)

    def test_tgz_suffix_supported(self) -> None:
        """The legacy .tgz alias is a distribution suffix like .tar.gz."""
        assert is_distribution_filename("foo-1.0.tgz")
        purl = "pkg:pypi/foo@1.0"
        assert matches_distribution_filename("foo-1.0.tgz", purl)
        assert matches_distribution_filename("foo-1.0.tar.gz", purl)


class TestAmbiguousInterpretations:
    """Filenames interpretable as two different projects match neither."""

    def test_widget_1_2_matches_nothing(self) -> None:
        """widget-1-2.tar.gz is widget@1.post2 or widget-1@2: ambiguous."""
        assert not matches_distribution_filename(
            "widget-1-2.tar.gz", "pkg:pypi/widget@1.post2"
        )
        assert not matches_distribution_filename(
            "widget-1-2.tar.gz", "pkg:pypi/widget-1@2"
        )

    def test_unambiguous_rev_spelling_still_matches(self) -> None:
        """widget-1.0rev1.tar.gz has exactly one reading."""
        assert matches_distribution_filename(
            "widget-1.0rev1.tar.gz", "pkg:pypi/widget@1.0.post1"
        )


class TestAmbiguityVersionCap:
    """Version-length limits must not hide a valid ambiguous interpretation."""

    def test_long_spelling_still_ambiguous(self) -> None:
        """A 65-char version spelling does not escape the ambiguity veto."""
        v = "0" * 62 + "1"
        name = f"widget-{v}-2.tar.gz"
        assert not matches_distribution_filename(name, "pkg:pypi/widget@1.post2")
        assert not matches_distribution_filename(name, f"pkg:pypi/widget-{v}@2")

    def test_unambiguous_long_spelling_still_matches(self) -> None:
        """A long literal spelling matches its own coordinate."""
        v = "0" * 62 + "1"
        name = f"widget-{v}.tar.gz"
        assert matches_distribution_filename(name, f"pkg:pypi/widget@{v}")
