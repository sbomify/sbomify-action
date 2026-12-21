"""Tests for license database cache directory configuration."""

import gzip
import json
import os
import stat
from collections.abc import Iterator
from pathlib import Path
from unittest.mock import Mock, patch

import pytest

import sbomify_action._enrichment.sources.license_db as license_db
from sbomify_action._enrichment.sources.license_db import get_cache_dir


class TestLicenseDBCacheDir:
    """Test cache directory configuration."""

    def test_default_cache_dir_when_no_env_vars(self, tmp_path: Path):
        """Test default cache directory when no environment variables are set."""
        with patch.dict(os.environ, {}, clear=True):
            # Also need to patch home directory to avoid side effects
            with patch.object(Path, "home", return_value=tmp_path):
                # DEFAULT_CACHE_DIR is computed at import time, so we need to test
                # the function behavior
                cache_dir = get_cache_dir()
                # It should be under the home directory's .cache
                assert "license-db" in str(cache_dir)

    def test_sbomify_cache_dir_takes_precedence(self, tmp_path: Path):
        """Test that SBOMIFY_CACHE_DIR environment variable is used when set."""
        custom_cache = tmp_path / "custom-cache"
        with patch.dict(os.environ, {"SBOMIFY_CACHE_DIR": str(custom_cache)}, clear=False):
            cache_dir = get_cache_dir()
            assert cache_dir == custom_cache / "license-db"
            # Verify directory was created
            assert cache_dir.exists()

    def test_sbomify_cache_dir_creates_subdirectory(self, tmp_path: Path):
        """Test that license-db subdirectory is created under SBOMIFY_CACHE_DIR."""
        custom_cache = tmp_path / "my-cache"
        with patch.dict(os.environ, {"SBOMIFY_CACHE_DIR": str(custom_cache)}, clear=False):
            cache_dir = get_cache_dir()
            assert cache_dir.name == "license-db"
            assert cache_dir.parent == custom_cache
            assert cache_dir.exists()

    def test_xdg_cache_home_respected_when_sbomify_cache_dir_not_set(self, tmp_path: Path):
        """Test that XDG_CACHE_HOME is respected as fallback."""
        import importlib

        import sbomify_action._enrichment.sources.license_db as license_db_module

        xdg_cache = tmp_path / "xdg-cache"
        with patch.dict(os.environ, {"XDG_CACHE_HOME": str(xdg_cache)}, clear=False):
            # Clear SBOMIFY_CACHE_DIR to test fallback
            env = os.environ.copy()
            env.pop("SBOMIFY_CACHE_DIR", None)
            with patch.dict(os.environ, env, clear=True):
                # Reload the module to pick up new XDG_CACHE_HOME
                importlib.reload(license_db_module)
                try:
                    cache_dir = license_db_module.get_cache_dir()
                    assert "sbomify" in str(cache_dir)
                    assert "license-db" in str(cache_dir)
                finally:
                    # Restore module to original state
                    importlib.reload(license_db_module)

    def test_cache_directory_is_created_if_not_exists(self, tmp_path: Path):
        """Test that cache directory is created if it doesn't exist."""
        custom_cache = tmp_path / "new-cache-dir"
        assert not custom_cache.exists()
        with patch.dict(os.environ, {"SBOMIFY_CACHE_DIR": str(custom_cache)}, clear=False):
            cache_dir = get_cache_dir()
            assert cache_dir.exists()
            assert cache_dir.is_dir()

    def test_sbomify_cache_dir_works_with_nested_path(self, tmp_path: Path):
        """Test SBOMIFY_CACHE_DIR works with deeply nested paths."""
        nested_cache = tmp_path / "a" / "b" / "c" / "cache"
        with patch.dict(os.environ, {"SBOMIFY_CACHE_DIR": str(nested_cache)}, clear=False):
            cache_dir = get_cache_dir()
            assert cache_dir.exists()
            assert cache_dir == nested_cache / "license-db"

    def test_empty_sbomify_cache_dir_falls_back_to_default(self, tmp_path: Path):
        """Test that empty string SBOMIFY_CACHE_DIR falls back to default."""
        with patch.dict(os.environ, {"SBOMIFY_CACHE_DIR": ""}, clear=False):
            cache_dir = get_cache_dir()
            # Empty string is falsy, so should use DEFAULT_CACHE_DIR
            assert "license-db" in str(cache_dir)
            # Should NOT be empty string path
            assert str(cache_dir) != "/license-db"

    @pytest.fixture
    def fallback_env(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[Path]:
        """An uncreatable cache dir, and an empty shared temp dir to fall back to."""
        blocked = tmp_path / "blocked"
        blocked.write_text("")  # a file, so mkdir beneath it fails like a read-only /.cache
        shared_tmp = tmp_path / "tmp"
        shared_tmp.mkdir()
        monkeypatch.setenv("SBOMIFY_CACHE_DIR", str(blocked))
        monkeypatch.setattr(license_db.tempfile, "tempdir", str(shared_tmp))
        license_db._private_temp_cache_dir.cache_clear()
        license_db.clear_cache()
        yield shared_tmp
        license_db._private_temp_cache_dir.cache_clear()
        license_db.clear_cache()

    def test_unwritable_cache_dir_falls_back_to_private_tempdir(self, fallback_env: Path):
        """A home without write access (HOME=/ under a non-root uid) must not abort enrichment."""
        cache_dir = license_db.get_cache_dir()

        assert cache_dir.parent == fallback_env
        assert cache_dir.is_dir()
        if os.name == "posix":
            assert stat.S_IMODE(cache_dir.stat().st_mode) == 0o700

    def test_fallback_ignores_databases_planted_in_shared_tempdir(self, fallback_env: Path):
        """Another user's files under the shared temp dir must never be read as license data."""
        planted = fallback_env / "sbomify" / "license-db"
        planted.mkdir(parents=True)
        with gzip.open(planted / "alpine-3.20.json.gz", "wt", encoding="utf-8") as f:
            json.dump({"packages": {"planted": {}}}, f)

        genuine = {"packages": {"genuine": {}}}
        source = license_db.LicenseDBSource()
        with patch.object(source, "_download_from_release", return_value=genuine) as download:
            assert source._load_database("alpine", "3.20", Mock()) == genuine
        download.assert_called_once()

    def test_fallback_downloads_a_database_once_per_run(self, fallback_env: Path):
        """Every source in a run shares the fallback, even once the in-memory cache is cleared."""
        first, second = license_db.LicenseDBSource(), license_db.LicenseDBSource()
        genuine = {"packages": {"genuine": {}}}
        with patch.object(license_db.LicenseDBSource, "_download_from_release", return_value=genuine) as download:
            assert first._load_database("alpine", "3.20", Mock()) == genuine
            license_db.clear_cache()
            assert second._load_database("alpine", "3.20", Mock()) == genuine
        download.assert_called_once()
