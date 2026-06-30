"""
Tests — RavenConfig (production hardening phase 1)
Verifies environment-variable-driven configuration and that defaults
match the previously hardcoded values exactly (no behavior change for
existing deployments that set no RAVEN_* environment variables).
"""

from __future__ import annotations

import os
import sys

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, REPO_ROOT)

from config import RavenConfig


class TestDefaults:
    def test_defaults_match_previous_hardcoded_values(self):
        """
        These defaults MUST match what was previously hardcoded directly
        in api_server.py / yara_scanner.py, so that deployments which set
        no RAVEN_* environment variables see byte-identical behavior.
        """
        cfg = RavenConfig()
        assert cfg.host == "0.0.0.0"
        assert cfg.port == 5000
        assert cfg.max_content_length_mb == 200
        assert cfg.session_ttl_seconds == 86400


class TestEnvironmentOverrides:
    def test_port_override(self, monkeypatch):
        monkeypatch.setenv("RAVEN_PORT", "8080")
        cfg = RavenConfig.from_env()
        assert cfg.port == 8080

    def test_host_override(self, monkeypatch):
        monkeypatch.setenv("RAVEN_HOST", "127.0.0.1")
        cfg = RavenConfig.from_env()
        assert cfg.host == "127.0.0.1"

    def test_invalid_int_falls_back_to_default(self, monkeypatch):
        monkeypatch.setenv("RAVEN_PORT", "not-a-number")
        cfg = RavenConfig.from_env()
        assert cfg.port == 5000   # falls back to default, doesn't crash

    def test_empty_string_falls_back_to_default(self, monkeypatch):
        monkeypatch.setenv("RAVEN_HOST", "")
        cfg = RavenConfig.from_env()
        assert cfg.host == "0.0.0.0"

    def test_unset_uses_default(self, monkeypatch):
        monkeypatch.delenv("RAVEN_WSGI_THREADS", raising=False)
        cfg = RavenConfig.from_env()
        assert cfg.wsgi_threads == 8

    def test_session_ttl_override(self, monkeypatch):
        monkeypatch.setenv("RAVEN_SESSION_TTL_SECONDS", "3600")
        cfg = RavenConfig.from_env()
        assert cfg.session_ttl_seconds == 3600


class TestImmutability:
    def test_config_is_frozen(self):
        cfg = RavenConfig()
        import pytest
        with pytest.raises(Exception):
            cfg.port = 9999   # dataclass(frozen=True) must reject mutation
