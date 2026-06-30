"""
Tests — VirusTotalAdapter circuit breaker (production hardening phase 1)
Verifies the breaker trips after repeated failures, skips network calls
while open, resets on success, and that the zero-API-key default path
remains instant with zero network overhead.
"""

from __future__ import annotations

import os
import sys
import time

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, REPO_ROOT)

import pytest
from trust_manager import VirusTotalAdapter


@pytest.fixture
def cache_path(tmp_path):
    return str(tmp_path / "vt_cache.json")


class TestDefaultPath:
    def test_no_api_key_is_instant(self, cache_path):
        vt = VirusTotalAdapter(api_key=None, cache_path=cache_path)
        t0 = time.time()
        status, conf = vt.lookup("a" * 64)
        elapsed = time.time() - t0
        assert status == "unknown"
        assert conf == 0.0
        assert elapsed < 0.05

    def test_no_api_key_never_trips_breaker(self, cache_path):
        vt = VirusTotalAdapter(api_key=None, cache_path=cache_path)
        for _ in range(10):
            vt.lookup("b" * 64)
        assert vt._breaker_tripped_at is None


class TestCircuitBreaker:
    def test_trips_after_threshold_failures(self, cache_path):
        vt = VirusTotalAdapter(api_key="fake-key", cache_path=cache_path)
        for _ in range(VirusTotalAdapter._FAILURE_THRESHOLD):
            vt._record_failure()
        assert vt._breaker_is_open() is True

    def test_does_not_trip_below_threshold(self, cache_path):
        vt = VirusTotalAdapter(api_key="fake-key", cache_path=cache_path)
        for _ in range(VirusTotalAdapter._FAILURE_THRESHOLD - 1):
            vt._record_failure()
        assert vt._breaker_is_open() is False

    def test_resets_on_success(self, cache_path):
        vt = VirusTotalAdapter(api_key="fake-key", cache_path=cache_path)
        for _ in range(VirusTotalAdapter._FAILURE_THRESHOLD):
            vt._record_failure()
        assert vt._breaker_is_open() is True
        vt._record_success()
        assert vt._consecutive_failures == 0
        assert vt._breaker_tripped_at is None
        assert vt._breaker_is_open() is False

    def test_lookup_skips_network_when_breaker_open(self, cache_path, monkeypatch):
        """
        When the breaker is open, lookup() must return immediately
        without attempting urllib.request.urlopen at all.
        """
        vt = VirusTotalAdapter(api_key="fake-key", cache_path=cache_path)
        for _ in range(VirusTotalAdapter._FAILURE_THRESHOLD):
            vt._record_failure()

        called = {"value": False}

        def fail_if_called(*args, **kwargs):
            called["value"] = True
            raise AssertionError("urlopen should not be called while breaker is open")

        import urllib.request
        monkeypatch.setattr(urllib.request, "urlopen", fail_if_called)

        status, conf = vt.lookup("c" * 64)
        assert status == "unknown"
        assert conf == 0.0
        assert called["value"] is False

    def test_cooldown_allows_retry_after_elapsed_time(self, cache_path, monkeypatch):
        vt = VirusTotalAdapter(api_key="fake-key", cache_path=cache_path)
        for _ in range(VirusTotalAdapter._FAILURE_THRESHOLD):
            vt._record_failure()
        assert vt._breaker_is_open() is True

        # Simulate cooldown having elapsed
        vt._breaker_tripped_at = time.time() - (VirusTotalAdapter._COOLDOWN_SECONDS + 1)
        assert vt._breaker_is_open() is False
        assert vt._consecutive_failures == 0


class TestCachePersistence:
    def test_cache_load_failure_does_not_crash(self, tmp_path):
        """A corrupted cache file must log and continue with an empty cache,
        not raise."""
        bad_cache = tmp_path / "corrupt.json"
        bad_cache.write_text("{not valid json")
        vt = VirusTotalAdapter(api_key="fake-key", cache_path=str(bad_cache))
        assert vt._cache == {}

    def test_cache_save_failure_does_not_crash(self, tmp_path):
        """Saving to an unwritable path must log and continue, not raise."""
        unwritable_dir = tmp_path / "readonly"
        unwritable_dir.mkdir()
        bad_path = str(unwritable_dir / "sub" / "cache.json")   # parent doesn't exist
        vt = VirusTotalAdapter(api_key="fake-key", cache_path=bad_path)
        vt._cache["x" * 64] = ("clean", 0.9, time.time())
        vt._save_cache()   # must not raise
