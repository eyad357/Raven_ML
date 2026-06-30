"""
Tests — SessionStore (SQLite-backed persistent session registry)
Verifies restart-safety, thread-safety, TTL cleanup, and correct
last-session tracking. Production hardening phase 1.
"""

from __future__ import annotations

import os
import sys
import threading
import time

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, REPO_ROOT)

import pytest
from session_store import SessionStore


@pytest.fixture
def db_path(tmp_path):
    return str(tmp_path / "test_sessions.db")


@pytest.fixture
def store(db_path):
    s = SessionStore(db_path, ttl_seconds=86400, cleanup_interval_seconds=3600)
    yield s
    s.close()


class TestBasicOperations:
    def test_create_and_get(self, store):
        store.create("sess1", "malware.exe", "malware.exe", "/uploads/sess1_malware.exe")
        record = store.get("sess1")
        assert record is not None
        assert record["original_name"] == "malware.exe"
        assert record["upload_path"]   == "/uploads/sess1_malware.exe"

    def test_get_nonexistent_returns_none(self, store):
        assert store.get("does-not-exist") is None

    def test_exists(self, store):
        store.create("sess2", "a.exe", "a.exe", "/uploads/a.exe")
        assert store.exists("sess2") is True
        assert store.exists("nope")  is False

    def test_get_last_tracks_most_recent(self, store):
        store.create("first",  "a.exe", "a.exe", "/uploads/a.exe")
        store.create("second", "b.exe", "b.exe", "/uploads/b.exe")
        assert store.get_last() == "second"

    def test_get_last_empty_store(self, store):
        assert store.get_last() is None

    def test_delete(self, store):
        store.create("sess3", "c.exe", "c.exe", "/uploads/c.exe")
        assert store.exists("sess3") is True
        store.delete("sess3")
        assert store.exists("sess3") is False

    def test_count(self, store):
        assert store.count() == 0
        store.create("s1", "a", "a", "/a")
        store.create("s2", "b", "b", "/b")
        assert store.count() == 2

    def test_create_overwrites_existing_id(self, store):
        """Re-creating with the same session_id should update, not duplicate."""
        store.create("dup", "first.exe",  "first.exe",  "/uploads/first.exe")
        store.create("dup", "second.exe", "second.exe", "/uploads/second.exe")
        assert store.count() == 1
        record = store.get("dup")
        assert record["original_name"] == "second.exe"


class TestRestartSafety:
    def test_sessions_survive_reconnect(self, db_path):
        """
        Simulates a process restart: create a session with one SessionStore
        instance, close it, open a brand-new instance against the same
        SQLite file, and confirm the session is still there.
        """
        store1 = SessionStore(db_path, ttl_seconds=86400)
        store1.create("persistent", "malware.exe", "malware.exe", "/uploads/malware.exe")
        store1.close()

        store2 = SessionStore(db_path, ttl_seconds=86400)
        try:
            record = store2.get("persistent")
            assert record is not None
            assert record["original_name"] == "malware.exe"
            assert store2.get_last() == "persistent"
        finally:
            store2.close()


class TestTTLCleanup:
    def test_cleanup_expired_removes_old_sessions(self, db_path):
        store = SessionStore(db_path, ttl_seconds=1)
        try:
            store.create("old", "old.exe", "old.exe", "/uploads/old.exe")
            time.sleep(1.5)
            removed = store.cleanup_expired()
            assert removed == 1
            assert store.get("old") is None
        finally:
            store.close()

    def test_cleanup_expired_keeps_fresh_sessions(self, db_path):
        store = SessionStore(db_path, ttl_seconds=86400)
        try:
            store.create("fresh", "fresh.exe", "fresh.exe", "/uploads/fresh.exe")
            removed = store.cleanup_expired()
            assert removed == 0
            assert store.get("fresh") is not None
        finally:
            store.close()

    def test_cleanup_expired_returns_zero_on_empty_store(self, store):
        assert store.cleanup_expired() == 0


class TestThreadSafety:
    def test_concurrent_creates_no_data_loss(self, db_path):
        """
        Spawn many threads creating sessions concurrently and verify every
        single one persisted correctly with no corruption or lost writes —
        this is the core guarantee SQLite + threading.Lock must provide
        under Waitress's multi-threaded request handling.
        """
        store = SessionStore(db_path, ttl_seconds=86400)
        N = 50
        errors = []

        def worker(i: int) -> None:
            try:
                store.create(f"sess-{i}", f"file{i}.exe", f"file{i}.exe", f"/uploads/file{i}.exe")
            except Exception as exc:        # noqa: BLE001
                errors.append(exc)

        threads = [threading.Thread(target=worker, args=(i,)) for i in range(N)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=10)

        try:
            assert not errors, f"Errors during concurrent writes: {errors}"
            assert store.count() == N
            for i in range(N):
                record = store.get(f"sess-{i}")
                assert record is not None, f"sess-{i} missing after concurrent writes"
                assert record["original_name"] == f"file{i}.exe"
        finally:
            store.close()

    def test_concurrent_reads_during_writes(self, db_path):
        """WAL mode should allow reads to proceed while writes are in flight."""
        store = SessionStore(db_path, ttl_seconds=86400)
        store.create("base", "base.exe", "base.exe", "/uploads/base.exe")

        read_errors  = []
        write_errors = []

        def reader() -> None:
            for _ in range(20):
                try:
                    store.get("base")
                except Exception as exc:    # noqa: BLE001
                    read_errors.append(exc)

        def writer() -> None:
            for i in range(20):
                try:
                    store.create(f"w-{i}", f"w{i}.exe", f"w{i}.exe", f"/uploads/w{i}.exe")
                except Exception as exc:    # noqa: BLE001
                    write_errors.append(exc)

        threads = [threading.Thread(target=reader), threading.Thread(target=writer)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=10)

        try:
            assert not read_errors,  f"Read errors: {read_errors}"
            assert not write_errors, f"Write errors: {write_errors}"
        finally:
            store.close()


class TestBackgroundCleanupThread:
    def test_background_thread_starts_and_is_daemon(self, db_path):
        store = SessionStore(db_path, ttl_seconds=86400, cleanup_interval_seconds=3600)
        try:
            assert store._cleanup_thread.is_alive()
            assert store._cleanup_thread.daemon is True
        finally:
            store.close()
