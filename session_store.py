"""
Raven Malware Engine — Persistent Session Store
===================================================
Production hardening phase 1.

Replaces the previous in-memory `_sessions: dict[str, dict]` registry in
api_server.py with a SQLite-backed implementation.

Why this exists
----------------
The original in-memory registry lost every active session on process
restart (including the Waitress worker reloading after a crash, deployment
update, or planned restart). A session being lost meant /quarantine and
/remove-threat would return 404 for a file the dashboard still believed was
analyzable — pure data loss with no recovery path. For a tool whose whole
job is letting a SOC analyst decide what to do with a suspicious file
after analysis, losing that decision-context across a restart is a real
operational problem.

Design
-------
* SQLite, single file (`sessions.db` by default, configurable via
  RavenConfig.session_db_path) — no external service dependency, trivial
  to back up, works identically on Windows and Linux.
* WAL (Write-Ahead Logging) journal mode — allows concurrent readers
  while a writer is active, which matters because Waitress serves
  requests from multiple threads simultaneously.
* `threading.Lock` around all write operations as defense-in-depth on top
  of SQLite's own locking — guarantees no two threads interleave a
  check-then-act session mutation.
* Each thread gets its own SQLite connection (SQLite connections are not
  safe to share across threads by default); connections are created
  lazily per-thread via `threading.local()`.
* A background cleanup thread purges expired sessions periodically rather
  than only at upload time, so closed-but-never-touched sessions don't
  accumulate indefinitely between uploads.

Public API (drop-in replacement surface for the old dict usage)
------------------------------------------------------------------
    store = SessionStore(db_path, ttl_seconds)
    store.create(session_id, original_name, safe_name, upload_path)
    store.get(session_id) -> dict | None
    store.set_last(session_id)
    store.get_last() -> str | None
    store.cleanup_expired() -> int   (returns number of rows purged)
    store.close()
"""

from __future__ import annotations

import logging
import sqlite3
import threading
import time
from typing import Optional

logger = logging.getLogger(__name__)


_SCHEMA = """
CREATE TABLE IF NOT EXISTS sessions (
    session_id     TEXT PRIMARY KEY,
    original_name  TEXT NOT NULL,
    safe_name      TEXT NOT NULL,
    upload_path    TEXT NOT NULL,
    created_at     REAL NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_sessions_created_at ON sessions (created_at);

CREATE TABLE IF NOT EXISTS engine_state (
    key   TEXT PRIMARY KEY,
    value TEXT
);
"""

_LAST_SESSION_KEY = "last_session_id"


class SessionStore:
    """
    Thread-safe, restart-safe, SQLite-backed session registry.

    One instance is created at application startup and shared across all
    request-handling threads (api_server.py holds the single instance at
    module scope, exactly like the dict it replaces).
    """

    def __init__(
        self,
        db_path: str,
        ttl_seconds: int = 86400,
        cleanup_interval_seconds: int = 3600,
    ) -> None:
        self.db_path     = db_path
        self.ttl_seconds = ttl_seconds
        self._lock       = threading.Lock()
        self._local      = threading.local()   # per-thread connections

        # Initialise schema using a throwaway connection (not stored in
        # _local since __init__ may run on a different thread than later
        # request handlers).
        with self._lock:
            conn = self._connect()
            conn.executescript(_SCHEMA)
            conn.commit()

        self._cleanup_interval = cleanup_interval_seconds
        self._stop_event       = threading.Event()
        self._cleanup_thread   = threading.Thread(
            target=self._cleanup_loop,
            name="raven-session-cleanup",
            daemon=True,
        )
        self._cleanup_thread.start()

        logger.info(
            "SessionStore initialised — db=%s ttl=%ds cleanup_interval=%ds",
            db_path, ttl_seconds, cleanup_interval_seconds,
        )

    # ── Connection management ────────────────────────────────────────────────

    def _connect(self) -> sqlite3.Connection:
        """
        Return this thread's SQLite connection, creating it on first use.

        SQLite connections must not be shared across threads (by default,
        sqlite3 raises ProgrammingError if you try). threading.local()
        gives each request-handling thread its own connection transparently.
        """
        conn = getattr(self._local, "conn", None)
        if conn is None:
            conn = sqlite3.connect(self.db_path, timeout=30.0)
            conn.row_factory = sqlite3.Row
            # WAL allows concurrent readers during a write — important
            # under Waitress's multi-threaded request handling.
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute("PRAGMA synchronous=NORMAL")
            conn.execute("PRAGMA busy_timeout=30000")
            self._local.conn = conn
        return conn

    # ── Public API ────────────────────────────────────────────────────────────

    def create(
        self,
        session_id: str,
        original_name: str,
        safe_name: str,
        upload_path: str,
    ) -> None:
        """Register a new session and mark it as the most recent one."""
        now = time.time()
        with self._lock:
            conn = self._connect()
            conn.execute(
                """
                INSERT INTO sessions (session_id, original_name, safe_name, upload_path, created_at)
                VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(session_id) DO UPDATE SET
                    original_name = excluded.original_name,
                    safe_name     = excluded.safe_name,
                    upload_path   = excluded.upload_path,
                    created_at    = excluded.created_at
                """,
                (session_id, original_name, safe_name, upload_path, now),
            )
            conn.execute(
                """
                INSERT INTO engine_state (key, value) VALUES (?, ?)
                ON CONFLICT(key) DO UPDATE SET value = excluded.value
                """,
                (_LAST_SESSION_KEY, session_id),
            )
            conn.commit()

    def get(self, session_id: str) -> Optional[dict]:
        """Return the session record dict, or None if not found."""
        conn = self._connect()
        row = conn.execute(
            "SELECT original_name, safe_name, upload_path, created_at "
            "FROM sessions WHERE session_id = ?",
            (session_id,),
        ).fetchone()
        if row is None:
            return None
        return {
            "original_name": row["original_name"],
            "safe_name":      row["safe_name"],
            "upload_path":    row["upload_path"],
            "created_at":     row["created_at"],
        }

    def exists(self, session_id: str) -> bool:
        return self.get(session_id) is not None

    def get_last(self) -> Optional[str]:
        """Return the most recently created session_id, or None."""
        conn = self._connect()
        row = conn.execute(
            "SELECT value FROM engine_state WHERE key = ?",
            (_LAST_SESSION_KEY,),
        ).fetchone()
        return row["value"] if row else None

    def delete(self, session_id: str) -> None:
        with self._lock:
            conn = self._connect()
            conn.execute("DELETE FROM sessions WHERE session_id = ?", (session_id,))
            conn.commit()

    def cleanup_expired(self) -> int:
        """
        Purge sessions older than ttl_seconds. Returns the number of rows
        removed. Safe to call at any time, from any thread.
        """
        cutoff = time.time() - self.ttl_seconds
        with self._lock:
            conn = self._connect()
            cur = conn.execute(
                "DELETE FROM sessions WHERE created_at < ?", (cutoff,)
            )
            conn.commit()
            removed = cur.rowcount or 0
        if removed:
            logger.info("Session cleanup: purged %d expired session(s)", removed)
        return removed

    def count(self) -> int:
        conn = self._connect()
        row = conn.execute("SELECT COUNT(*) AS n FROM sessions").fetchone()
        return row["n"] if row else 0

    # ── Background cleanup ────────────────────────────────────────────────────

    def _cleanup_loop(self) -> None:
        """
        Background thread: periodically purge expired sessions so they
        don't only get cleaned up when a new upload happens to trigger it.
        Uses its own connection (threading.local handles this automatically
        since this runs on a dedicated thread).
        """
        while not self._stop_event.wait(self._cleanup_interval):
            try:
                self.cleanup_expired()
            except Exception as exc:        # noqa: BLE001
                logger.warning("Background session cleanup failed: %s", exc, exc_info=True)

    def close(self) -> None:
        """Stop the background cleanup thread and close this thread's connection."""
        self._stop_event.set()
        conn = getattr(self._local, "conn", None)
        if conn is not None:
            conn.close()
            self._local.conn = None
