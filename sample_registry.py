"""
Raven Malware Engine — Sample Registry  (Phase 5.2)
======================================================
A small, persistent, SQLite-backed registry of every sample that has
ever been analysed. Independent of `reports/*.json` — the registry
tracks *identity and provenance* (hashes, filename, size, when it was
first seen, source, optional family/platform/notes), not analysis
results. Analysis results (features, threat_intel, ...) always stay in
the report JSON; the registry only ever stores metadata.

Storage: `datasets/samples/sample_registry.db` by default (see
`dataset_manager.py` for the standard `datasets/` folder layout this
phase introduces). A single file, safe for the 10k-100k+ sample scale
this project targets, and trivially portable/inspectable with any
SQLite browser.
"""

from __future__ import annotations

import csv
import json
import re
import sqlite3
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, Iterator, List, Optional

_SHA256_RE = re.compile(r"^[a-fA-F0-9]{64}$")
_SHA1_RE = re.compile(r"^[a-fA-F0-9]{40}$")
_MD5_RE = re.compile(r"^[a-fA-F0-9]{32}$")


def is_valid_sha256(value: Optional[str]) -> bool:
    return bool(value) and bool(_SHA256_RE.match(value))


def is_valid_sha1(value: Optional[str]) -> bool:
    return bool(value) and bool(_SHA1_RE.match(value))


def is_valid_md5(value: Optional[str]) -> bool:
    return bool(value) and bool(_MD5_RE.match(value))


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


@dataclass
class SampleRecord:
    sha256: str
    sha1: Optional[str] = None
    md5: Optional[str] = None
    original_filename: Optional[str] = None
    file_size: Optional[int] = None
    first_seen: Optional[str] = None
    added_date: Optional[str] = None
    updated_date: Optional[str] = None
    source: Optional[str] = None
    family: Optional[str] = None
    platform: Optional[str] = None
    notes: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


class SampleRegistry:
    """
    Persistent registry of analysed samples, keyed by SHA256.

    `register()` is an upsert: a first-time sample is inserted with
    `first_seen` set to now; re-registering an already-known sample
    updates only the fields explicitly provided and always preserves
    the original `first_seen` timestamp. `update_metadata()` supports
    partial metadata edits (e.g. tagging a `family` later) without
    touching anything else and without requiring a dataset rebuild.
    """

    def __init__(self, db_path: str) -> None:
        self.db_path = db_path
        self._conn = sqlite3.connect(db_path)
        self._conn.row_factory = sqlite3.Row
        self._init_schema()

    def _init_schema(self) -> None:
        self._conn.execute(
            """
            CREATE TABLE IF NOT EXISTS samples (
                sha256              TEXT PRIMARY KEY,
                sha1                TEXT,
                md5                 TEXT,
                original_filename   TEXT,
                file_size           INTEGER,
                first_seen          TEXT NOT NULL,
                added_date          TEXT NOT NULL,
                updated_date        TEXT,
                source              TEXT,
                family              TEXT,
                platform            TEXT,
                notes               TEXT
            )
            """
        )
        self._conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_samples_family ON samples(family)"
        )
        self._conn.commit()

    def close(self) -> None:
        self._conn.close()

    def __enter__(self) -> "SampleRegistry":
        return self

    def __exit__(self, *exc: Any) -> None:
        self.close()

    # ── Writes ───────────────────────────────────────────────────────────────

    def register(
        self,
        sha256: str,
        sha1: Optional[str] = None,
        md5: Optional[str] = None,
        original_filename: Optional[str] = None,
        file_size: Optional[int] = None,
        source: Optional[str] = None,
        family: Optional[str] = None,
        platform: Optional[str] = None,
        notes: Optional[str] = None,
    ) -> SampleRecord:
        """Insert a new sample, or update an existing one, preserving first_seen."""
        if not is_valid_sha256(sha256):
            raise ValueError(f"register() requires a valid sha256, got: {sha256!r}")

        now = _now_iso()
        existing = self.get(sha256)

        if existing is None:
            record = SampleRecord(
                sha256=sha256, sha1=sha1, md5=md5,
                original_filename=original_filename, file_size=file_size,
                first_seen=now, added_date=now, updated_date=now,
                source=source, family=family, platform=platform, notes=notes,
            )
            self._conn.execute(
                """
                INSERT INTO samples
                    (sha256, sha1, md5, original_filename, file_size,
                     first_seen, added_date, updated_date, source, family,
                     platform, notes)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    record.sha256, record.sha1, record.md5, record.original_filename,
                    record.file_size, record.first_seen, record.added_date,
                    record.updated_date, record.source, record.family,
                    record.platform, record.notes,
                ),
            )
            self._conn.commit()
            return record

        # Upsert: only overwrite fields that were actually supplied.
        updates = {
            "sha1": sha1, "md5": md5, "original_filename": original_filename,
            "file_size": file_size, "source": source, "family": family,
            "platform": platform, "notes": notes,
        }
        updates = {k: v for k, v in updates.items() if v is not None}
        if updates:
            self.update_metadata(sha256, **updates)
            return self.get(sha256)  # type: ignore[return-value]
        return existing

    def update_metadata(self, sha256: str, **fields: Any) -> None:
        """
        Partial metadata update — e.g. `update_metadata(sha, family="LokiBot")`
        — without touching any other field and without any dataset rebuild.
        """
        allowed = {
            "sha1", "md5", "original_filename", "file_size", "source",
            "family", "platform", "notes",
        }
        unknown = set(fields) - allowed
        if unknown:
            raise ValueError(f"Unknown sample field(s): {sorted(unknown)}")
        if not fields:
            return
        if self.get(sha256) is None:
            raise KeyError(f"No such sample in registry: {sha256}")

        set_clause = ", ".join(f"{k} = ?" for k in fields)
        params = list(fields.values()) + [_now_iso(), sha256]
        self._conn.execute(
            f"UPDATE samples SET {set_clause}, updated_date = ? WHERE sha256 = ?",
            params,
        )
        self._conn.commit()

    def delete(self, sha256: str) -> bool:
        cur = self._conn.execute("DELETE FROM samples WHERE sha256 = ?", (sha256,))
        self._conn.commit()
        return cur.rowcount > 0

    # ── Reads ────────────────────────────────────────────────────────────────

    def get(self, sha256: str) -> Optional[SampleRecord]:
        row = self._conn.execute(
            "SELECT * FROM samples WHERE sha256 = ?", (sha256,)
        ).fetchone()
        return self._row_to_record(row) if row else None

    def __contains__(self, sha256: str) -> bool:
        return self.get(sha256) is not None

    def count(self) -> int:
        return self._conn.execute("SELECT COUNT(*) FROM samples").fetchone()[0]

    def iter_all(self) -> Iterator[SampleRecord]:
        """Streaming, cursor-based iteration — safe for 100k+ samples."""
        cur = self._conn.execute("SELECT * FROM samples ORDER BY sha256")
        for row in cur:
            yield self._row_to_record(row)

    def families(self) -> Dict[str, int]:
        cur = self._conn.execute(
            "SELECT family, COUNT(*) FROM samples "
            "WHERE family IS NOT NULL AND family != '' GROUP BY family"
        )
        return dict(cur.fetchall())

    def export_json(self, path: str) -> int:
        records = [r.to_dict() for r in self.iter_all()]
        with open(path, "w", encoding="utf-8") as fh:
            json.dump(records, fh, indent=2, ensure_ascii=False)
        return len(records)

    @staticmethod
    def _row_to_record(row: sqlite3.Row) -> SampleRecord:
        return SampleRecord(**{k: row[k] for k in row.keys()})
