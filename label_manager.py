"""
Raven Malware Engine — Label Manager  (Phase 5.2)
====================================================
Professional ground-truth label management, independent of anything
the Rule Engine (`threat_scorer.py` / `trust_manager.py`) produces.

Design rule (non-negotiable, see Phase 5.2 spec): `threat_score`,
`classification`, and `confidence` from `threat_intel` are Rule Engine
*opinions*, not ground truth, and this module never reads or accepts
them as a label source. Every label stored here comes from an external
source: a human analyst, a threat-intel feed, or a verified corpus —
supplied via `set_label()` or one of the `import_*()` bulk loaders.

Labels
------
  SAFE        -> binary 0
  MALWARE     -> binary 1
  SUSPICIOUS  -> binary None (not resolved to Safe/Malware)
  UNKNOWN     -> binary None

`family` (e.g. "AgentTesla", "RedLine") is always optional and never
required for a label to be valid.

Conflict policy
----------------
Labels are matched **only** by SHA256 — never by filename. If an
import would change an *existing, different* label for a SHA256 that
already has one, the row is never silently overwritten: it is recorded
as a conflict in the `ImportResult` and the existing label is kept.
Use `set_label(..., overwrite=True)` (or `import_*(overwrite=True)`) to
explicitly allow overwriting.
"""

from __future__ import annotations

import csv
import json
import sqlite3
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, Iterator, List, Optional

from sample_registry import is_valid_sha256


class Label(str, Enum):
    SAFE = "SAFE"
    MALWARE = "MALWARE"
    SUSPICIOUS = "SUSPICIOUS"
    UNKNOWN = "UNKNOWN"

    @classmethod
    def parse(cls, raw: Any) -> Optional["Label"]:
        """Best-effort parse of common representations into a canonical Label."""
        if raw is None:
            return None
        if isinstance(raw, Label):
            return raw
        text = str(raw).strip().upper()
        if text in {"SAFE", "BENIGN", "CLEAN", "0"}:
            return cls.SAFE
        if text in {"MALWARE", "MALICIOUS", "BAD", "1"}:
            return cls.MALWARE
        if text in {"SUSPICIOUS", "GREY", "GRAY"}:
            return cls.SUSPICIOUS
        if text in {"UNKNOWN", "UNLABELED", "UNLABELLED", ""}:
            return cls.UNKNOWN
        return None

    def to_binary(self) -> Optional[int]:
        """SAFE -> 0, MALWARE -> 1, everything else -> None (excluded from binary ML label)."""
        if self is Label.SAFE:
            return 0
        if self is Label.MALWARE:
            return 1
        return None


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


@dataclass
class LabelRecord:
    sha256: str
    label: str            # Label.value
    family: Optional[str] = None
    source: Optional[str] = None
    imported_at: Optional[str] = None
    updated_at: Optional[str] = None


@dataclass
class Conflict:
    sha256: str
    existing_label: str
    incoming_label: str
    row_number: Optional[int] = None


@dataclass
class ImportResult:
    added: int = 0
    updated: int = 0
    unchanged: int = 0
    conflicts: List[Conflict] = field(default_factory=list)
    invalid_rows: List[Dict[str, Any]] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "added": self.added,
            "updated": self.updated,
            "unchanged": self.unchanged,
            "conflict_count": len(self.conflicts),
            "conflicts": [c.__dict__ for c in self.conflicts],
            "invalid_row_count": len(self.invalid_rows),
            "invalid_rows": self.invalid_rows[:100],
        }


class LabelManager:
    """
    Persistent, SQLite-backed ground-truth label store keyed by SHA256.
    """

    def __init__(self, db_path: str) -> None:
        self.db_path = db_path
        self._conn = sqlite3.connect(db_path)
        self._conn.row_factory = sqlite3.Row
        self._init_schema()

    def _init_schema(self) -> None:
        self._conn.execute(
            """
            CREATE TABLE IF NOT EXISTS labels (
                sha256       TEXT PRIMARY KEY,
                label        TEXT NOT NULL,
                family       TEXT,
                source       TEXT,
                imported_at  TEXT NOT NULL,
                updated_at   TEXT
            )
            """
        )
        self._conn.commit()

    def close(self) -> None:
        self._conn.close()

    def __enter__(self) -> "LabelManager":
        return self

    def __exit__(self, *exc: Any) -> None:
        self.close()

    # ── Single-record write ─────────────────────────────────────────────────

    def set_label(
        self,
        sha256: str,
        label: Any,
        family: Optional[str] = None,
        source: str = "manual",
        overwrite: bool = False,
    ) -> Optional[Conflict]:
        """
        Set (or update) the ground-truth label for a sample.

        Returns a `Conflict` (and makes no change) if a *different*
        label already exists for this SHA256 and `overwrite=False`.
        Returns `None` on success (insert, no-op, or explicit overwrite).
        """
        parsed = Label.parse(label)
        if parsed is None:
            raise ValueError(f"Unrecognized label value: {label!r}")
        if not is_valid_sha256(sha256):
            raise ValueError(f"set_label() requires a valid sha256, got: {sha256!r}")

        existing = self.get(sha256)
        now = _now_iso()

        if existing is None:
            self._conn.execute(
                "INSERT INTO labels (sha256, label, family, source, imported_at, updated_at) "
                "VALUES (?, ?, ?, ?, ?, ?)",
                (sha256, parsed.value, family, source, now, now),
            )
            self._conn.commit()
            return None

        if existing.label == parsed.value:
            if family and family != existing.family:
                self._conn.execute(
                    "UPDATE labels SET family = ?, updated_at = ? WHERE sha256 = ?",
                    (family, now, sha256),
                )
                self._conn.commit()
            return None

        if not overwrite:
            return Conflict(
                sha256=sha256, existing_label=existing.label, incoming_label=parsed.value,
            )

        self._conn.execute(
            "UPDATE labels SET label = ?, family = COALESCE(?, family), "
            "source = ?, updated_at = ? WHERE sha256 = ?",
            (parsed.value, family, source, now, sha256),
        )
        self._conn.commit()
        return None

    # ── Bulk import ──────────────────────────────────────────────────────────

    def import_csv(self, path: str, overwrite: bool = False, source: Optional[str] = None) -> ImportResult:
        with open(path, "r", encoding="utf-8-sig", newline="") as fh:
            rows = list(csv.DictReader(fh))
        return self._import_rows(rows, overwrite, source or f"csv:{path}")

    def import_json(self, path: str, overwrite: bool = False, source: Optional[str] = None) -> ImportResult:
        with open(path, "r", encoding="utf-8") as fh:
            data = json.load(fh)
        if isinstance(data, dict):
            data = data.get("labels", data.get("samples", []))
        if not isinstance(data, list):
            raise ValueError("labels JSON must be a list of records (or {'labels': [...]})")
        return self._import_rows(data, overwrite, source or f"json:{path}")

    def import_excel(self, path: str, overwrite: bool = False, source: Optional[str] = None) -> ImportResult:
        try:
            import pandas as pd
        except ImportError as exc:
            raise ImportError(
                "import_excel() requires pandas + openpyxl (`pip install pandas openpyxl`)"
            ) from exc
        frame = pd.read_excel(path)
        rows = frame.to_dict(orient="records")
        return self._import_rows(rows, overwrite, source or f"excel:{path}")

    def _import_rows(
        self, rows: List[Dict[str, Any]], overwrite: bool, source: str
    ) -> ImportResult:
        result = ImportResult()
        for i, row in enumerate(rows, start=1):
            norm = {str(k).strip().lower(): v for k, v in row.items()}
            sha256 = str(norm.get("sha256") or "").strip().lower()
            raw_label = norm.get("label")
            family = norm.get("family")
            family = str(family).strip() if family not in (None, "", "nan") else None

            if not is_valid_sha256(sha256):
                result.invalid_rows.append({"row": i, "reason": "missing/invalid sha256", "data": row})
                continue

            parsed = Label.parse(raw_label)
            if parsed is None:
                result.invalid_rows.append(
                    {"row": i, "reason": f"unrecognized label {raw_label!r}", "data": row}
                )
                continue

            existing = self.get(sha256)
            conflict = self.set_label(
                sha256, parsed, family=family, source=source, overwrite=overwrite,
            )
            if conflict is not None:
                conflict.row_number = i
                result.conflicts.append(conflict)
            elif existing is None:
                result.added += 1
            elif existing.label != parsed.value or (family and family != existing.family):
                result.updated += 1
            else:
                result.unchanged += 1
        return result

    # ── Reads ────────────────────────────────────────────────────────────────

    def get(self, sha256: str) -> Optional[LabelRecord]:
        row = self._conn.execute(
            "SELECT * FROM labels WHERE sha256 = ?", (sha256,)
        ).fetchone()
        return LabelRecord(**{k: row[k] for k in row.keys()}) if row else None

    def count(self) -> int:
        return self._conn.execute("SELECT COUNT(*) FROM labels").fetchone()[0]

    def iter_all(self) -> Iterator[LabelRecord]:
        cur = self._conn.execute("SELECT * FROM labels ORDER BY sha256")
        for row in cur:
            yield LabelRecord(**{k: row[k] for k in row.keys()})

    def label_counts(self) -> Dict[str, int]:
        cur = self._conn.execute("SELECT label, COUNT(*) FROM labels GROUP BY label")
        return dict(cur.fetchall())
