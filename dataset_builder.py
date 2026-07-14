"""
Raven Malware Engine — Dataset Builder  (Phase 5.1)
=====================================================
Transforms a directory of pipeline analysis reports (`reports/*.json`,
the exact JSON produced by `MalwareAnalysisPipeline.run()` / saved by
`pipeline.py`'s `_save_result()`) into a single, clean, ML-ready tabular
dataset.

    reports/*.json  ->  dataset_builder.py  ->  dataset/malware_dataset.csv
                                             ->  dataset/malware_dataset.parquet (optional)
                                             ->  dataset/dataset_statistics.json
                                             ->  dataset/dataset_quality_report.json

This module is purely additive. It does not import, modify, or depend on
`pipeline.py`, `output_formatter.py`, or `api_server.py` being changed in
any way — it only *reads* the JSON they already produce. The optional
`feature_engineering` import (used only to sanity-check Phase 4 feature
coverage for the quality report) is wrapped in a try/except so this
module still works standalone against reports from any source.

Design
------
Two-pass, bounded-memory streaming pipeline so it scales from 10 to
100,000+ reports without holding the full dataset in RAM:

  Pass 1 (`_scan`)
      Read each report once, flatten it into a single-level dict of
      scalar values, and append it as one JSON line to a temporary
      NDJSON spool file. While doing so, incrementally accumulate every
      running statistic (sums/counts for the stats report, duplicate
      SHA-256 tracking, corrupted/invalid file tracking, the running
      union of column names) — all O(1) per row, not O(rows) in memory.

  Column ordering
      Decided once, after Pass 1, from the discovered column union:
      identifier/label columns first, then well-known aliased columns,
      then the Phase 4 `features_*` columns (sorted), then anything
      else (sorted). Deterministic and stable across runs.

  Pass 2 (`_write_csv`)
      Stream the NDJSON spool file line by line and write the final CSV
      with `csv.DictWriter`, normalizing booleans/None/NaN and filling
      any column missing from a given row with the empty-string missing
      marker. Per-column missing counts are accumulated here.

  Pass 3 (optional, `_write_parquet`)
      If `pandas` + a parquet engine (`pyarrow`/`fastparquet`) are
      installed, stream the same NDJSON spool in fixed-size batches and
      append each batch to the Parquet file. If no parquet engine is
      available this step is skipped with a warning — it never fails
      the build (parquet output is explicitly optional per spec).

Flattening rules
-----------------
  * dict            -> recurse, joining keys with "_"
  * list / tuple     -> replaced with "<key>_count" = len(list)
                        (raw list contents are never emitted as columns;
                        this is what keeps the schema stable across
                        reports whose lists vary in length)
  * bool             -> normalized to 0 / 1
  * None / NaN       -> normalized to the empty-string missing marker
  * everything else  -> passed through unchanged
"""

from __future__ import annotations

import argparse
import csv
import json
import logging
import math
import os
import statistics
import sys
import tempfile
from dataclasses import dataclass, field
from typing import Any, Dict, Iterable, Iterator, List, Optional, Set, Tuple

logger = logging.getLogger(__name__)

# Optional: only used to cross-check Phase 4 feature coverage for the
# quality report. Never required for dataset_builder.py to function.
try:
    from feature_engineering import extract_features as _extract_features_ref
    _REFERENCE_FEATURE_KEYS: Optional[Set[str]] = set(_extract_features_ref({}).keys())
except Exception:  # pragma: no cover - exercised when module truly absent
    _REFERENCE_FEATURE_KEYS = None

MISSING = ""            # canonical "missing value" marker written to CSV
_BATCH_SIZE = 5000       # rows per Parquet write batch
_MAX_LOGGED_SKIPS = 50   # cap how many bad-file names go into the quality report

_PRIORITY_COLUMNS = [
    "sha256", "label", "file_name", "file_size", "entropy", "is_pe",
    "imports_count", "sections_count", "yara_matches_count",
    "threat_score", "threat_classification", "threat_risk_level",
    "threat_confidence",
]

# Old key -> friendly, spec-aligned column name. Applied after generic
# flattening; anything not in this map keeps its auto-generated name.
_ALIAS_MAP = {
    "file_info_hashes_sha256":       "sha256",
    "file_info_name":                "file_name",
    "file_info_size":                "file_size",
    "file_info_entropy":             "entropy",
    "file_info_is_pe":               "is_pe",
    "pe_analysis_imports_count":     "imports_count",
    "pe_analysis_sections_count":    "sections_count",
    "static_analysis_yara_matches_count": "yara_matches_count",
    "threat_intel_score":            "threat_score",
    "threat_intel_classification":   "threat_classification",
    "threat_intel_risk_level":       "threat_risk_level",
    "threat_intel_confidence":       "threat_confidence",
}

_REQUIRED_TOP_LEVEL_KEYS = ("file_info", "static_analysis", "pe_analysis", "threat_intel")


# ─────────────────────────────────────────────────────────────────────────────
# FLATTENING
# ─────────────────────────────────────────────────────────────────────────────

def flatten_json(obj: Any, parent_key: str = "", sep: str = "_") -> Dict[str, Any]:
    """
    Recursively flatten an arbitrary JSON-compatible object into a single
    level dict of scalar values.

    * Nested dicts are merged in with `sep`-joined key paths.
    * Lists/tuples (of anything — scalars, dicts, other lists) are
      collapsed to a single `<key>_count` integer column. This is what
      guarantees a stable schema: two reports with 3 vs. 300 imports
      still produce the exact same column, just a different value.
    """
    flat: Dict[str, Any] = {}
    if isinstance(obj, dict):
        for key, value in obj.items():
            new_key = f"{parent_key}{sep}{key}" if parent_key else str(key)
            flat.update(flatten_json(value, new_key, sep))
    elif isinstance(obj, (list, tuple)):
        flat[f"{parent_key}{sep}count" if parent_key else "count"] = len(obj)
    else:
        flat[parent_key] = obj
    return flat


def normalize_value(value: Any) -> Any:
    """Booleans -> 0/1, None/NaN -> MISSING marker, everything else passthrough."""
    if isinstance(value, bool):
        return int(value)
    if value is None:
        return MISSING
    if isinstance(value, float) and math.isnan(value):
        return MISSING
    return value


def apply_aliases(flat: Dict[str, Any]) -> Dict[str, Any]:
    """Rename well-known flattened keys to friendly, spec-aligned names."""
    renamed: Dict[str, Any] = {}
    for key, value in flat.items():
        renamed[_ALIAS_MAP.get(key, key)] = value
    return renamed


# ─────────────────────────────────────────────────────────────────────────────
# DATA STRUCTURES
# ─────────────────────────────────────────────────────────────────────────────

@dataclass
class SkippedFile:
    path: str
    reason: str


@dataclass
class BuildStats:
    """Accumulates every running statistic in O(1) memory per row."""
    total_samples: int = 0
    benign_count: int = 0
    malware_count: int = 0
    unlabeled_count: int = 0

    entropy_sum: float = 0.0
    entropy_n: int = 0
    imports_sum: float = 0.0
    imports_n: int = 0
    yara_sum: float = 0.0
    yara_n: int = 0
    file_size_sum: float = 0.0
    file_size_n: int = 0

    sha_counts: Dict[str, int] = field(default_factory=dict)
    corrupted: List[SkippedFile] = field(default_factory=list)
    invalid_schema: List[SkippedFile] = field(default_factory=list)
    missing_labels: List[str] = field(default_factory=list)
    feature_coverage_issues: List[str] = field(default_factory=list)

    columns_seen: List[str] = field(default_factory=list)   # first-seen order
    _columns_set: Set[str] = field(default_factory=set)

    def observe_columns(self, row: Dict[str, Any]) -> None:
        for col in row:
            if col not in self._columns_set:
                self._columns_set.add(col)
                self.columns_seen.append(col)

    def observe_row(self, row: Dict[str, Any]) -> None:
        self.total_samples += 1

        label = row.get("label", MISSING)
        if label == 1:
            self.malware_count += 1
        elif label == 0:
            self.benign_count += 1
        else:
            self.unlabeled_count += 1
            sha = row.get("sha256", "<unknown>")
            if len(self.missing_labels) < _MAX_LOGGED_SKIPS:
                self.missing_labels.append(sha)

        entropy = row.get("entropy")
        if isinstance(entropy, (int, float)) and not _is_missing(entropy):
            self.entropy_sum += float(entropy)
            self.entropy_n += 1

        imports = row.get("imports_count")
        if isinstance(imports, (int, float)) and not _is_missing(imports):
            self.imports_sum += float(imports)
            self.imports_n += 1

        yara = row.get("yara_matches_count")
        if isinstance(yara, (int, float)) and not _is_missing(yara):
            self.yara_sum += float(yara)
            self.yara_n += 1

        fsize = row.get("file_size")
        if isinstance(fsize, (int, float)) and not _is_missing(fsize):
            self.file_size_sum += float(fsize)
            self.file_size_n += 1

        sha = row.get("sha256")
        if sha and not _is_missing(sha):
            self.sha_counts[sha] = self.sha_counts.get(sha, 0) + 1


def _is_missing(value: Any) -> bool:
    return value == MISSING or value is None


# ─────────────────────────────────────────────────────────────────────────────
# LABEL STORE
# ─────────────────────────────────────────────────────────────────────────────

class LabelStore:
    """
    Resolves a 0/1 label for a report.

    Priority:
      1. A `label` field already present at the top level of the report
         JSON (used verbatim if it's 0/1 or a recognizable string).
      2. An external `labels.csv` (columns: sha256,label) supplied via
         `--labels`.
      3. Unresolved -> MISSING (tracked in the quality report, not
         silently dropped).
    """

    _TRUTHY = {"1", "malware", "malicious", "true", "yes"}
    _FALSY = {"0", "benign", "clean", "false", "no"}

    def __init__(self, labels_csv: Optional[str] = None) -> None:
        self._by_sha: Dict[str, int] = {}
        if labels_csv:
            self._load(labels_csv)

    def _load(self, path: str) -> None:
        if not os.path.isfile(path):
            logger.warning("labels file not found: %s", path)
            return
        with open(path, "r", encoding="utf-8", newline="") as fh:
            reader = csv.DictReader(fh)
            if not reader.fieldnames or "sha256" not in reader.fieldnames:
                logger.warning("labels file missing 'sha256' column: %s", path)
                return
            for row in reader:
                sha = (row.get("sha256") or "").strip().lower()
                label = self.coerce(row.get("label"))
                if sha and label is not None:
                    self._by_sha[sha] = label
        logger.info("Loaded %d labels from %s", len(self._by_sha), path)

    @classmethod
    def coerce(cls, raw: Any) -> Optional[int]:
        if raw is None:
            return None
        text = str(raw).strip().lower()
        if text in cls._TRUTHY:
            return 1
        if text in cls._FALSY:
            return 0
        try:
            val = int(float(text))
            return 1 if val >= 1 else 0
        except (TypeError, ValueError):
            return None

    def resolve(self, sha256: Optional[str], inline_label: Any) -> Any:
        coerced_inline = self.coerce(inline_label)
        if coerced_inline is not None:
            return coerced_inline
        if sha256:
            found = self._by_sha.get(str(sha256).strip().lower())
            if found is not None:
                return found
        return MISSING


# ─────────────────────────────────────────────────────────────────────────────
# DATASET BUILDER
# ─────────────────────────────────────────────────────────────────────────────

class DatasetBuilder:
    """
    Builds `dataset/malware_dataset.csv` (+ optional `.parquet`),
    `dataset_statistics.json`, and `dataset_quality_report.json` from a
    directory of pipeline JSON reports.
    """

    def __init__(
        self,
        reports_dir: str,
        labels_csv: Optional[str] = None,
        output_dir: str = "dataset",
        write_parquet: bool = True,
    ) -> None:
        self.reports_dir = reports_dir
        self.output_dir = output_dir
        self.write_parquet = write_parquet
        self.labels = LabelStore(labels_csv)
        self.stats = BuildStats()

    # ── Public API ───────────────────────────────────────────────────────────

    def build(self) -> Dict[str, Any]:
        """Run the full 2-3 pass build and return a summary dict."""
        os.makedirs(self.output_dir, exist_ok=True)
        csv_path = os.path.join(self.output_dir, "malware_dataset.csv")
        parquet_path = os.path.join(self.output_dir, "malware_dataset.parquet")
        stats_path = os.path.join(self.output_dir, "dataset_statistics.json")
        quality_path = os.path.join(self.output_dir, "dataset_quality_report.json")

        with tempfile.NamedTemporaryFile(
            mode="w", suffix=".ndjson", delete=False, encoding="utf-8",
            dir=self.output_dir, prefix=".spool_",
        ) as spool:
            spool_path = spool.name
            self._scan(spool)

        try:
            columns = self._determine_column_order()
            missing_counts = self._write_csv(spool_path, csv_path, columns)

            parquet_written = False
            if self.write_parquet:
                parquet_written = self._write_parquet(spool_path, parquet_path, columns)
        finally:
            try:
                os.remove(spool_path)
            except OSError:
                pass

        quality_report = self._build_quality_report(columns, missing_counts)
        with open(quality_path, "w", encoding="utf-8") as fh:
            json.dump(quality_report, fh, indent=2, ensure_ascii=False)

        stats_report = self._build_statistics(columns, csv_path)
        with open(stats_path, "w", encoding="utf-8") as fh:
            json.dump(stats_report, fh, indent=2, ensure_ascii=False)

        return {
            "rows": self.stats.total_samples,
            "columns": len(columns),
            "csv_path": csv_path,
            "parquet_path": parquet_path if parquet_written else None,
            "statistics_path": stats_path,
            "quality_report_path": quality_path,
            "corrupted_files": len(self.stats.corrupted),
            "invalid_schema_files": len(self.stats.invalid_schema),
            "duplicate_samples": self._duplicate_count(),
            "missing_labels": self.stats.unlabeled_count,
        }

    # ── Pass 1: scan + flatten + spool ─────────────────────────────────────

    def _iter_report_paths(self) -> Iterator[str]:
        if not os.path.isdir(self.reports_dir):
            logger.warning("reports directory not found: %s", self.reports_dir)
            return
        for name in sorted(os.listdir(self.reports_dir)):
            if name.startswith(".") or not name.lower().endswith(".json"):
                continue
            yield os.path.join(self.reports_dir, name)

    def _scan(self, spool_fh) -> None:
        for path in self._iter_report_paths():
            row = self._process_one(path)
            if row is None:
                continue
            self.stats.observe_columns(row)
            self.stats.observe_row(row)
            spool_fh.write(json.dumps(row, ensure_ascii=False) + "\n")

    def _process_one(self, path: str) -> Optional[Dict[str, Any]]:
        try:
            with open(path, "r", encoding="utf-8") as fh:
                report = json.load(fh)
        except (OSError, json.JSONDecodeError) as exc:
            self._log_skip(self.stats.corrupted, path, f"unreadable/corrupted JSON: {exc}")
            return None

        if not isinstance(report, dict):
            self._log_skip(self.stats.corrupted, path, "report root is not a JSON object")
            return None

        missing_keys = [k for k in _REQUIRED_TOP_LEVEL_KEYS if k not in report]
        if missing_keys:
            self._log_skip(
                self.stats.invalid_schema, path,
                f"missing required section(s): {', '.join(missing_keys)}",
            )
            # still process it — a partial report is better than no data —
            # but it's recorded in the quality report as invalid schema.

        inline_label = report.get("label")
        flat = flatten_json(report)
        flat = apply_aliases(flat)
        flat = {k: normalize_value(v) for k, v in flat.items()}
        flat.pop("label", None)  # re-added below via LabelStore, always normalized

        sha256 = flat.get("sha256") or self._sha_from_filename(path)
        flat["sha256"] = sha256 or MISSING
        flat["label"] = self.labels.resolve(sha256, inline_label)

        if _REFERENCE_FEATURE_KEYS is not None:
            present = {
                k[len("features_"):] for k in flat if k.startswith("features_")
            }
            missing_features = _REFERENCE_FEATURE_KEYS - present
            if missing_features and len(self.stats.feature_coverage_issues) < _MAX_LOGGED_SKIPS:
                self.stats.feature_coverage_issues.append(
                    f"{os.path.basename(path)}: missing {len(missing_features)} "
                    f"Phase-4 feature column(s) (report predates Phase 4?)"
                )

        return flat

    @staticmethod
    def _sha_from_filename(path: str) -> Optional[str]:
        stem = os.path.splitext(os.path.basename(path))[0]
        # Report filenames follow "<original_filename>.json" from
        # pipeline._save_result(); if the original name happens to be a
        # bare sha256 (common for malware corpora) reuse it, else None.
        candidate = stem.split(".")[0]
        if len(candidate) == 64 and all(c in "0123456789abcdefABCDEF" for c in candidate):
            return candidate.lower()
        return None

    def _log_skip(self, bucket: List[SkippedFile], path: str, reason: str) -> None:
        logger.warning("Skipping %s: %s", path, reason)
        if len(bucket) < _MAX_LOGGED_SKIPS:
            bucket.append(SkippedFile(path=path, reason=reason))

    # ── Column ordering ──────────────────────────────────────────────────────

    def _determine_column_order(self) -> List[str]:
        discovered = set(self.stats.columns_seen)
        ordered: List[str] = [c for c in _PRIORITY_COLUMNS if c in discovered]
        remaining = [c for c in self.stats.columns_seen if c not in ordered]

        feature_cols = sorted(c for c in remaining if c.startswith("features_"))
        other_cols = sorted(c for c in remaining if not c.startswith("features_"))

        return ordered + other_cols + feature_cols

    # ── Pass 2: write CSV ────────────────────────────────────────────────────

    def _write_csv(
        self, spool_path: str, csv_path: str, columns: List[str]
    ) -> Dict[str, int]:
        missing_counts: Dict[str, int] = {c: 0 for c in columns}
        with open(spool_path, "r", encoding="utf-8") as spool_fh, \
             open(csv_path, "w", encoding="utf-8", newline="") as out_fh:
            writer = csv.DictWriter(out_fh, fieldnames=columns, extrasaction="ignore")
            writer.writeheader()
            for line in spool_fh:
                line = line.strip()
                if not line:
                    continue
                row = json.loads(line)
                full_row = {}
                for col in columns:
                    val = row.get(col, MISSING)
                    if _is_missing(val):
                        missing_counts[col] += 1
                        val = MISSING
                    full_row[col] = val
                writer.writerow(full_row)
        return missing_counts

    # ── Pass 3 (optional): write Parquet ─────────────────────────────────────

    def _write_parquet(self, spool_path: str, parquet_path: str, columns: List[str]) -> bool:
        """
        Stream the NDJSON spool into Parquet in fixed-size batches.

        Prefers `pyarrow` directly (true incremental `ParquetWriter`,
        O(batch) memory regardless of dataset size). Falls back to a
        single-shot `pandas.to_parquet()` if only pandas + a parquet
        engine are present (loads the full dataset once — acceptable
        since this is the optional convenience output; CSV remains the
        streaming-safe primary artifact). Skips entirely, without
        failing the build, if no parquet engine is installed at all.
        """
        try:
            return self._write_parquet_pyarrow(spool_path, parquet_path, columns)
        except ImportError:
            pass
        except Exception as exc:
            logger.warning("pyarrow Parquet export failed (%s) — trying pandas fallback.", exc)

        try:
            return self._write_parquet_pandas_fallback(spool_path, parquet_path, columns)
        except ImportError:
            logger.warning(
                "No Parquet engine installed (pyarrow/fastparquet) — "
                "skipping optional Parquet output."
            )
            return False
        except Exception as exc:  # pragma: no cover - defensive
            logger.warning("Parquet export failed, continuing without it: %s", exc)
            return False

    def _write_parquet_pyarrow(
        self, spool_path: str, parquet_path: str, columns: List[str]
    ) -> bool:
        import pyarrow as pa
        import pyarrow.parquet as pq

        # Explicit schema inference pass (cheap, streaming, O(1) memory):
        # without this, pyarrow infers each batch's schema independently,
        # and a column that happens to be all-null in the first batch but
        # numeric later would break ParquetWriter's fixed-schema contract.
        schema, col_kind = self._infer_arrow_schema(spool_path, columns, pa)

        def _column_batch(rows: List[Dict[str, Any]]) -> Dict[str, List[Any]]:
            out: Dict[str, List[Any]] = {}
            for col in columns:
                values = []
                for r in rows:
                    v = r.get(col, None)
                    values.append(None if _is_missing(v) else v)
                out[col] = values
            return out

        def _to_table(rows: List[Dict[str, Any]]) -> "pa.Table":
            cols = _column_batch(rows)
            arrays = [
                pa.array(cols[col], type=schema.field(col).type) for col in columns
            ]
            return pa.Table.from_arrays(arrays, schema=schema)

        writer: Optional["pq.ParquetWriter"] = None
        batch: List[Dict[str, Any]] = []
        try:
            with open(spool_path, "r", encoding="utf-8") as spool_fh:
                for line in spool_fh:
                    line = line.strip()
                    if not line:
                        continue
                    batch.append(json.loads(line))
                    if len(batch) >= _BATCH_SIZE:
                        table = _to_table(batch)
                        if writer is None:
                            writer = pq.ParquetWriter(parquet_path, schema)
                        writer.write_table(table)
                        batch = []
                if batch:
                    table = _to_table(batch)
                    if writer is None:
                        writer = pq.ParquetWriter(parquet_path, schema)
                    writer.write_table(table)
        finally:
            if writer is not None:
                writer.close()

        if writer is None:
            pq.write_table(pa.Table.from_arrays(
                [pa.array([], type=schema.field(c).type) for c in columns], schema=schema
            ), parquet_path)
        return True

    @staticmethod
    def _infer_arrow_schema(
        spool_path: str, columns: List[str], pa_module: Any
    ) -> Tuple[Any, Dict[str, str]]:
        """Single streaming pass over the spool to pick a stable dtype per column."""
        rank = {"int": 0, "float": 1, "string": 2}
        col_kind: Dict[str, str] = {c: "int" for c in columns}

        with open(spool_path, "r", encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                row = json.loads(line)
                for col in columns:
                    v = row.get(col, None)
                    if _is_missing(v):
                        continue
                    if isinstance(v, bool):
                        kind = "int"
                    elif isinstance(v, int):
                        kind = "int"
                    elif isinstance(v, float):
                        kind = "float"
                    else:
                        kind = "string"
                    if rank[kind] > rank[col_kind[col]]:
                        col_kind[col] = kind

        type_map = {
            "int": pa_module.int64(), "float": pa_module.float64(), "string": pa_module.string(),
        }
        schema = pa_module.schema([(c, type_map[col_kind[c]]) for c in columns])
        return schema, col_kind

    def _write_parquet_pandas_fallback(
        self, spool_path: str, parquet_path: str, columns: List[str]
    ) -> bool:
        import pandas as pd

        rows: List[Dict[str, Any]] = []
        with open(spool_path, "r", encoding="utf-8") as spool_fh:
            for line in spool_fh:
                line = line.strip()
                if line:
                    rows.append(json.loads(line))
        frame = pd.DataFrame(rows, columns=columns)
        frame.to_parquet(parquet_path, index=False)
        return True

    # ── Reports ──────────────────────────────────────────────────────────────

    def _duplicate_count(self) -> int:
        return sum(1 for count in self.stats.sha_counts.values() if count > 1)

    def _build_statistics(self, columns: List[str], csv_path: str) -> Dict[str, Any]:
        s = self.stats
        total = s.total_samples
        dataset_size_bytes = os.path.getsize(csv_path) if os.path.isfile(csv_path) else 0

        return {
            "total_samples": total,
            "benign_count": s.benign_count,
            "malware_count": s.malware_count,
            "unlabeled_count": s.unlabeled_count,
            "class_ratio": {
                "benign": round(s.benign_count / total, 4) if total else 0.0,
                "malware": round(s.malware_count / total, 4) if total else 0.0,
                "unlabeled": round(s.unlabeled_count / total, 4) if total else 0.0,
            },
            "feature_count": len(columns),
            "dataset_size_bytes": dataset_size_bytes,
            "average_entropy": round(s.entropy_sum / s.entropy_n, 4) if s.entropy_n else None,
            "average_imports": round(s.imports_sum / s.imports_n, 4) if s.imports_n else None,
            "average_yara_matches": round(s.yara_sum / s.yara_n, 4) if s.yara_n else None,
            "average_file_size": round(s.file_size_sum / s.file_size_n, 2) if s.file_size_n else None,
        }

    def _build_quality_report(
        self, columns: List[str], missing_counts: Dict[str, int]
    ) -> Dict[str, Any]:
        s = self.stats
        total_cells = s.total_samples * len(columns) if columns else 0
        total_missing = sum(missing_counts.values())

        duplicate_shas = [sha for sha, n in s.sha_counts.items() if n > 1]

        return {
            "duplicate_samples": {
                "count": len(duplicate_shas),
                "sha256": duplicate_shas[:_MAX_LOGGED_SKIPS],
            },
            "missing_labels": {
                "count": s.unlabeled_count,
                "sample_sha256": s.missing_labels,
            },
            "invalid_reports": {
                "count": len(s.invalid_schema),
                "files": [
                    {"path": f.path, "reason": f.reason} for f in s.invalid_schema
                ],
            },
            "corrupted_json": {
                "count": len(s.corrupted),
                "files": [{"path": f.path, "reason": f.reason} for f in s.corrupted],
            },
            "feature_consistency": {
                "reference_feature_count": (
                    len(_REFERENCE_FEATURE_KEYS) if _REFERENCE_FEATURE_KEYS else None
                ),
                "issues": s.feature_coverage_issues,
            },
            "schema_validation": {
                "required_top_level_keys": list(_REQUIRED_TOP_LEVEL_KEYS),
                "reports_missing_required_keys": len(s.invalid_schema),
            },
            "missing_values": {
                "total_missing_cells": total_missing,
                "total_cells": total_cells,
                "missing_ratio": round(total_missing / total_cells, 6) if total_cells else 0.0,
                "per_column": {c: n for c, n in missing_counts.items() if n > 0},
            },
        }


# ─────────────────────────────────────────────────────────────────────────────
# CLI
# ─────────────────────────────────────────────────────────────────────────────

def _build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="dataset_builder.py",
        description="Build an ML-ready dataset from Raven pipeline analysis reports.",
    )
    parser.add_argument("--reports", default="reports", help="Directory of report *.json files (default: reports)")
    parser.add_argument("--labels", default=None, help="Optional labels.csv (columns: sha256,label)")
    parser.add_argument("--output", default="dataset", help="Output directory (default: dataset)")
    parser.add_argument("--no-parquet", action="store_true", help="Skip optional Parquet output")
    parser.add_argument("-v", "--verbose", action="store_true", help="Verbose logging")
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    args = _build_arg_parser().parse_args(argv)
    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.INFO,
        format="%(asctime)s | %(levelname)s | %(message)s",
    )

    builder = DatasetBuilder(
        reports_dir=args.reports,
        labels_csv=args.labels,
        output_dir=args.output,
        write_parquet=not args.no_parquet,
    )
    summary = builder.build()

    logger.info("=" * 70)
    logger.info("Dataset build complete")
    logger.info("  Rows (samples):       %d", summary["rows"])
    logger.info("  Columns (features):   %d", summary["columns"])
    logger.info("  CSV:                  %s", summary["csv_path"])
    logger.info("  Parquet:              %s", summary["parquet_path"] or "skipped")
    logger.info("  Statistics:           %s", summary["statistics_path"])
    logger.info("  Quality report:       %s", summary["quality_report_path"])
    logger.info("  Corrupted files:      %d", summary["corrupted_files"])
    logger.info("  Invalid-schema files: %d", summary["invalid_schema_files"])
    logger.info("  Duplicate samples:    %d", summary["duplicate_samples"])
    logger.info("  Missing labels:       %d", summary["missing_labels"])
    logger.info("=" * 70)
    return 0


if __name__ == "__main__":
    sys.exit(main())
