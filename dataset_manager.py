"""
Raven Malware Engine — Dataset Manager  (Phase 5.2)
======================================================
Enterprise dataset collection & label management. Orchestrates
`SampleRegistry`, `LabelManager`, and `DatasetValidator` to turn
`reports/*.json` (Phase 1-4 output) into a clean, ML-ready, *properly
labeled* dataset — while never trusting the Rule Engine's own
`threat_score` / `classification` / `confidence` as ground truth
(see `label_manager.py`), and never re-parsing a file or re-running
feature extraction (features are read verbatim from each report's
existing `features` section).

Folder layout (created under `datasets/` by default, keeping the
project root uncluttered)::

    datasets/
        samples/      sample_registry.db  (+ JSON export on request)
        labels/       labels.db  (+ copies of imported label source files)
        exports/      malware_dataset.csv / .parquet   (this phase's export)
        validation/   dataset_validation_report.json
                      dataset_statistics.json
                      dataset_quality_report.json
        reports/      reserved for future versioned report snapshots —
                      not used by default; reports are read in place
                      from the existing top-level `reports/` directory
                      so nothing from Phase 1-4 has to move.

Column policy for the exported dataset
----------------------------------------
Identifier/provenance columns (sha256, sha1, md5, filename, file size,
entropy, source, platform, family) + ground-truth `label` /
`label_binary` (from `LabelManager`, never from `threat_intel`) +
**only** the `features_*` columns Phase 4 already computed.
"""

from __future__ import annotations

import argparse
import csv
import json
import logging
import os
import shutil
import sys
import tempfile
from typing import Any, Dict, Iterator, List, Optional, Tuple

from dataset_builder import MISSING, _is_missing, normalize_value
from label_manager import Label, LabelManager
from sample_registry import SampleRegistry, is_valid_md5, is_valid_sha1, is_valid_sha256
from dataset_validator import DatasetValidator

logger = logging.getLogger(__name__)

try:
    from feature_engineering import extract_features as _extract_features_ref
    _REFERENCE_FEATURE_KEYS: Optional[List[str]] = sorted(_extract_features_ref({}).keys())
except Exception:  # pragma: no cover
    _REFERENCE_FEATURE_KEYS = None

_BATCH_SIZE = 5000
_MAX_LISTED = 100

_ID_COLUMNS = [
    "sha256", "label", "label_binary", "family", "sha1", "md5",
    "original_filename", "file_size", "entropy", "file_type",
    "source", "platform", "first_seen", "added_date",
]


class DatasetFolders:
    """Creates and holds the `datasets/` folder layout (idempotent)."""

    def __init__(self, root: str = "datasets") -> None:
        self.root = root
        self.samples = os.path.join(root, "samples")
        self.labels = os.path.join(root, "labels")
        self.exports = os.path.join(root, "exports")
        self.validation = os.path.join(root, "validation")
        self.reports = os.path.join(root, "reports")  # reserved, see module docstring
        for d in (self.samples, self.labels, self.exports, self.validation, self.reports):
            os.makedirs(d, exist_ok=True)


class DatasetManager:
    """
    High-level facade over `SampleRegistry` + `LabelManager` +
    `DatasetValidator` that builds the final labeled ML dataset.
    """

    def __init__(
        self,
        reports_dir: str = "reports",
        datasets_root: str = "datasets",
        registry: Optional[SampleRegistry] = None,
        labels: Optional[LabelManager] = None,
    ) -> None:
        self.reports_dir = reports_dir
        self.folders = DatasetFolders(datasets_root)
        self.registry = registry or SampleRegistry(
            os.path.join(self.folders.samples, "sample_registry.db")
        )
        self.labels = labels or LabelManager(
            os.path.join(self.folders.labels, "labels.db")
        )

    def close(self) -> None:
        self.registry.close()
        self.labels.close()

    # ── Label import (CSV / JSON / Excel, SHA256-only mapping) ─────────────

    def import_labels(
        self, path: str, fmt: Optional[str] = None, overwrite: bool = False,
    ) -> Dict[str, Any]:
        fmt = (fmt or os.path.splitext(path)[1].lstrip(".")).lower()
        if fmt in {"csv"}:
            result = self.labels.import_csv(path, overwrite=overwrite)
        elif fmt in {"json"}:
            result = self.labels.import_json(path, overwrite=overwrite)
        elif fmt in {"xlsx", "xls", "excel"}:
            result = self.labels.import_excel(path, overwrite=overwrite)
        else:
            raise ValueError(f"Unsupported labels format: {fmt!r} (use csv, json, or xlsx)")

        # Keep a provenance copy of every imported label source under datasets/labels/.
        try:
            dest = os.path.join(self.folders.labels, os.path.basename(path))
            if os.path.abspath(dest) != os.path.abspath(path):
                shutil.copy2(path, dest)
        except OSError as exc:
            logger.warning("Could not archive label source file %s: %s", path, exc)

        return result.to_dict()

    # ── Registry sync ────────────────────────────────────────────────────────

    def sync_registry_from_reports(self) -> int:
        """
        Upsert every report's identity metadata into the sample registry.
        Never touches labels or features — provenance only.
        """
        synced = 0
        for path, report in self._iter_valid_reports():
            file_info = report.get("file_info") or {}
            hashes = file_info.get("hashes") or {}
            sha256 = hashes.get("sha256")
            if not is_valid_sha256(sha256):
                continue
            self.registry.register(
                sha256=sha256,
                sha1=hashes.get("sha1") if is_valid_sha1(hashes.get("sha1")) else None,
                md5=hashes.get("md5") if is_valid_md5(hashes.get("md5")) else None,
                original_filename=file_info.get("name"),
                file_size=file_info.get("size"),
                source="pipeline",
            )
            synced += 1
        return synced

    # ── Dataset build (streaming, 2-pass) ───────────────────────────────────

    def build_dataset(
        self, formats: Tuple[str, ...] = ("csv", "parquet"), sync_registry: bool = True,
    ) -> Dict[str, Any]:
        if sync_registry:
            self.sync_registry_from_reports()

        columns: List[str] = []
        columns_set = set()
        row_count = 0

        with tempfile.NamedTemporaryFile(
            mode="w", suffix=".ndjson", delete=False, encoding="utf-8",
            dir=self.folders.exports, prefix=".spool_",
        ) as spool:
            spool_path = spool.name
            for path, report in self._iter_valid_reports():
                row = self._build_row(report)
                for col in row:
                    if col not in columns_set:
                        columns_set.add(col)
                        columns.append(col)
                spool.write(json.dumps(row, ensure_ascii=False) + "\n")
                row_count += 1

        ordered_columns = self._order_columns(columns)

        csv_path = None
        parquet_path = None
        try:
            if "csv" in formats:
                csv_path = os.path.join(self.folders.exports, "malware_dataset.csv")
                self._write_csv(spool_path, csv_path, ordered_columns)
            if "parquet" in formats:
                parquet_path = os.path.join(self.folders.exports, "malware_dataset.parquet")
                if not self._write_parquet(spool_path, parquet_path, ordered_columns):
                    parquet_path = None
        finally:
            try:
                os.remove(spool_path)
            except OSError:
                pass

        return {
            "rows": row_count,
            "columns": len(ordered_columns),
            "csv_path": csv_path,
            "parquet_path": parquet_path,
        }

    def _build_row(self, report: Dict[str, Any]) -> Dict[str, Any]:
        file_info = report.get("file_info") or {}
        hashes = file_info.get("hashes") or {}
        sha256 = hashes.get("sha256") or ""

        label_record = self.labels.get(sha256) if sha256 else None
        label = Label.parse(label_record.label) if label_record else Label.UNKNOWN
        family = (label_record.family if label_record else None)

        registry_record = self.registry.get(sha256) if sha256 else None

        row: Dict[str, Any] = {
            "sha256": sha256,
            "label": label.value if label else "UNKNOWN",
            "label_binary": normalize_value(label.to_binary() if label else None),
            "family": family or (registry_record.family if registry_record else None) or MISSING,
            "sha1": hashes.get("sha1") or MISSING,
            "md5": hashes.get("md5") or MISSING,
            "original_filename": file_info.get("name") or MISSING,
            "file_size": normalize_value(file_info.get("size")),
            "entropy": normalize_value(file_info.get("entropy")),
            "file_type": file_info.get("type") or MISSING,
            "source": (registry_record.source if registry_record else None) or MISSING,
            "platform": (registry_record.platform if registry_record else None) or MISSING,
            "first_seen": (registry_record.first_seen if registry_record else None) or MISSING,
            "added_date": (registry_record.added_date if registry_record else None) or MISSING,
        }

        features = report.get("features") or {}
        if isinstance(features, dict):
            for key, value in features.items():
                row[f"features_{key}"] = normalize_value(value)

        return row

    @staticmethod
    def _order_columns(columns: List[str]) -> List[str]:
        present_ids = [c for c in _ID_COLUMNS if c in columns]
        remaining = [c for c in columns if c not in present_ids]
        feature_cols = sorted(c for c in remaining if c.startswith("features_"))
        other_cols = sorted(c for c in remaining if not c.startswith("features_"))
        return present_ids + other_cols + feature_cols

    # ── CSV / Parquet writers (streaming) ───────────────────────────────────

    @staticmethod
    def _write_csv(spool_path: str, csv_path: str, columns: List[str]) -> None:
        with open(spool_path, "r", encoding="utf-8") as spool_fh, \
             open(csv_path, "w", encoding="utf-8", newline="") as out_fh:
            writer = csv.DictWriter(out_fh, fieldnames=columns, extrasaction="ignore")
            writer.writeheader()
            for line in spool_fh:
                line = line.strip()
                if not line:
                    continue
                row = json.loads(line)
                writer.writerow({c: row.get(c, MISSING) for c in columns})

    @staticmethod
    def _write_parquet(spool_path: str, parquet_path: str, columns: List[str]) -> bool:
        try:
            import pyarrow as pa
            import pyarrow.parquet as pq
        except ImportError:
            logger.warning("pyarrow not installed — skipping optional Parquet export.")
            return False

        rank = {"int": 0, "float": 1, "string": 2}
        col_kind = {c: "int" for c in columns}
        with open(spool_path, "r", encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                row = json.loads(line)
                for col in columns:
                    v = row.get(col)
                    if _is_missing(v):
                        continue
                    if isinstance(v, bool) or isinstance(v, int):
                        kind = "int"
                    elif isinstance(v, float):
                        kind = "float"
                    else:
                        kind = "string"
                    if rank[kind] > rank[col_kind[col]]:
                        col_kind[col] = kind

        type_map = {"int": pa.int64(), "float": pa.float64(), "string": pa.string()}
        schema = pa.schema([(c, type_map[col_kind[c]]) for c in columns])

        writer = None
        batch: List[Dict[str, Any]] = []
        try:
            with open(spool_path, "r", encoding="utf-8") as fh:
                for line in fh:
                    line = line.strip()
                    if not line:
                        continue
                    batch.append(json.loads(line))
                    if len(batch) >= _BATCH_SIZE:
                        writer = DatasetManager._flush_parquet_batch(
                            pa, pq, parquet_path, schema, columns, batch, writer,
                        )
                        batch = []
                if batch:
                    writer = DatasetManager._flush_parquet_batch(
                        pa, pq, parquet_path, schema, columns, batch, writer,
                    )
        finally:
            if writer is not None:
                writer.close()

        if writer is None:
            pq.write_table(
                pa.Table.from_arrays(
                    [pa.array([], type=schema.field(c).type) for c in columns], schema=schema,
                ),
                parquet_path,
            )
        return True

    @staticmethod
    def _flush_parquet_batch(pa, pq, parquet_path, schema, columns, rows, writer):
        arrays = [
            pa.array(
                [None if _is_missing(r.get(c)) else r.get(c) for r in rows],
                type=schema.field(c).type,
            )
            for c in columns
        ]
        table = pa.Table.from_arrays(arrays, schema=schema)
        if writer is None:
            writer = pq.ParquetWriter(parquet_path, schema)
        writer.write_table(table)
        return writer

    # ── Statistics + quality report ─────────────────────────────────────────

    def build_statistics(self) -> Dict[str, Any]:
        total = 0
        label_counts: Dict[str, int] = {}
        family_counts: Dict[str, int] = {}
        file_type_counts: Dict[str, int] = {}
        packer_section_counts: Dict[str, int] = {}

        entropy_sum = entropy_n = 0.0
        imports_sum = imports_n = 0.0
        yara_sum = yara_n = 0.0
        size_sum = size_n = 0.0

        feature_key_totals = 0
        feature_key_expected = len(_REFERENCE_FEATURE_KEYS) if _REFERENCE_FEATURE_KEYS else 0
        missing_value_cells = 0
        total_cells = 0

        for path, report in self._iter_valid_reports():
            total += 1
            file_info = report.get("file_info") or {}
            hashes = file_info.get("hashes") or {}
            sha256 = hashes.get("sha256")

            label_record = self.labels.get(sha256) if sha256 else None
            label = (label_record.label if label_record else "UNKNOWN")
            label_counts[label] = label_counts.get(label, 0) + 1
            if label_record and label_record.family:
                family_counts[label_record.family] = family_counts.get(label_record.family, 0) + 1

            ftype = file_info.get("type")
            if ftype:
                file_type_counts[ftype] = file_type_counts.get(ftype, 0) + 1

            entropy = file_info.get("entropy")
            if isinstance(entropy, (int, float)):
                entropy_sum += float(entropy)
                entropy_n += 1

            size = file_info.get("size")
            if isinstance(size, (int, float)):
                size_sum += float(size)
                size_n += 1

            features = report.get("features") or {}
            if isinstance(features, dict):
                feature_key_totals += len(features)
                imports = features.get("import_count")
                if isinstance(imports, (int, float)):
                    imports_sum += float(imports)
                    imports_n += 1
                yara = features.get("yara_match_count")
                if isinstance(yara, (int, float)):
                    yara_sum += float(yara)
                    yara_n += 1
                if feature_key_expected:
                    total_cells += feature_key_expected
                    missing_value_cells += max(0, feature_key_expected - len(features))
                    for v in features.values():
                        if v is None:
                            missing_value_cells += 1

            for section in (report.get("pe_analysis") or {}).get("sections") or []:
                if isinstance(section, dict) and section.get("is_packer_name") and section.get("name"):
                    name = section["name"]
                    packer_section_counts[name] = packer_section_counts.get(name, 0) + 1

        benign = label_counts.get("SAFE", 0)
        malware = label_counts.get("MALWARE", 0)
        unknown = label_counts.get("UNKNOWN", 0) + label_counts.get("SUSPICIOUS", 0)

        return {
            "total_samples": total,
            "benign_samples": benign,
            "malware_samples": malware,
            "unknown_samples": unknown,
            "label_breakdown": label_counts,
            "class_balance": {
                "benign_ratio": round(benign / total, 4) if total else 0.0,
                "malware_ratio": round(malware / total, 4) if total else 0.0,
                "unknown_ratio": round(unknown / total, 4) if total else 0.0,
            },
            "feature_completeness": {
                "expected_feature_count": feature_key_expected,
                "average_feature_count": round(feature_key_totals / total, 2) if total else 0.0,
            },
            "missing_value_percent": (
                round(100 * missing_value_cells / total_cells, 4) if total_cells else 0.0
            ),
            "average_entropy": round(entropy_sum / entropy_n, 4) if entropy_n else None,
            "average_imports": round(imports_sum / imports_n, 4) if imports_n else None,
            "average_yara_matches": round(yara_sum / yara_n, 4) if yara_n else None,
            "average_file_size": round(size_sum / size_n, 2) if size_n else None,
            "top_malware_families": self._top_n(family_counts, 10),
            "top_file_types": self._top_n(file_type_counts, 10),
            "top_packers": self._top_n(packer_section_counts, 10),
        }

    @staticmethod
    def _top_n(counts: Dict[str, int], n: int) -> List[Dict[str, Any]]:
        ranked = sorted(counts.items(), key=lambda kv: kv[1], reverse=True)[:n]
        return [{"name": name, "count": count} for name, count in ranked]

    def build_quality_report(
        self, statistics: Dict[str, Any], validation: Dict[str, Any],
    ) -> Dict[str, Any]:
        total = statistics["total_samples"]
        corrupted = validation["corrupted_reports"]["count"]
        duplicates = validation["duplicate_samples"]["count"]
        missing_labels = validation["missing_labels"]["count"]
        feature_mismatches = (
            validation["feature_count_consistency"]["mismatch_count"]
            + validation["feature_type_consistency"]["mismatch_count"]
        )
        schema_mismatches = validation["schema_mismatches"]["count"]

        def ratio(n: int) -> float:
            return (n / total) if total else 0.0

        readiness = 100.0
        readiness -= min(30.0, ratio(corrupted) * 100 * 0.6)
        readiness -= min(30.0, ratio(missing_labels) * 100 * 0.5)
        readiness -= min(20.0, ratio(duplicates) * 100 * 0.5)
        readiness -= min(20.0, ratio(feature_mismatches) * 100 * 0.5)
        readiness -= min(15.0, ratio(schema_mismatches) * 100 * 0.5)
        readiness = round(max(0.0, min(100.0, readiness)), 2)

        class_balance = statistics["class_balance"]
        imbalance_ratio = None
        if class_balance["malware_ratio"] and class_balance["benign_ratio"]:
            imbalance_ratio = round(
                max(class_balance["malware_ratio"], class_balance["benign_ratio"])
                / min(class_balance["malware_ratio"], class_balance["benign_ratio"]), 2,
            )

        warnings: List[str] = []
        recommendations: List[str] = []

        if ratio(missing_labels) > 0.2:
            warnings.append(
                f"{missing_labels} of {total} samples ({ratio(missing_labels):.1%}) have no ground-truth label."
            )
            recommendations.append(
                "Import additional ground-truth labels via LabelManager.import_csv/import_json/import_excel."
            )
        if class_balance["unknown_ratio"] > 0.5:
            warnings.append("Over half of all samples are UNKNOWN/SUSPICIOUS rather than SAFE/MALWARE.")
        if imbalance_ratio and imbalance_ratio > 4:
            warnings.append(f"Significant class imbalance detected (ratio ≈ {imbalance_ratio}:1).")
            recommendations.append("Consider collecting more samples for the minority class, or applying class weighting during training.")
        if corrupted:
            warnings.append(f"{corrupted} report(s) could not be parsed and were excluded.")
            recommendations.append("Re-run the pipeline on the affected samples to regenerate valid reports.")
        if duplicates:
            warnings.append(f"{duplicates} duplicate SHA256(s) found across report files.")
            recommendations.append("De-duplicate the reports/ directory before training to avoid train/test leakage.")
        if feature_mismatches:
            warnings.append(f"{feature_mismatches} feature count/type inconsistency issue(s) detected.")
            recommendations.append("Re-run Phase 4 feature extraction on affected reports to restore the 132-feature schema.")
        if not warnings:
            recommendations.append("Dataset looks healthy — proceed to model training once label coverage is sufficient.")

        return {
            "readiness_score": readiness,
            "missing_labels": validation["missing_labels"],
            "duplicate_hashes": validation["duplicate_samples"],
            "corrupted_reports": validation["corrupted_reports"],
            "class_imbalance": {
                "class_balance": class_balance,
                "imbalance_ratio": imbalance_ratio,
            },
            "schema_inconsistencies": validation["schema_mismatches"],
            "feature_inconsistencies": {
                "count_mismatches": validation["feature_count_consistency"]["mismatch_count"],
                "type_mismatches": validation["feature_type_consistency"]["mismatch_count"],
            },
            "warnings": warnings,
            "recommendations": recommendations,
        }

    # ── Full pipeline (label import -> registry sync -> build -> reports) ──

    def run_full_build(
        self,
        labels_path: Optional[str] = None,
        labels_format: Optional[str] = None,
        overwrite_labels: bool = False,
        formats: Tuple[str, ...] = ("csv", "parquet"),
    ) -> Dict[str, Any]:
        import_summary = None
        if labels_path:
            import_summary = self.import_labels(labels_path, fmt=labels_format, overwrite=overwrite_labels)

        build_summary = self.build_dataset(formats=formats)

        validation_path = os.path.join(self.folders.validation, "dataset_validation_report.json")
        validation = DatasetValidator(
            self.reports_dir, registry=self.registry, labels=self.labels,
        ).run(output_path=validation_path)

        statistics = self.build_statistics()
        stats_path = os.path.join(self.folders.validation, "dataset_statistics.json")
        with open(stats_path, "w", encoding="utf-8") as fh:
            json.dump(statistics, fh, indent=2, ensure_ascii=False)

        quality = self.build_quality_report(statistics, validation)
        quality_path = os.path.join(self.folders.validation, "dataset_quality_report.json")
        with open(quality_path, "w", encoding="utf-8") as fh:
            json.dump(quality, fh, indent=2, ensure_ascii=False)

        return {
            "label_import": import_summary,
            "build": build_summary,
            "validation_path": validation_path,
            "statistics_path": stats_path,
            "quality_report_path": quality_path,
            "readiness_score": quality["readiness_score"],
        }

    # ── Internal report iteration ────────────────────────────────────────────

    def _iter_valid_reports(self) -> Iterator[Tuple[str, Dict[str, Any]]]:
        if not os.path.isdir(self.reports_dir):
            logger.warning("reports directory not found: %s", self.reports_dir)
            return
        for name in sorted(os.listdir(self.reports_dir)):
            if name.startswith(".") or not name.lower().endswith(".json"):
                continue
            path = os.path.join(self.reports_dir, name)
            try:
                with open(path, "r", encoding="utf-8") as fh:
                    report = json.load(fh)
            except (OSError, json.JSONDecodeError) as exc:
                logger.warning("Skipping unreadable report %s: %s", path, exc)
                continue
            if isinstance(report, dict):
                yield path, report


# ─────────────────────────────────────────────────────────────────────────────
# CLI
# ─────────────────────────────────────────────────────────────────────────────

def _build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="dataset_manager.py",
        description="Enterprise dataset collection & label management (Phase 5.2).",
    )
    parser.add_argument("--reports", default="reports", help="Directory of report *.json files")
    parser.add_argument("--datasets-root", default="datasets", help="Output root (default: datasets)")
    parser.add_argument("--labels", default=None, help="Optional label source file (csv/json/xlsx)")
    parser.add_argument("--labels-format", default=None, choices=[None, "csv", "json", "xlsx"])
    parser.add_argument("--overwrite-labels", action="store_true")
    parser.add_argument("--no-parquet", action="store_true")
    parser.add_argument("-v", "--verbose", action="store_true")
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    args = _build_arg_parser().parse_args(argv)
    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.INFO,
        format="%(asctime)s | %(levelname)s | %(message)s",
    )

    manager = DatasetManager(reports_dir=args.reports, datasets_root=args.datasets_root)
    try:
        formats: Tuple[str, ...] = ("csv",) if args.no_parquet else ("csv", "parquet")
        summary = manager.run_full_build(
            labels_path=args.labels, labels_format=args.labels_format,
            overwrite_labels=args.overwrite_labels, formats=formats,
        )
    finally:
        manager.close()

    logger.info("=" * 70)
    logger.info("Phase 5.2 dataset build complete")
    logger.info("  Rows / columns:      %s / %s", summary["build"]["rows"], summary["build"]["columns"])
    logger.info("  CSV:                 %s", summary["build"]["csv_path"])
    logger.info("  Parquet:             %s", summary["build"]["parquet_path"] or "skipped")
    logger.info("  Validation report:   %s", summary["validation_path"])
    logger.info("  Statistics:          %s", summary["statistics_path"])
    logger.info("  Quality report:      %s", summary["quality_report_path"])
    logger.info("  Readiness score:     %s / 100", summary["readiness_score"])
    logger.info("=" * 70)
    return 0


if __name__ == "__main__":
    sys.exit(main())
