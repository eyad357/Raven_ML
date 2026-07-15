"""
Raven Malware Engine — Dataset Validator  (Phase 5.2)
========================================================
Streams through `reports/*.json` (never loading the whole corpus into
memory) and checks everything a production ML dataset pipeline should
check before training data is trusted:

  * corrupted / unreadable JSON
  * schema mismatches (missing required top-level report sections)
  * duplicate samples / duplicate SHA256
  * missing labels (cross-checked against `LabelManager`, if supplied)
  * missing features / missing "features" section entirely
  * feature count consistency (vs. the Phase 4 reference feature set)
  * feature type consistency (bool/int/float per key, vs. reference)
  * unexpected null values inside the (normally null-free) features dict
  * invalid hash formats (sha256/sha1/md5)
  * missing registry metadata (cross-checked against `SampleRegistry`, if supplied)

Writes `dataset_validation_report.json`. Never re-parses the analysed
executable and never re-runs feature extraction — it only reads the
JSON that Phase 1-4 already produced.
"""

from __future__ import annotations

import json
import logging
import os
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Set

from sample_registry import SampleRegistry, is_valid_md5, is_valid_sha1, is_valid_sha256

logger = logging.getLogger(__name__)

_REQUIRED_TOP_LEVEL_KEYS = (
    "file_info", "static_analysis", "pe_analysis", "threat_intel", "features",
)
_MAX_LISTED = 100

try:
    from feature_engineering import extract_features as _extract_features_ref
    _REFERENCE_FEATURES: Optional[Dict[str, Any]] = _extract_features_ref({})
except Exception:  # pragma: no cover
    _REFERENCE_FEATURES = None


def _type_name(value: Any) -> str:
    if isinstance(value, bool):
        return "bool"
    if isinstance(value, int):
        return "int"
    if isinstance(value, float):
        return "float"
    if isinstance(value, str):
        return "str"
    if value is None:
        return "null"
    return type(value).__name__


@dataclass
class ValidationIssue:
    path: str
    reason: str


@dataclass
class ValidationAccumulator:
    total_reports: int = 0
    corrupted: List[ValidationIssue] = field(default_factory=list)
    schema_mismatches: List[ValidationIssue] = field(default_factory=list)
    missing_labels: List[str] = field(default_factory=list)
    missing_features: List[str] = field(default_factory=list)
    feature_count_mismatches: List[Dict[str, Any]] = field(default_factory=list)
    feature_type_mismatches: List[Dict[str, Any]] = field(default_factory=list)
    unexpected_nulls: List[Dict[str, Any]] = field(default_factory=list)
    invalid_hashes: List[Dict[str, Any]] = field(default_factory=list)
    missing_metadata: List[str] = field(default_factory=list)
    sha_to_files: Dict[str, List[str]] = field(default_factory=dict)

    def _log(self, bucket: list, item: Any) -> None:
        if len(bucket) < _MAX_LISTED:
            bucket.append(item)


class DatasetValidator:
    """
    `DatasetValidator(reports_dir, registry=..., labels=...).run()` ->
    a JSON-serializable validation report; `run(output_path=...)` also
    writes it to disk (default: `dataset_validation_report.json`).
    """

    def __init__(
        self,
        reports_dir: str,
        registry: Optional[SampleRegistry] = None,
        labels: Optional["LabelManagerLike"] = None,
    ) -> None:
        self.reports_dir = reports_dir
        self.registry = registry
        self.labels = labels
        self.acc = ValidationAccumulator()

    def run(self, output_path: Optional[str] = None) -> Dict[str, Any]:
        for path in self._iter_report_paths():
            self._validate_one(path)

        report = self._build_report()
        if output_path:
            os.makedirs(os.path.dirname(output_path) or ".", exist_ok=True)
            with open(output_path, "w", encoding="utf-8") as fh:
                json.dump(report, fh, indent=2, ensure_ascii=False)
        return report

    # ── Scanning ─────────────────────────────────────────────────────────────

    def _iter_report_paths(self):
        if not os.path.isdir(self.reports_dir):
            logger.warning("reports directory not found: %s", self.reports_dir)
            return
        for name in sorted(os.listdir(self.reports_dir)):
            if name.startswith(".") or not name.lower().endswith(".json"):
                continue
            yield os.path.join(self.reports_dir, name)

    def _validate_one(self, path: str) -> None:
        self.acc.total_reports += 1

        try:
            with open(path, "r", encoding="utf-8") as fh:
                report = json.load(fh)
        except (OSError, json.JSONDecodeError) as exc:
            self.acc._log(self.acc.corrupted, ValidationIssue(path, str(exc)).__dict__)
            return

        if not isinstance(report, dict):
            self.acc._log(
                self.acc.corrupted,
                ValidationIssue(path, "report root is not a JSON object").__dict__,
            )
            return

        missing_keys = [k for k in _REQUIRED_TOP_LEVEL_KEYS if k not in report]
        if missing_keys:
            self.acc._log(
                self.acc.schema_mismatches,
                ValidationIssue(path, f"missing: {', '.join(missing_keys)}").__dict__,
            )

        sha256 = (
            (report.get("file_info") or {}).get("hashes", {}).get("sha256")
            if isinstance(report.get("file_info"), dict) else None
        )
        sha1 = (
            (report.get("file_info") or {}).get("hashes", {}).get("sha1")
            if isinstance(report.get("file_info"), dict) else None
        )
        md5 = (
            (report.get("file_info") or {}).get("hashes", {}).get("md5")
            if isinstance(report.get("file_info"), dict) else None
        )

        self._check_hashes(path, sha256, sha1, md5)

        if sha256:
            self.acc.sha_to_files.setdefault(sha256, []).append(path)

        self._check_features(path, report)
        self._check_label(path, sha256)
        self._check_metadata(path, sha256)

    def _check_hashes(self, path: str, sha256, sha1, md5) -> None:
        problems = []
        if sha256 is not None and not is_valid_sha256(sha256):
            problems.append("sha256")
        if sha1 is not None and not is_valid_sha1(sha1):
            problems.append("sha1")
        if md5 is not None and not is_valid_md5(md5):
            problems.append("md5")
        if not sha256:
            problems.append("sha256_missing")
        if problems:
            self.acc._log(
                self.acc.invalid_hashes,
                {"path": path, "invalid_fields": problems},
            )

    def _check_features(self, path: str, report: Dict[str, Any]) -> None:
        features = report.get("features")
        if features is None:
            self.acc._log(self.acc.missing_features, path)
            return
        if not isinstance(features, dict):
            self.acc._log(
                self.acc.schema_mismatches,
                ValidationIssue(path, "'features' is not an object").__dict__,
            )
            return

        if _REFERENCE_FEATURES is not None:
            ref_count = len(_REFERENCE_FEATURES)
            if len(features) != ref_count:
                self.acc._log(
                    self.acc.feature_count_mismatches,
                    {"path": path, "expected": ref_count, "actual": len(features)},
                )
            for key, ref_value in _REFERENCE_FEATURES.items():
                if key not in features:
                    continue  # already implied by count mismatch above
                actual_value = features[key]
                if actual_value is None:
                    self.acc._log(
                        self.acc.unexpected_nulls, {"path": path, "feature": key},
                    )
                    continue
                expected_type = _type_name(ref_value)
                actual_type = _type_name(actual_value)
                # bool/int are interchangeable for our flat ML features (bools
                # are 0/1 under the hood); only flag genuine type drift.
                compatible = {expected_type, actual_type} <= {"bool", "int"} or expected_type == actual_type
                if not compatible:
                    self.acc._log(
                        self.acc.feature_type_mismatches,
                        {
                            "path": path, "feature": key,
                            "expected_type": expected_type, "actual_type": actual_type,
                        },
                    )

    def _check_label(self, path: str, sha256: Optional[str]) -> None:
        if self.labels is None or not sha256:
            return
        record = self.labels.get(sha256)
        if record is None or record.label == "UNKNOWN":
            self.acc._log(self.acc.missing_labels, sha256)

    def _check_metadata(self, path: str, sha256: Optional[str]) -> None:
        if self.registry is None or not sha256:
            return
        if self.registry.get(sha256) is None:
            self.acc._log(self.acc.missing_metadata, sha256)

    # ── Report assembly ──────────────────────────────────────────────────────

    def _build_report(self) -> Dict[str, Any]:
        acc = self.acc
        duplicates = {sha: files for sha, files in acc.sha_to_files.items() if len(files) > 1}

        return {
            "total_reports_scanned": acc.total_reports,
            "corrupted_reports": {"count": len(acc.corrupted), "items": acc.corrupted},
            "schema_mismatches": {"count": len(acc.schema_mismatches), "items": acc.schema_mismatches},
            "duplicate_samples": {
                "count": len(duplicates),
                "sha256": list(duplicates.keys())[:_MAX_LISTED],
            },
            "missing_labels": {"count": len(acc.missing_labels), "sha256": acc.missing_labels},
            "missing_features": {"count": len(acc.missing_features), "items": acc.missing_features},
            "feature_count_consistency": {
                "reference_feature_count": len(_REFERENCE_FEATURES) if _REFERENCE_FEATURES else None,
                "mismatch_count": len(acc.feature_count_mismatches),
                "items": acc.feature_count_mismatches,
            },
            "feature_type_consistency": {
                "mismatch_count": len(acc.feature_type_mismatches),
                "items": acc.feature_type_mismatches,
            },
            "unexpected_null_values": {
                "count": len(acc.unexpected_nulls), "items": acc.unexpected_nulls,
            },
            "invalid_hashes": {"count": len(acc.invalid_hashes), "items": acc.invalid_hashes},
            "missing_metadata": {
                "count": len(acc.missing_metadata), "sha256": acc.missing_metadata,
            },
            "is_clean": (
                not acc.corrupted and not acc.schema_mismatches and not duplicates
                and not acc.feature_count_mismatches and not acc.feature_type_mismatches
                and not acc.unexpected_nulls and not acc.invalid_hashes
            ),
        }
