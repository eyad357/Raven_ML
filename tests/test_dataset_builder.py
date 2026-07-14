"""
Unit tests for dataset_builder.py (Phase 5.1).

All tests operate on temporary directories with synthetic report JSON
files shaped like real `MalwareAnalysisPipeline.run()` output, so they
run fast and deterministically with no dependency on real binaries.
"""

from __future__ import annotations

import csv
import json
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from dataset_builder import (
    DatasetBuilder,
    LabelStore,
    flatten_json,
    normalize_value,
)


# ── Fixture helpers ──────────────────────────────────────────────────────────

def _report(sha256: str, label=None, malicious: bool = False, entropy: float = 5.0,
            imports: int = 10, yara: int = 0, file_size: int = 20480) -> dict:
    report = {
        "file_info": {
            "name": f"{sha256}.exe", "size": file_size, "path": f"/x/{sha256}.exe",
            "type": "PE32", "entropy": entropy, "is_pe": True,
            "hashes": {"md5": "m" * 32, "sha1": "s" * 40, "sha256": sha256},
        },
        "static_analysis": {
            "apis": [], "strings": [], "ips": [], "ipv6": [], "domains": [],
            "domains_analysis": [], "urls": [], "emails": [], "registry_keys": [],
            "win_paths": [], "unix_paths": [], "embedded_hashes": {},
            "bitcoin_addresses": [], "ethereum_addresses": [], "powershell_commands": [],
            "suspicious_endpoints": [], "user_agents": [],
            "yara_matches": [{"rule_name": f"r{i}", "severity": "high"} for i in range(yara)],
            "yara_scan_meta": {"match_count": yara},
            "string_analysis": {"total": 0, "obfuscated_ratio": 0.0, "likely_obfuscated": False},
        },
        "pe_analysis": {
            "entry_point": {"decimal": 4096, "hex": "0x1000"},
            "image_base": {"decimal": 4194304, "hex": "0x400000"},
            "sections": [{"name": ".text"}],
            "imports": [f"kernel32:Fn{i}" for i in range(imports)],
            "suspicious_indicators": [], "suspicious_indicators_tiered": {},
            "has_critical_apis": False, "has_dangerous_apis": malicious,
            "is_dotnet": False, "metadata": {},
        },
        "threat_intel": {
            "score": 90 if malicious else 5,
            "classification": "MALICIOUS" if malicious else "BENIGN / LOW RISK",
            "risk_level": "critical" if malicious else "low",
            "confidence": 0.8,
            "flags": [],
        },
        "mitre_attack": {"techniques": [], "technique_count": 0},
        "features": {
            "has_pe": True, "import_count": imports, "packed": malicious,
            "uses_networking_apis": malicious, "yara_match_count": yara,
            "possible_rat": False,
        },
    }
    if label is not None:
        report["label"] = label
    return report


def _write_report(reports_dir: str, sha256: str, **kwargs) -> str:
    path = os.path.join(reports_dir, f"{sha256}.exe.json")
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(_report(sha256, **kwargs), fh)
    return path


def _read_csv_rows(csv_path: str) -> list:
    with open(csv_path, "r", encoding="utf-8", newline="") as fh:
        return list(csv.DictReader(fh))


# ── flatten_json / normalize_value ──────────────────────────────────────────

class TestFlatten:
    def test_nested_dict_flattens_with_prefix(self):
        flat = flatten_json({"a": {"b": {"c": 1}}, "d": 2})
        assert flat == {"a_b_c": 1, "d": 2}

    def test_list_becomes_count_column(self):
        flat = flatten_json({"apis": ["a", "b", "c"], "name": "x"})
        assert flat["apis_count"] == 3
        assert "apis" not in flat
        assert flat["name"] == "x"

    def test_list_of_dicts_also_becomes_count(self):
        flat = flatten_json({"matches": [{"rule": "a"}, {"rule": "b"}]})
        assert flat == {"matches_count": 2}

    def test_no_nested_structures_in_output(self):
        flat = flatten_json({
            "a": {"b": [1, 2], "c": {"d": None}}, "e": [{"f": 1}], "g": True,
        })
        for value in flat.values():
            assert not isinstance(value, (dict, list, tuple))

    def test_normalize_value_bool_and_missing(self):
        assert normalize_value(True) == 1
        assert normalize_value(False) == 0
        assert normalize_value(None) == ""
        assert normalize_value(float("nan")) == ""
        assert normalize_value(42) == 42
        assert normalize_value("x") == "x"


# ── LabelStore ───────────────────────────────────────────────────────────────

class TestLabelStore:
    def test_coerce_common_representations(self):
        for v in ("1", "malware", "MALICIOUS", "true", 1, 2):
            assert LabelStore.coerce(v) == 1
        for v in ("0", "benign", "CLEAN", "false", 0):
            assert LabelStore.coerce(v) == 0
        assert LabelStore.coerce(None) is None
        assert LabelStore.coerce("garbage-not-a-label") is None

    def test_inline_label_takes_priority_over_csv(self, tmp_path):
        labels_csv = tmp_path / "labels.csv"
        labels_csv.write_text("sha256,label\nabc,0\n")
        store = LabelStore(str(labels_csv))
        assert store.resolve("abc", inline_label=1) == 1  # inline wins

    def test_csv_used_when_no_inline_label(self, tmp_path):
        labels_csv = tmp_path / "labels.csv"
        labels_csv.write_text("sha256,label\nabc,1\n")
        store = LabelStore(str(labels_csv))
        assert store.resolve("abc", inline_label=None) == 1
        assert store.resolve("unknownsha", inline_label=None) == ""

    def test_missing_labels_file_does_not_raise(self):
        store = LabelStore("/nonexistent/labels.csv")
        assert store.resolve("abc", None) == ""


# ── DatasetBuilder — core behavior ──────────────────────────────────────────

class TestEmptyFolder:
    def test_empty_reports_dir_produces_empty_but_valid_dataset(self, tmp_path):
        reports = tmp_path / "reports"
        reports.mkdir()
        out = tmp_path / "dataset"
        summary = DatasetBuilder(str(reports), output_dir=str(out), write_parquet=False).build()

        assert summary["rows"] == 0
        assert os.path.isfile(summary["csv_path"])
        assert os.path.isfile(summary["statistics_path"])
        assert os.path.isfile(summary["quality_report_path"])

        with open(summary["statistics_path"]) as fh:
            stats = json.load(fh)
        assert stats["total_samples"] == 0

    def test_nonexistent_reports_dir_does_not_raise(self, tmp_path):
        out = tmp_path / "dataset"
        summary = DatasetBuilder(str(tmp_path / "does_not_exist"), output_dir=str(out),
                                  write_parquet=False).build()
        assert summary["rows"] == 0


class TestCorruptedJson:
    def test_corrupted_json_is_skipped_and_logged(self, tmp_path):
        reports = tmp_path / "reports"
        reports.mkdir()
        _write_report(str(reports), "a" * 64, label=0)
        (reports / "broken.json").write_text("{not valid json!!")

        out = tmp_path / "dataset"
        summary = DatasetBuilder(str(reports), output_dir=str(out), write_parquet=False).build()

        assert summary["rows"] == 1
        assert summary["corrupted_files"] == 1
        with open(summary["quality_report_path"]) as fh:
            quality = json.load(fh)
        assert quality["corrupted_json"]["count"] == 1
        assert "broken.json" in quality["corrupted_json"]["files"][0]["path"]

    def test_non_object_json_root_is_skipped(self, tmp_path):
        reports = tmp_path / "reports"
        reports.mkdir()
        (reports / "list_root.json").write_text("[1, 2, 3]")
        out = tmp_path / "dataset"
        summary = DatasetBuilder(str(reports), output_dir=str(out), write_parquet=False).build()
        assert summary["rows"] == 0
        assert summary["corrupted_files"] == 1


class TestMissingLabel:
    def test_report_without_label_is_tracked_as_unlabeled(self, tmp_path):
        reports = tmp_path / "reports"
        reports.mkdir()
        _write_report(str(reports), "b" * 64)  # no label, no labels.csv

        out = tmp_path / "dataset"
        summary = DatasetBuilder(str(reports), output_dir=str(out), write_parquet=False).build()

        assert summary["missing_labels"] == 1
        rows = _read_csv_rows(summary["csv_path"])
        assert rows[0]["label"] == ""

    def test_external_labels_csv_resolves_label(self, tmp_path):
        reports = tmp_path / "reports"
        reports.mkdir()
        sha = "c" * 64
        _write_report(str(reports), sha)
        labels_csv = tmp_path / "labels.csv"
        labels_csv.write_text(f"sha256,label\n{sha},1\n")

        out = tmp_path / "dataset"
        summary = DatasetBuilder(str(reports), labels_csv=str(labels_csv),
                                  output_dir=str(out), write_parquet=False).build()
        assert summary["missing_labels"] == 0
        rows = _read_csv_rows(summary["csv_path"])
        assert rows[0]["label"] == "1"


class TestDuplicateSamples:
    def test_duplicate_sha256_detected(self, tmp_path):
        reports = tmp_path / "reports"
        reports.mkdir()
        sha = "d" * 64
        _write_report(str(reports), sha, label=1)
        # second file, same sha256 inside, different filename on disk
        path2 = reports / "duplicate_copy.json"
        with open(path2, "w") as fh:
            json.dump(_report(sha, label=1), fh)

        out = tmp_path / "dataset"
        summary = DatasetBuilder(str(reports), output_dir=str(out), write_parquet=False).build()

        assert summary["rows"] == 2
        assert summary["duplicate_samples"] == 1
        with open(summary["quality_report_path"]) as fh:
            quality = json.load(fh)
        assert sha in quality["duplicate_samples"]["sha256"]


class TestSchemaValidation:
    def test_report_missing_required_sections_is_flagged(self, tmp_path):
        reports = tmp_path / "reports"
        reports.mkdir()
        bad = {"file_info": {"name": "x.exe"}}  # missing static_analysis/pe_analysis/threat_intel
        with open(reports / "incomplete.json", "w") as fh:
            json.dump(bad, fh)

        out = tmp_path / "dataset"
        summary = DatasetBuilder(str(reports), output_dir=str(out), write_parquet=False).build()

        # still processed (partial data beats no data)...
        assert summary["rows"] == 1
        assert summary["invalid_schema_files"] == 1
        with open(summary["quality_report_path"]) as fh:
            quality = json.load(fh)
        assert quality["schema_validation"]["reports_missing_required_keys"] == 1


class TestFeatureConsistency:
    def test_reports_with_full_feature_set_have_no_consistency_issues(self, tmp_path):
        reports = tmp_path / "reports"
        reports.mkdir()
        sha = "e" * 64
        # Use the real Phase 4 extractor so the feature set is authoritative.
        from feature_engineering import extract_features
        report = _report(sha, label=0)
        report["features"] = extract_features(report)
        with open(reports / f"{sha}.json", "w") as fh:
            json.dump(report, fh)

        out = tmp_path / "dataset"
        summary = DatasetBuilder(str(reports), output_dir=str(out), write_parquet=False).build()
        with open(summary["quality_report_path"]) as fh:
            quality = json.load(fh)
        assert quality["feature_consistency"]["issues"] == []

    def test_report_with_partial_features_is_flagged(self, tmp_path):
        reports = tmp_path / "reports"
        reports.mkdir()
        sha = "f" * 64
        report = _report(sha, label=0)
        report["features"] = {"has_pe": True}  # deliberately incomplete
        with open(reports / f"{sha}.json", "w") as fh:
            json.dump(report, fh)

        out = tmp_path / "dataset"
        summary = DatasetBuilder(str(reports), output_dir=str(out), write_parquet=False).build()
        with open(summary["quality_report_path"]) as fh:
            quality = json.load(fh)
        assert len(quality["feature_consistency"]["issues"]) == 1


class TestStatisticsGeneration:
    def test_statistics_are_computed_correctly(self, tmp_path):
        reports = tmp_path / "reports"
        reports.mkdir()
        _write_report(str(reports), "1" * 64, label=0, malicious=False, entropy=4.0, imports=5, yara=0, file_size=1000)
        _write_report(str(reports), "2" * 64, label=1, malicious=True, entropy=7.9, imports=200, yara=5, file_size=3000)

        out = tmp_path / "dataset"
        summary = DatasetBuilder(str(reports), output_dir=str(out), write_parquet=False).build()
        with open(summary["statistics_path"]) as fh:
            stats = json.load(fh)

        assert stats["total_samples"] == 2
        assert stats["benign_count"] == 1
        assert stats["malware_count"] == 1
        assert stats["class_ratio"]["benign"] == 0.5
        assert stats["class_ratio"]["malware"] == 0.5
        assert stats["average_entropy"] == pytest.approx((4.0 + 7.9) / 2, rel=1e-3)
        assert stats["average_imports"] == pytest.approx((5 + 200) / 2, rel=1e-3)
        assert stats["average_yara_matches"] == pytest.approx((0 + 5) / 2, rel=1e-3)
        assert stats["average_file_size"] == pytest.approx((1000 + 3000) / 2, rel=1e-3)
        assert stats["dataset_size_bytes"] > 0


class TestCsvOutput:
    def test_csv_has_stable_priority_column_order(self, tmp_path):
        reports = tmp_path / "reports"
        reports.mkdir()
        _write_report(str(reports), "9" * 64, label=1)
        out = tmp_path / "dataset"
        summary = DatasetBuilder(str(reports), output_dir=str(out), write_parquet=False).build()

        with open(summary["csv_path"], newline="") as fh:
            header = next(csv.reader(fh))
        assert header[0] == "sha256"
        assert "label" in header[:6]

    def test_no_nested_json_in_any_csv_cell(self, tmp_path):
        reports = tmp_path / "reports"
        reports.mkdir()
        _write_report(str(reports), "8" * 64, label=0)
        out = tmp_path / "dataset"
        summary = DatasetBuilder(str(reports), output_dir=str(out), write_parquet=False).build()
        rows = _read_csv_rows(summary["csv_path"])
        for row in rows:
            for value in row.values():
                assert not value.strip().startswith("{")
                assert not value.strip().startswith("[")

    def test_repo_produces_no_duplicate_columns(self, tmp_path):
        reports = tmp_path / "reports"
        reports.mkdir()
        _write_report(str(reports), "7" * 64, label=0)
        out = tmp_path / "dataset"
        summary = DatasetBuilder(str(reports), output_dir=str(out), write_parquet=False).build()
        with open(summary["csv_path"], newline="") as fh:
            header = next(csv.reader(fh))
        assert len(header) == len(set(header))


class TestLargeDataset:
    def test_handles_thousand_reports_streaming(self, tmp_path):
        reports = tmp_path / "reports"
        reports.mkdir()
        n = 1000
        for i in range(n):
            sha = f"{i:064d}"
            _write_report(
                str(reports), sha,
                label=(i % 2), malicious=bool(i % 2), entropy=3.0 + (i % 5),
                imports=i % 50, yara=i % 3, file_size=1000 + i,
            )
        out = tmp_path / "dataset"
        summary = DatasetBuilder(str(reports), output_dir=str(out), write_parquet=False).build()

        assert summary["rows"] == n
        assert summary["duplicate_samples"] == 0
        rows = _read_csv_rows(summary["csv_path"])
        assert len(rows) == n
        with open(summary["statistics_path"]) as fh:
            stats = json.load(fh)
        assert stats["total_samples"] == n
        assert stats["benign_count"] == n // 2
        assert stats["malware_count"] == n // 2

    def test_spool_file_is_cleaned_up(self, tmp_path):
        reports = tmp_path / "reports"
        reports.mkdir()
        _write_report(str(reports), "6" * 64, label=0)
        out = tmp_path / "dataset"
        DatasetBuilder(str(reports), output_dir=str(out), write_parquet=False).build()
        leftover_spools = [f for f in os.listdir(out) if f.startswith(".spool_")]
        assert leftover_spools == []


class TestCliEntryPoint:
    def test_main_runs_end_to_end(self, tmp_path):
        reports = tmp_path / "reports"
        reports.mkdir()
        _write_report(str(reports), "5" * 64, label=1)
        out = tmp_path / "dataset"

        import dataset_builder
        rc = dataset_builder.main([
            "--reports", str(reports), "--output", str(out), "--no-parquet",
        ])
        assert rc == 0
        assert os.path.isfile(out / "malware_dataset.csv")
        assert os.path.isfile(out / "dataset_statistics.json")
        assert os.path.isfile(out / "dataset_quality_report.json")
