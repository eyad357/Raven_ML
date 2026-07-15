import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import pytest

from dataset_validator import DatasetValidator
from label_manager import LabelManager
from sample_registry import SampleRegistry
from feature_engineering import extract_features

SHA_A = "1" * 64
SHA_B = "2" * 64


def _valid_report(sha256: str) -> dict:
    report = {
        "file_info": {
            "name": f"{sha256}.exe", "size": 2048, "path": f"/x/{sha256}.exe",
            "type": "PE32", "entropy": 5.0, "is_pe": True,
            "hashes": {"md5": "a" * 32, "sha1": "b" * 40, "sha256": sha256},
        },
        "static_analysis": {"apis": [], "strings": [], "yara_matches": []},
        "pe_analysis": {"sections": [], "imports": []},
        "threat_intel": {"score": 5, "classification": "BENIGN / LOW RISK"},
        "mitre_attack": {"techniques": []},
    }
    report["features"] = extract_features(report)
    return report


def _write(reports_dir, sha256, report=None):
    report = report or _valid_report(sha256)
    with open(os.path.join(reports_dir, f"{sha256}.json"), "w") as fh:
        json.dump(report, fh)
    return report


class TestCorruptedAndSchema:
    def test_corrupted_json_flagged(self, tmp_path):
        reports = tmp_path / "reports"
        reports.mkdir()
        _write(str(reports), SHA_A)
        (reports / "broken.json").write_text("{not json")
        report = DatasetValidator(str(reports)).run()
        assert report["corrupted_reports"]["count"] == 1
        assert report["total_reports_scanned"] == 2

    def test_missing_required_sections_flagged(self, tmp_path):
        reports = tmp_path / "reports"
        reports.mkdir()
        with open(reports / "incomplete.json", "w") as fh:
            json.dump({"file_info": {}}, fh)
        report = DatasetValidator(str(reports)).run()
        assert report["schema_mismatches"]["count"] == 1


class TestDuplicates:
    def test_duplicate_sha256_detected(self, tmp_path):
        reports = tmp_path / "reports"
        reports.mkdir()
        _write(str(reports), SHA_A)
        rep2 = _valid_report(SHA_A)
        with open(reports / "copy.json", "w") as fh:
            json.dump(rep2, fh)
        report = DatasetValidator(str(reports)).run()
        assert report["duplicate_samples"]["count"] == 1
        assert SHA_A in report["duplicate_samples"]["sha256"]


class TestFeatureConsistency:
    def test_full_feature_set_has_no_issues(self, tmp_path):
        reports = tmp_path / "reports"
        reports.mkdir()
        _write(str(reports), SHA_A)
        report = DatasetValidator(str(reports)).run()
        assert report["feature_count_consistency"]["mismatch_count"] == 0
        assert report["feature_type_consistency"]["mismatch_count"] == 0
        assert report["unexpected_null_values"]["count"] == 0

    def test_missing_features_section_flagged(self, tmp_path):
        reports = tmp_path / "reports"
        reports.mkdir()
        r = _valid_report(SHA_A)
        del r["features"]
        _write(str(reports), SHA_A, report=r)
        report = DatasetValidator(str(reports)).run()
        assert report["missing_features"]["count"] == 1

    def test_wrong_feature_count_flagged(self, tmp_path):
        reports = tmp_path / "reports"
        reports.mkdir()
        r = _valid_report(SHA_A)
        r["features"].pop("has_pe")
        _write(str(reports), SHA_A, report=r)
        report = DatasetValidator(str(reports)).run()
        assert report["feature_count_consistency"]["mismatch_count"] == 1

    def test_feature_type_mismatch_flagged(self, tmp_path):
        reports = tmp_path / "reports"
        reports.mkdir()
        r = _valid_report(SHA_A)
        r["features"]["import_count"] = "not-a-number"  # should be int
        _write(str(reports), SHA_A, report=r)
        report = DatasetValidator(str(reports)).run()
        assert report["feature_type_consistency"]["mismatch_count"] == 1

    def test_null_feature_value_flagged(self, tmp_path):
        reports = tmp_path / "reports"
        reports.mkdir()
        r = _valid_report(SHA_A)
        r["features"]["import_count"] = None
        _write(str(reports), SHA_A, report=r)
        report = DatasetValidator(str(reports)).run()
        assert report["unexpected_null_values"]["count"] == 1

    def test_bool_int_are_compatible_types(self, tmp_path):
        # bool True/False (features like has_pe) vs int 1/0 should not
        # be flagged as a type mismatch -- they're both ML-friendly ints.
        reports = tmp_path / "reports"
        reports.mkdir()
        r = _valid_report(SHA_A)
        r["features"]["has_pe"] = 1  # int instead of bool
        _write(str(reports), SHA_A, report=r)
        report = DatasetValidator(str(reports)).run()
        assert report["feature_type_consistency"]["mismatch_count"] == 0


class TestInvalidHashes:
    def test_bad_sha256_flagged(self, tmp_path):
        reports = tmp_path / "reports"
        reports.mkdir()
        r = _valid_report(SHA_A)
        r["file_info"]["hashes"]["sha256"] = "too-short"
        _write(str(reports), SHA_A, report=r)
        report = DatasetValidator(str(reports)).run()
        assert report["invalid_hashes"]["count"] == 1

    def test_missing_sha256_flagged(self, tmp_path):
        reports = tmp_path / "reports"
        reports.mkdir()
        r = _valid_report(SHA_A)
        r["file_info"]["hashes"]["sha256"] = None
        _write(str(reports), SHA_A, report=r)
        report = DatasetValidator(str(reports)).run()
        assert report["invalid_hashes"]["count"] == 1


class TestLabelAndMetadataIntegration:
    def test_missing_labels_detected_via_label_manager(self, tmp_path):
        reports = tmp_path / "reports"
        reports.mkdir()
        _write(str(reports), SHA_A)
        labels = LabelManager(str(tmp_path / "labels.db"))
        report = DatasetValidator(str(reports), labels=labels).run()
        assert report["missing_labels"]["count"] == 1
        labels.close()

    def test_labeled_sample_not_flagged(self, tmp_path):
        reports = tmp_path / "reports"
        reports.mkdir()
        _write(str(reports), SHA_A)
        labels = LabelManager(str(tmp_path / "labels.db"))
        labels.set_label(SHA_A, "SAFE")
        report = DatasetValidator(str(reports), labels=labels).run()
        assert report["missing_labels"]["count"] == 0
        labels.close()

    def test_missing_metadata_detected_via_registry(self, tmp_path):
        reports = tmp_path / "reports"
        reports.mkdir()
        _write(str(reports), SHA_A)
        registry = SampleRegistry(str(tmp_path / "registry.db"))
        report = DatasetValidator(str(reports), registry=registry).run()
        assert report["missing_metadata"]["count"] == 1
        registry.close()

    def test_registered_sample_not_flagged(self, tmp_path):
        reports = tmp_path / "reports"
        reports.mkdir()
        _write(str(reports), SHA_A)
        registry = SampleRegistry(str(tmp_path / "registry.db"))
        registry.register(SHA_A)
        report = DatasetValidator(str(reports), registry=registry).run()
        assert report["missing_metadata"]["count"] == 0
        registry.close()


class TestOutputFile:
    def test_writes_json_report_to_disk(self, tmp_path):
        reports = tmp_path / "reports"
        reports.mkdir()
        _write(str(reports), SHA_A)
        out = tmp_path / "validation" / "dataset_validation_report.json"
        DatasetValidator(str(reports)).run(output_path=str(out))
        assert out.is_file()
        data = json.loads(out.read_text())
        assert "is_clean" in data

    def test_clean_dataset_is_marked_clean(self, tmp_path):
        reports = tmp_path / "reports"
        reports.mkdir()
        _write(str(reports), SHA_A)
        _write(str(reports), SHA_B)
        report = DatasetValidator(str(reports)).run()
        assert report["is_clean"] is True
