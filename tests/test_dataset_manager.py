import csv
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import pytest

from dataset_manager import DatasetManager
from feature_engineering import extract_features

SHA_MAL = "1" * 64
SHA_SAFE = "2" * 64
SHA_UNK = "3" * 64


def _report(sha256: str, malicious: bool = False) -> dict:
    report = {
        "file_info": {
            "name": f"{sha256}.exe", "size": 4096, "path": f"/x/{sha256}.exe",
            "type": "PE32", "entropy": 6.5 if malicious else 4.0, "is_pe": True,
            "hashes": {"md5": "a" * 32, "sha1": "b" * 40, "sha256": sha256},
        },
        "static_analysis": {"apis": [], "strings": [], "yara_matches": []},
        "pe_analysis": {
            "sections": [{"name": "UPX0", "is_packer_name": malicious}],
            "imports": [],
        },
        "threat_intel": {
            "score": 90 if malicious else 5,
            "classification": "MALICIOUS" if malicious else "BENIGN / LOW RISK",
        },
        "mitre_attack": {"techniques": []},
    }
    report["features"] = extract_features(report)
    return report


def _write_report(reports_dir, sha256, malicious=False):
    with open(os.path.join(reports_dir, f"{sha256}.json"), "w") as fh:
        json.dump(_report(sha256, malicious=malicious), fh)


def _read_csv(path):
    with open(path, newline="") as fh:
        return list(csv.DictReader(fh))


@pytest.fixture()
def env(tmp_path):
    reports = tmp_path / "reports"
    reports.mkdir()
    datasets_root = tmp_path / "datasets"
    return str(reports), str(datasets_root)


class TestFolderScaffolding:
    def test_creates_expected_subfolders(self, env):
        reports_dir, datasets_root = env
        mgr = DatasetManager(reports_dir=reports_dir, datasets_root=datasets_root)
        for sub in ("samples", "labels", "exports", "validation", "reports"):
            assert os.path.isdir(os.path.join(datasets_root, sub))
        mgr.close()


class TestRegistrySync:
    def test_sync_registers_all_samples(self, env):
        reports_dir, datasets_root = env
        _write_report(reports_dir, SHA_MAL, malicious=True)
        _write_report(reports_dir, SHA_SAFE, malicious=False)
        mgr = DatasetManager(reports_dir=reports_dir, datasets_root=datasets_root)
        synced = mgr.sync_registry_from_reports()
        assert synced == 2
        assert mgr.registry.get(SHA_MAL) is not None
        mgr.close()


class TestLabelImport:
    def test_import_labels_csv_and_archive_copy(self, env, tmp_path):
        reports_dir, datasets_root = env
        _write_report(reports_dir, SHA_MAL, malicious=True)
        labels_csv = tmp_path / "labels.csv"
        labels_csv.write_text(f"sha256,label,family\n{SHA_MAL},MALWARE,LokiBot\n")

        mgr = DatasetManager(reports_dir=reports_dir, datasets_root=datasets_root)
        result = mgr.import_labels(str(labels_csv))
        assert result["added"] == 1
        assert mgr.labels.get(SHA_MAL).family == "LokiBot"
        archived = os.path.join(datasets_root, "labels", "labels.csv")
        assert os.path.isfile(archived)
        mgr.close()


class TestBuildDataset:
    def test_build_produces_csv_with_expected_columns(self, env):
        reports_dir, datasets_root = env
        _write_report(reports_dir, SHA_MAL, malicious=True)
        _write_report(reports_dir, SHA_SAFE, malicious=False)

        mgr = DatasetManager(reports_dir=reports_dir, datasets_root=datasets_root)
        mgr.labels.set_label(SHA_MAL, "MALWARE", family="RedLine")
        mgr.labels.set_label(SHA_SAFE, "SAFE")

        summary = mgr.build_dataset(formats=("csv",))
        assert summary["rows"] == 2
        assert os.path.isfile(summary["csv_path"])

        rows = _read_csv(summary["csv_path"])
        header = list(rows[0].keys())
        assert header[0] == "sha256"
        assert "label" in header
        assert "label_binary" in header
        assert any(c.startswith("features_") for c in header)
        # rule-engine outputs must never appear as ML dataset columns
        assert not any("threat_score" in c or "classification" in c for c in header)
        mgr.close()

    def test_label_binary_reflects_ground_truth_not_rule_engine(self, env):
        reports_dir, datasets_root = env
        # Rule engine says benign (score=5) but ground truth says malware.
        _write_report(reports_dir, SHA_SAFE, malicious=False)
        mgr = DatasetManager(reports_dir=reports_dir, datasets_root=datasets_root)
        mgr.labels.set_label(SHA_SAFE, "MALWARE")  # overrides rule engine's opinion
        summary = mgr.build_dataset(formats=("csv",))
        rows = _read_csv(summary["csv_path"])
        row = next(r for r in rows if r["sha256"] == SHA_SAFE)
        assert row["label"] == "MALWARE"
        assert row["label_binary"] == "1"
        mgr.close()

    def test_unlabeled_sample_is_unknown(self, env):
        reports_dir, datasets_root = env
        _write_report(reports_dir, SHA_UNK, malicious=False)
        mgr = DatasetManager(reports_dir=reports_dir, datasets_root=datasets_root)
        summary = mgr.build_dataset(formats=("csv",))
        rows = _read_csv(summary["csv_path"])
        assert rows[0]["label"] == "UNKNOWN"
        assert rows[0]["label_binary"] == ""
        mgr.close()

    def test_no_nested_values_in_csv(self, env):
        reports_dir, datasets_root = env
        _write_report(reports_dir, SHA_MAL, malicious=True)
        mgr = DatasetManager(reports_dir=reports_dir, datasets_root=datasets_root)
        summary = mgr.build_dataset(formats=("csv",))
        rows = _read_csv(summary["csv_path"])
        for row in rows:
            for v in row.values():
                assert not v.strip().startswith("{")
                assert not v.strip().startswith("[")
        mgr.close()

    def test_spool_file_cleaned_up(self, env):
        reports_dir, datasets_root = env
        _write_report(reports_dir, SHA_MAL, malicious=True)
        mgr = DatasetManager(reports_dir=reports_dir, datasets_root=datasets_root)
        mgr.build_dataset(formats=("csv",))
        leftovers = [f for f in os.listdir(mgr.folders.exports) if f.startswith(".spool_")]
        assert leftovers == []
        mgr.close()


class TestFeatureIntegrity:
    def test_features_are_not_recomputed_only_reused(self, env):
        reports_dir, datasets_root = env
        _write_report(reports_dir, SHA_MAL, malicious=True)
        # Corrupt a feature value directly in the stored report to prove
        # the dataset manager reads it verbatim rather than recomputing it.
        path = os.path.join(reports_dir, f"{SHA_MAL}.json")
        with open(path) as fh:
            report = json.load(fh)
        report["features"]["import_count"] = 999999
        with open(path, "w") as fh:
            json.dump(report, fh)

        mgr = DatasetManager(reports_dir=reports_dir, datasets_root=datasets_root)
        summary = mgr.build_dataset(formats=("csv",))
        rows = _read_csv(summary["csv_path"])
        assert rows[0]["features_import_count"] == "999999"
        mgr.close()


class TestStatisticsAndQuality:
    def test_statistics_generation(self, env):
        reports_dir, datasets_root = env
        _write_report(reports_dir, SHA_MAL, malicious=True)
        _write_report(reports_dir, SHA_SAFE, malicious=False)
        mgr = DatasetManager(reports_dir=reports_dir, datasets_root=datasets_root)
        mgr.labels.set_label(SHA_MAL, "MALWARE", family="RedLine")
        mgr.labels.set_label(SHA_SAFE, "SAFE")
        stats = mgr.build_statistics()

        assert stats["total_samples"] == 2
        assert stats["malware_samples"] == 1
        assert stats["benign_samples"] == 1
        assert stats["class_balance"]["malware_ratio"] == 0.5
        assert stats["top_malware_families"][0]["name"] == "RedLine"
        assert stats["average_entropy"] is not None
        mgr.close()

    def test_quality_report_readiness_score_and_warnings(self, env):
        reports_dir, datasets_root = env
        for i in range(10):
            _write_report(reports_dir, f"{i:064d}", malicious=(i < 8))
        mgr = DatasetManager(reports_dir=reports_dir, datasets_root=datasets_root)
        # Only label 2 of 10 -> high missing-label ratio should trigger a warning.
        mgr.labels.set_label(f"{0:064d}", "MALWARE")
        mgr.labels.set_label(f"{9:064d}", "SAFE")

        summary = mgr.run_full_build(formats=("csv",))
        assert 0 <= summary["readiness_score"] <= 100
        with open(summary["quality_report_path"]) as fh:
            quality = json.load(fh)
        assert any("label" in w.lower() for w in quality["warnings"])
        assert quality["recommendations"]
        mgr.close()

    def test_run_full_build_writes_all_reports(self, env):
        reports_dir, datasets_root = env
        _write_report(reports_dir, SHA_MAL, malicious=True)
        mgr = DatasetManager(reports_dir=reports_dir, datasets_root=datasets_root)
        summary = mgr.run_full_build(formats=("csv",))
        assert os.path.isfile(summary["validation_path"])
        assert os.path.isfile(summary["statistics_path"])
        assert os.path.isfile(summary["quality_report_path"])
        assert os.path.isfile(summary["build"]["csv_path"])
        mgr.close()


class TestLargeDatasetSimulation:
    def test_handles_two_thousand_reports(self, env):
        reports_dir, datasets_root = env
        n = 2000
        for i in range(n):
            _write_report(reports_dir, f"{i:064d}", malicious=bool(i % 3 == 0))
        mgr = DatasetManager(reports_dir=reports_dir, datasets_root=datasets_root)
        summary = mgr.build_dataset(formats=("csv",))
        assert summary["rows"] == n
        rows = _read_csv(summary["csv_path"])
        assert len(rows) == n
        mgr.close()


class TestBackwardCompatibility:
    def test_phase51_dataset_builder_still_works(self, env):
        """Phase 5.1's independent dataset_builder.py must be untouched."""
        reports_dir, datasets_root = env
        _write_report(reports_dir, SHA_MAL, malicious=True)

        from dataset_builder import DatasetBuilder
        out = os.path.join(datasets_root, "phase51_output")
        summary = DatasetBuilder(reports_dir, output_dir=out, write_parquet=False).build()
        assert summary["rows"] == 1
        assert os.path.isfile(summary["csv_path"])

    def test_existing_report_json_untouched_by_manager(self, env):
        reports_dir, datasets_root = env
        _write_report(reports_dir, SHA_MAL, malicious=True)
        path = os.path.join(reports_dir, f"{SHA_MAL}.json")
        before = open(path).read()

        mgr = DatasetManager(reports_dir=reports_dir, datasets_root=datasets_root)
        mgr.run_full_build(formats=("csv",))
        mgr.close()

        after = open(path).read()
        assert before == after
