import csv
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import pytest

from label_manager import Label, LabelManager

SHA_A = "a" * 64
SHA_B = "b" * 64
SHA_C = "c" * 64


@pytest.fixture()
def manager(tmp_path):
    mgr = LabelManager(str(tmp_path / "labels.db"))
    yield mgr
    mgr.close()


class TestLabelParsing:
    def test_common_representations(self):
        for v in ("SAFE", "benign", "Clean", "0"):
            assert Label.parse(v) is Label.SAFE
        for v in ("MALWARE", "malicious", "Bad", "1"):
            assert Label.parse(v) is Label.MALWARE
        for v in ("SUSPICIOUS", "grey", "gray"):
            assert Label.parse(v) is Label.SUSPICIOUS
        for v in ("UNKNOWN", "unlabeled", ""):
            assert Label.parse(v) is Label.UNKNOWN
        assert Label.parse(None) is None
        assert Label.parse("totally-invalid-xyz") is None

    def test_to_binary(self):
        assert Label.SAFE.to_binary() == 0
        assert Label.MALWARE.to_binary() == 1
        assert Label.SUSPICIOUS.to_binary() is None
        assert Label.UNKNOWN.to_binary() is None


class TestSetLabel:
    def test_set_new_label(self, manager):
        manager.set_label(SHA_A, "MALWARE", family="RedLine")
        rec = manager.get(SHA_A)
        assert rec.label == "MALWARE"
        assert rec.family == "RedLine"

    def test_set_label_rejects_bad_sha256(self, manager):
        with pytest.raises(ValueError):
            manager.set_label("not-a-hash", "SAFE")

    def test_set_label_rejects_unrecognized_label(self, manager):
        with pytest.raises(ValueError):
            manager.set_label(SHA_A, "TOTALLY_MADE_UP")

    def test_same_label_reapplied_is_noop(self, manager):
        manager.set_label(SHA_A, "SAFE")
        conflict = manager.set_label(SHA_A, "SAFE")
        assert conflict is None
        assert manager.count() == 1

    def test_conflicting_label_without_overwrite_is_rejected(self, manager):
        manager.set_label(SHA_A, "SAFE")
        conflict = manager.set_label(SHA_A, "MALWARE")
        assert conflict is not None
        assert conflict.existing_label == "SAFE"
        assert conflict.incoming_label == "MALWARE"
        # never silently overwritten
        assert manager.get(SHA_A).label == "SAFE"

    def test_conflicting_label_with_overwrite_succeeds(self, manager):
        manager.set_label(SHA_A, "SAFE")
        conflict = manager.set_label(SHA_A, "MALWARE", overwrite=True)
        assert conflict is None
        assert manager.get(SHA_A).label == "MALWARE"

    def test_family_optional(self, manager):
        manager.set_label(SHA_A, "MALWARE")
        assert manager.get(SHA_A).family is None


class TestCsvImport:
    def test_import_adds_new_labels(self, manager, tmp_path):
        csv_path = tmp_path / "labels.csv"
        csv_path.write_text(f"sha256,label,family\n{SHA_A},MALWARE,AgentTesla\n{SHA_B},SAFE,\n")
        result = manager.import_csv(str(csv_path))
        assert result.added == 2
        assert manager.get(SHA_A).label == "MALWARE"
        assert manager.get(SHA_A).family == "AgentTesla"
        assert manager.get(SHA_B).label == "SAFE"

    def test_import_never_maps_by_filename(self, manager, tmp_path):
        csv_path = tmp_path / "labels.csv"
        # No sha256 column at all -- must be rejected as invalid, never
        # fall back to matching by a filename-like column.
        csv_path.write_text("filename,label\nvirus.exe,MALWARE\n")
        result = manager.import_csv(str(csv_path))
        assert result.added == 0
        assert len(result.invalid_rows) == 1

    def test_import_reports_conflicts_without_overwriting(self, manager, tmp_path):
        manager.set_label(SHA_A, "SAFE", source="analyst")
        csv_path = tmp_path / "labels.csv"
        csv_path.write_text(f"sha256,label\n{SHA_A},MALWARE\n")
        result = manager.import_csv(str(csv_path))
        assert len(result.conflicts) == 1
        assert manager.get(SHA_A).label == "SAFE"  # unchanged

    def test_import_overwrite_flag_applies_conflicts(self, manager, tmp_path):
        manager.set_label(SHA_A, "SAFE")
        csv_path = tmp_path / "labels.csv"
        csv_path.write_text(f"sha256,label\n{SHA_A},MALWARE\n")
        result = manager.import_csv(str(csv_path), overwrite=True)
        assert manager.get(SHA_A).label == "MALWARE"

    def test_import_invalid_sha256_row_is_flagged(self, manager, tmp_path):
        csv_path = tmp_path / "labels.csv"
        csv_path.write_text("sha256,label\nnot-a-valid-sha,MALWARE\n")
        result = manager.import_csv(str(csv_path))
        assert result.added == 0
        assert len(result.invalid_rows) == 1

    def test_import_unrecognized_label_flagged(self, manager, tmp_path):
        csv_path = tmp_path / "labels.csv"
        csv_path.write_text(f"sha256,label\n{SHA_A},TOTALLY_UNKNOWN_LABEL\n")
        result = manager.import_csv(str(csv_path))
        assert len(result.invalid_rows) == 1


class TestJsonImport:
    def test_import_json_list(self, manager, tmp_path):
        path = tmp_path / "labels.json"
        path.write_text(json.dumps([
            {"sha256": SHA_A, "label": "MALWARE", "family": "NjRat"},
            {"sha256": SHA_B, "label": "SAFE"},
        ]))
        result = manager.import_json(str(path))
        assert result.added == 2
        assert manager.get(SHA_A).family == "NjRat"

    def test_import_json_wrapped_dict(self, manager, tmp_path):
        path = tmp_path / "labels.json"
        path.write_text(json.dumps({"labels": [{"sha256": SHA_C, "label": "SAFE"}]}))
        result = manager.import_json(str(path))
        assert result.added == 1
        assert manager.get(SHA_C).label == "SAFE"


class TestExcelImport:
    def test_import_excel(self, manager, tmp_path):
        pd = pytest.importorskip("pandas")
        pytest.importorskip("openpyxl")
        path = tmp_path / "labels.xlsx"
        frame = pd.DataFrame([
            {"sha256": SHA_A, "label": "MALWARE", "family": "WannaCry"},
            {"sha256": SHA_B, "label": "SAFE", "family": None},
        ])
        frame.to_excel(path, index=False)
        result = manager.import_excel(str(path))
        assert result.added == 2
        assert manager.get(SHA_A).family == "WannaCry"


class TestReads:
    def test_label_counts(self, manager):
        manager.set_label(SHA_A, "SAFE")
        manager.set_label(SHA_B, "MALWARE")
        manager.set_label(SHA_C, "MALWARE")
        counts = manager.label_counts()
        assert counts["MALWARE"] == 2
        assert counts["SAFE"] == 1

    def test_iter_all(self, manager):
        for i in range(20):
            manager.set_label(f"{i:064d}", "SAFE" if i % 2 else "MALWARE")
        assert len(list(manager.iter_all())) == 20

    def test_get_missing_returns_none(self, manager):
        assert manager.get(SHA_A) is None
