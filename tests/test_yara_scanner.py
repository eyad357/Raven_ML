"""
Tests — YARA Scanner
Verifies rule loading, compilation, match detection, metadata/tag/string
preservation, and integration with the pipeline's extended_iocs structure.
"""

from __future__ import annotations

import os
import tempfile
import pytest

# Run tests from the repo root so all relative imports work
REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
import sys
sys.path.insert(0, REPO_ROOT)

from yara_scanner import YaraScanner, _format_matches, _safe_bytes, _CACHE

YARA_DIR = os.path.join(REPO_ROOT, "yara")


# ── Fixtures ──────────────────────────────────────────────────────────────────

@pytest.fixture(scope="module")
def scanner():
    s = YaraScanner(YARA_DIR)
    s.load_rules()
    return s


@pytest.fixture
def ps_file(tmp_path):
    """A file that triggers GEN_PowerShell."""
    p = tmp_path / "test.bat"
    p.write_bytes(b"powershell -ep bypass -w hidden -enc dGVzdA==")
    return str(p)


@pytest.fixture
def clean_file(tmp_path):
    """A plain text file that should not trigger any rules."""
    p = tmp_path / "clean.txt"
    p.write_bytes(b"hello world this is a harmless test file")
    return str(p)


# ── Rule loading tests ────────────────────────────────────────────────────────

class TestRuleLoading:
    def test_rules_loaded(self, scanner):
        info = scanner.get_rule_info()
        assert info["loaded_rules"] > 0, "Expected at least one loaded rule"

    def test_azorult_skipped(self, scanner):
        """MALW_AZORULT.yar uses pe.sync which was removed — must be in failed list."""
        failed = scanner.get_rule_info()["failed_rule_files"]
        names = [f.split(":")[0] for f in failed]
        assert any("AZORULT" in n for n in names), (
            "MALW_AZORULT.yar should appear in failed_rule_files due to invalid field 'sync'"
        )

    def test_elf_rules_load(self, scanner):
        """ELF rules that depend on is__elf (from 000_common_rules) must load."""
        info   = scanner.get_rule_info()
        failed = "\n".join(info["failed_rule_files"])
        # None of the is__elf failures should remain; they should be fixed by preamble
        assert "is__elf" not in failed, (
            "is__elf rules still failing — common_source preamble not applied correctly"
        )

    def test_cache_is_populated(self):
        assert _CACHE.loaded_count > 0

    def test_warm_cache_returns_stats(self):
        info = YaraScanner.warm_cache(YARA_DIR)
        assert "loaded_rules" in info
        assert "failed_rules" in info
        assert info["loaded_rules"] > 0


# ── Scanning tests ────────────────────────────────────────────────────────────

class TestScanning:
    def test_powershell_detected(self, scanner, ps_file):
        result = scanner.scan_file(ps_file)
        assert result["status"] == "completed"
        assert result["match_count"] >= 1
        rules = [m["rule_name"] for m in result["matches"]]
        assert "GEN_PowerShell" in rules, (
            f"Expected GEN_PowerShell in matches, got: {rules}"
        )

    def test_clean_file_no_matches(self, scanner, clean_file):
        result = scanner.scan_file(clean_file)
        assert result["status"] == "completed"
        assert result["match_count"] == 0

    def test_result_has_required_fields(self, scanner, ps_file):
        result = scanner.scan_file(ps_file)
        for field in ("file_path", "file_name", "file_size", "file_hash",
                      "match_count", "matches", "scan_duration_ms",
                      "rules_loaded", "status"):
            assert field in result, f"Missing field: {field}"

    def test_match_has_required_fields(self, scanner, ps_file):
        result  = scanner.scan_file(ps_file)
        match   = result["matches"][0]
        for field in ("rule_name", "namespace", "tags", "meta",
                      "severity", "strings_matched", "match_count"):
            assert field in match, f"Missing match field: {field}"

    def test_string_match_has_offset_identifier_value(self, scanner, ps_file):
        result = scanner.scan_file(ps_file)
        match  = result["matches"][0]
        assert len(match["strings_matched"]) > 0, "Expected at least one matched string"
        sm = match["strings_matched"][0]
        assert "offset"     in sm
        assert "identifier" in sm
        assert "value"      in sm
        assert isinstance(sm["offset"],     int)
        assert isinstance(sm["identifier"], str)
        assert isinstance(sm["value"],      str)

    def test_powershell_offset_is_zero(self, scanner, ps_file):
        """$s1 = 'powershell' appears at offset 0 in our test file."""
        result = scanner.scan_file(ps_file)
        match  = result["matches"][0]
        s1 = next(
            (s for s in match["strings_matched"] if s["identifier"] == "$s1"),
            None,
        )
        assert s1 is not None, "$s1 (powershell) not in matched strings"
        assert s1["offset"] == 0

    def test_rule_name_preserved(self, scanner, ps_file):
        result = scanner.scan_file(ps_file)
        match  = result["matches"][0]
        assert match["rule_name"] == "GEN_PowerShell"

    def test_file_not_found_raises(self, scanner):
        with pytest.raises(FileNotFoundError):
            scanner.scan_file("/tmp/__nonexistent_raven_test_file__.exe")

    def test_scan_duration_populated(self, scanner, ps_file):
        result = scanner.scan_file(ps_file)
        assert result["scan_duration_ms"] > 0

    def test_file_hash_is_sha256(self, scanner, ps_file):
        result = scanner.scan_file(ps_file)
        assert len(result["file_hash"]) == 64
        assert all(c in "0123456789abcdef" for c in result["file_hash"])

    def test_multiple_files(self, scanner, ps_file, clean_file):
        results = scanner.scan_files([ps_file, clean_file])
        assert len(results) == 2
        hits = [r["match_count"] for r in results]
        assert hits[0] >= 1    # ps_file
        assert hits[1] == 0    # clean_file


# ── Rule validation ───────────────────────────────────────────────────────────

class TestRuleValidation:
    def test_valid_rule(self):
        r = YaraScanner.validate_rule_syntax(
            'rule test { strings: $a = "hello" condition: $a }'
        )
        assert r["valid"] is True
        assert r["error"] is None

    def test_invalid_rule(self):
        r = YaraScanner.validate_rule_syntax("rule bad { condition: THIS_IS_NOT_VALID }")
        assert r["valid"] is False
        assert r["error"]


# ── _safe_bytes helper ────────────────────────────────────────────────────────

class TestSafeBytes:
    def test_printable(self):
        assert _safe_bytes(b"hello") == "hello"

    def test_non_printable_escaped(self):
        result = _safe_bytes(b"\x00\x01")
        assert "\\x00" in result
        assert "\\x01" in result

    def test_empty(self):
        assert _safe_bytes(b"") == ""

    def test_truncated(self):
        long = b"a" * 300
        result = _safe_bytes(long, max_len=10)
        assert "+" in result   # truncation marker
