"""
Tests — Individual component verification:
  HashCalculator, StringExtractor, PEParser (MZ-header detection), FileAnalyzer
"""

from __future__ import annotations

import hashlib
import os
import struct
import sys

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, REPO_ROOT)

import pytest
from hash_calculator import HashCalculator
from string_extractor import StringExtractor
from pe_parser import PEParser
from file_analyzer import FileAnalyzer


# ── HashCalculator ────────────────────────────────────────────────────────────

class TestHashCalculator:
    @pytest.fixture
    def sample_file(self, tmp_path):
        p = tmp_path / "sample.bin"
        p.write_bytes(b"raven malware analysis test data")
        return str(p)

    def test_md5_correct(self, sample_file):
        expected = hashlib.md5(open(sample_file, "rb").read()).hexdigest()
        result   = HashCalculator(sample_file).calculate_hashes()
        assert result["md5"] == expected

    def test_sha1_correct(self, sample_file):
        expected = hashlib.sha1(open(sample_file, "rb").read()).hexdigest()
        result   = HashCalculator(sample_file).calculate_hashes()
        assert result["sha1"] == expected

    def test_sha256_correct(self, sample_file):
        expected = hashlib.sha256(open(sample_file, "rb").read()).hexdigest()
        result   = HashCalculator(sample_file).calculate_hashes()
        assert result["sha256"] == expected

    def test_all_three_present(self, sample_file):
        result = HashCalculator(sample_file).calculate_hashes()
        assert "md5"    in result
        assert "sha1"   in result
        assert "sha256" in result


# ── StringExtractor ───────────────────────────────────────────────────────────

class TestStringExtractor:
    @pytest.fixture
    def text_file(self, tmp_path):
        p = tmp_path / "strings.txt"
        content = b"http://evil.com\nevil@attacker.ru\n192.168.1.1\nhello world"
        p.write_bytes(content)
        return str(p)

    def test_strings_extracted(self, text_file):
        strings = StringExtractor(text_file).extract()
        assert isinstance(strings, list)
        assert len(strings) > 0

    def test_url_in_strings(self, text_file):
        strings = StringExtractor(text_file).extract()
        combined = "\n".join(strings)
        assert "evil.com" in combined or "http://" in combined


# ── PEParser signature-based detection ───────────────────────────────────────

def _make_minimal_pe(path: str) -> None:
    """Write a minimal valid-enough PE to trigger MZ detection."""
    with open(path, "wb") as f:
        f.write(b"MZ")
        f.write(b"\x90\x00")
        f.write(b"\x00" * 56)
        f.write(struct.pack("<I", 64))   # e_lfanew at offset 60
        f.write(b"PE\x00\x00")
        f.write(b"\x4c\x01")            # IMAGE_FILE_MACHINE_I386
        f.write(b"\x00\x00")            # number of sections
        f.write(b"\x00" * 12)
        f.write(b"\xe0\x00")            # size of optional header
        f.write(b"\x02\x01")            # characteristics
        # Minimal optional header
        f.write(b"\x0b\x01")            # PE32 magic
        f.write(b"\x00" * 94)


class TestPEParser:
    def test_mz_header_accepted_any_extension(self, tmp_path):
        """PEParser v3.0 uses signature-based detection — .bin extension must work."""
        pe_path = str(tmp_path / "malware.bin")
        _make_minimal_pe(pe_path)
        # Should not raise ValueError about extension
        parser = PEParser(pe_path)
        try:
            parser._validate_file()
        except ValueError as exc:
            # Only acceptable ValueError is if the PE format itself is bad,
            # NOT an extension rejection
            assert "extension" not in str(exc).lower(), (
                f"Extension check incorrectly rejected .bin file: {exc}"
            )

    def test_non_mz_file_rejected(self, tmp_path):
        """A file without MZ header must always raise ValueError."""
        f = tmp_path / "fake.exe"
        f.write_bytes(b"ELF\x02" + b"\x00" * 100)
        with pytest.raises(ValueError, match="MZ|signature|not a PE"):
            PEParser(str(f)).parse()

    def test_missing_file_raises(self):
        with pytest.raises(FileNotFoundError):
            PEParser("/tmp/__nonexistent_raven__.exe").parse()


# ── FileAnalyzer ──────────────────────────────────────────────────────────────

class TestFileAnalyzer:
    @pytest.fixture
    def text_file(self, tmp_path):
        p = tmp_path / "test.txt"
        p.write_bytes(b"hello world test content for analysis")
        return str(p)

    def test_analyze_returns_dict(self, text_file):
        result = FileAnalyzer(text_file).analyze()
        assert isinstance(result, dict)

    def test_entropy_populated(self, text_file):
        result = FileAnalyzer(text_file).analyze()
        assert "entropy" in result
        assert isinstance(result["entropy"], float)
        assert result["entropy"] > 0

    def test_is_pe_false_for_text(self, text_file):
        result = FileAnalyzer(text_file).analyze()
        assert result.get("is_pe") is False

    def test_pe_detection_from_signature(self, tmp_path):
        """FileAnalyzer must detect PE from MZ header, not extension."""
        p = tmp_path / "renamed.doc"
        p.write_bytes(b"MZ" + b"\x00" * 100)
        result = FileAnalyzer(str(p)).analyze()
        assert result.get("is_pe") is True
