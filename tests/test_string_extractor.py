"""
Tests — StringExtractor v3.0 (production hardening phase 1)
Verifies mmap-based streaming correctness, the _MAX_STRINGS cap and
truncation reporting, and backward-compatible extract() behavior.
"""

from __future__ import annotations

import os
import sys
import random
import string
import tempfile

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, REPO_ROOT)

import pytest
from string_extractor import StringExtractor, _MAX_STRINGS


class TestBackwardCompatibility:
    def test_extract_returns_list(self, tmp_path):
        """extract() must still return a plain List[str] — not a tuple —
        for full backward compatibility with existing callers."""
        p = tmp_path / "sample.txt"
        p.write_bytes(b"hello world\nC:\\Windows\\System32\\evil.exe")
        result = StringExtractor(str(p)).extract()
        assert isinstance(result, list)
        assert all(isinstance(s, str) for s in result)

    def test_ascii_strings_extracted(self, tmp_path):
        p = tmp_path / "ascii.bin"
        p.write_bytes(b"http://evil.com/payload\x00\x01\x02randomjunk")
        strings = StringExtractor(str(p)).extract()
        assert any("evil.com" in s for s in strings)

    def test_unicode_strings_extracted(self, tmp_path):
        p = tmp_path / "wide.bin"
        content = "wide string test".encode("utf-16-le")
        p.write_bytes(content)
        strings = StringExtractor(str(p)).extract()
        assert any("wide string" in s for s in strings)

    def test_empty_file(self, tmp_path):
        p = tmp_path / "empty.bin"
        p.write_bytes(b"")
        strings = StringExtractor(str(p)).extract()
        assert strings == []

    def test_min_length_respected(self, tmp_path):
        p = tmp_path / "short.bin"
        p.write_bytes(b"ab\x00cd\x00longer_string_here")
        strings = StringExtractor(str(p), min_length=4).extract()
        assert "ab" not in strings
        assert any("longer_string_here" in s for s in strings)


class TestTruncationAndMetadata:
    def test_extract_with_metadata_returns_tuple(self, tmp_path):
        p = tmp_path / "small.bin"
        p.write_bytes(b"hello world testing")
        strings, truncated = StringExtractor(str(p)).extract_with_metadata()
        assert isinstance(strings, list)
        assert truncated is False

    def test_not_truncated_under_cap(self, tmp_path):
        p = tmp_path / "small2.bin"
        p.write_bytes(b"a few distinct strings here for testing purposes")
        strings, truncated = StringExtractor(str(p)).extract_with_metadata()
        assert truncated is False
        assert len(strings) < _MAX_STRINGS

    def test_truncated_when_cap_exceeded(self, tmp_path, monkeypatch):
        """
        Use a small cap (monkeypatched) to verify truncation triggers
        without needing to generate a multi-hundred-thousand-string file.
        """
        import string_extractor
        monkeypatch.setattr(string_extractor, "_MAX_STRINGS", 50)

        random.seed(1)
        chunks = [
            "".join(random.choices(string.ascii_letters, k=10)).encode()
            for _ in range(200)
        ]
        content = b"\x00".join(chunks)
        p = tmp_path / "many.bin"
        p.write_bytes(content)

        strings, truncated = StringExtractor(str(p)).extract_with_metadata()
        assert truncated is True
        assert len(strings) == 50

    def test_deduplication(self, tmp_path):
        p = tmp_path / "dup.bin"
        # Same string repeated — should only appear once in output
        p.write_bytes(b"repeated_string\x00repeated_string\x00repeated_string")
        strings, _ = StringExtractor(str(p)).extract_with_metadata()
        assert strings.count("repeated_string") == 1


class TestMemoryEfficiency:
    def test_large_file_uses_mmap_not_full_read(self, tmp_path):
        """
        Regression test: extraction should not require allocating the
        entire file content in a separate Python bytes object when mmap
        is available. We can't easily assert mmap was used directly, but
        we can assert the operation completes quickly and doesn't allocate
        memory disproportionate to the file size.

        Uses psutil for cross-platform RSS measurement (replaces the
        Unix-only `resource` module that caused failures on Windows).
        RSS check is skipped automatically if psutil is not installed;
        the timing and correctness assertions always run.
        """
        import time

        content = os.urandom(15 * 1024 * 1024)   # 15 MB of random bytes
        # Sprinkle in some real strings so extraction has actual work to do
        content = content[:1000] + b"http://test.example/path\x00" + content[1000:]
        p = tmp_path / "large.bin"
        p.write_bytes(content)

        # ── Optional RSS measurement ──────────────────────────────────────────
        try:
            import psutil
            proc = psutil.Process()
            mem_before = proc.memory_info().rss
        except ImportError:
            proc = None
            mem_before = 0

        t0 = time.time()
        strings, truncated = StringExtractor(str(p)).extract_with_metadata()
        elapsed = time.time() - t0

        # ── Timing assertion (always runs) ────────────────────────────────────
        assert elapsed < 10.0, f"Extraction took {elapsed:.2f}s — possible regression"

        # ── Correctness assertion (always runs) ───────────────────────────────
        assert any("test.example" in s for s in strings)

        # ── Memory assertion (runs only when psutil is available) ─────────────
        if proc is not None:
            mem_after = proc.memory_info().rss
            delta_mb = (mem_after - mem_before) / (1024 * 1024)
            assert delta_mb < 30, (
                f"Memory delta {delta_mb:.1f} MB suggests the full 15 MB file was "
                f"read into memory rather than accessed via mmap"
            )


class TestStringScoring:
    """Sanity checks that scoring logic (unchanged in this hardening pass)
    still works correctly against the new extraction path."""

    def test_analyze_string_quality_basic(self, tmp_path):
        p = tmp_path / "mixed.bin"
        p.write_bytes(b"C:\\Windows\\System32\\normal.dll\x00short")
        extractor = StringExtractor(str(p))
        strings = extractor.extract()
        analysis = extractor.analyze_string_quality(strings)
        assert "total" in analysis
        assert "obfuscated_ratio" in analysis
        assert "likely_obfuscated" in analysis
        assert analysis["total"] == len(strings)

    def test_empty_strings_list(self, tmp_path):
        p = tmp_path / "x.bin"
        p.write_bytes(b"")
        extractor = StringExtractor(str(p))
        analysis = extractor.analyze_string_quality([])
        assert analysis["total"] == 0
        assert analysis["likely_obfuscated"] is False
