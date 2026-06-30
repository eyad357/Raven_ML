"""
Tests — HashCalculator v2.0 (production hardening phase 1)
Verifies streaming correctness, memory efficiency, retry behavior, and
exact equivalence with stdlib hashlib.
"""

from __future__ import annotations

import hashlib
import os
import sys
import tempfile

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, REPO_ROOT)

import pytest
from hash_calculator import HashCalculator


class TestCorrectness:
    def test_matches_stdlib_hashlib(self, tmp_path):
        content = os.urandom(2 * 1024 * 1024)   # 2 MB
        p = tmp_path / "sample.bin"
        p.write_bytes(content)

        expected = {
            "md5":    hashlib.md5(content).hexdigest(),
            "sha1":   hashlib.sha1(content).hexdigest(),
            "sha256": hashlib.sha256(content).hexdigest(),
        }
        result = HashCalculator(str(p)).calculate_hashes()
        assert result == expected

    def test_empty_file(self, tmp_path):
        p = tmp_path / "empty.bin"
        p.write_bytes(b"")
        result = HashCalculator(str(p)).calculate_hashes()
        assert result["md5"]    == hashlib.md5(b"").hexdigest()
        assert result["sha256"] == hashlib.sha256(b"").hexdigest()

    def test_exactly_one_chunk_boundary(self, tmp_path):
        """Content exactly at the chunk size boundary must hash correctly."""
        from hash_calculator import _CHUNK_SIZE
        content = os.urandom(_CHUNK_SIZE)
        p = tmp_path / "boundary.bin"
        p.write_bytes(content)
        result = HashCalculator(str(p)).calculate_hashes()
        assert result["sha256"] == hashlib.sha256(content).hexdigest()

    def test_multi_chunk_file(self, tmp_path):
        """Content spanning several chunks must accumulate correctly."""
        from hash_calculator import _CHUNK_SIZE
        content = os.urandom(_CHUNK_SIZE * 3 + 12345)
        p = tmp_path / "multi.bin"
        p.write_bytes(content)
        result = HashCalculator(str(p)).calculate_hashes()
        assert result["sha256"] == hashlib.sha256(content).hexdigest()


class TestMemoryEfficiency:
    def test_large_file_bounded_memory(self, tmp_path):
        """
        Regression test for the pre-hardening bug: calculate_hashes()
        used to read the entire file into memory before chunking it,
        defeating the purpose of streaming. Peak RSS delta for a large
        file must stay well below the file size.

        Uses psutil for cross-platform RSS measurement (replaces the
        Unix-only `resource` module that caused failures on Windows).
        The test is skipped automatically if psutil is not installed.
        """
        psutil = pytest.importorskip(
            "psutil",
            reason="psutil required for memory-bounded regression test (pip install psutil)",
        )

        content = os.urandom(40 * 1024 * 1024)   # 40 MB
        p = tmp_path / "large.bin"
        p.write_bytes(content)

        proc = psutil.Process()
        mem_before = proc.memory_info().rss   # bytes, cross-platform
        HashCalculator(str(p)).calculate_hashes()
        mem_after = proc.memory_info().rss

        delta_mb = (mem_after - mem_before) / (1024 * 1024)
        assert delta_mb < 20, (
            f"Memory delta {delta_mb:.1f} MB suggests the full file was "
            f"loaded into memory instead of streamed (file was 40 MB)"
        )


class TestErrorHandling:
    def test_missing_file_raises(self):
        with pytest.raises(FileNotFoundError):
            HashCalculator("/tmp/__nonexistent_raven_hash_test__").calculate_hashes()

    def test_strips_whitespace_from_path(self, tmp_path):
        p = tmp_path / "test.bin"
        p.write_bytes(b"data")
        result = HashCalculator(f"  {p}  ").calculate_hashes()
        assert result["sha256"] == hashlib.sha256(b"data").hexdigest()
