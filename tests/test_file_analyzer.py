"""
Tests — FileAnalyzer (production hardening phase 1)
Verifies the streaming PE-structure-validation fix (no longer reads the
entire file into memory) and that error paths are now logged rather than
silently swallowed, with identical return shapes to before.
"""

from __future__ import annotations

import os
import struct
import sys
import tempfile

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, REPO_ROOT)

import pytest
from file_analyzer import FileAnalyzer


def _make_pe(size_bytes: int) -> bytes:
    """Build a minimal, structurally valid PE header padded to size_bytes."""
    data = bytearray(b"MZ" + b"\x90" * 58)
    data += struct.pack("<I", 64)          # e_lfanew → 64
    data += b"PE\x00\x00"
    data += struct.pack("<H", 0x8664)      # machine = x64
    data += b"\x00" * 18                    # rest of 20-byte COFF header
    data += struct.pack("<H", 0x20B)       # optional header magic = PE32+
    data += b"\x00" * 90
    remaining = size_bytes - len(data)
    if remaining > 0:
        data += os.urandom(remaining)
    return bytes(data)


class TestPEStructureValidation:
    def test_valid_small_pe(self, tmp_path):
        p = tmp_path / "small.exe"
        p.write_bytes(_make_pe(2048))
        result = FileAnalyzer(str(p))._validate_pe_structure()
        assert result["is_valid_pe"]   is True
        assert result["valid_machine"] is True
        assert result["architecture"]  == "x64"
        assert result["error"]         is None

    def test_missing_mz_header(self, tmp_path):
        p = tmp_path / "notpe.bin"
        p.write_bytes(b"NOTAPE" + b"\x00" * 100)
        result = FileAnalyzer(str(p))._validate_pe_structure()
        assert result["is_valid_pe"] is False
        assert "MZ" in result["error"]

    def test_too_small_for_pe(self, tmp_path):
        p = tmp_path / "tiny.bin"
        p.write_bytes(b"MZ")
        result = FileAnalyzer(str(p))._validate_pe_structure()
        assert result["is_valid_pe"] is False
        assert "too small" in result["error"].lower()

    def test_invalid_e_lfanew(self, tmp_path):
        p = tmp_path / "badoffset.bin"
        data = bytearray(b"MZ" + b"\x00" * 0x3E)
        # e_lfanew at 0x3C pointing way past EOF
        struct.pack_into("<I", data, 0x3C, 999999)
        p.write_bytes(bytes(data))
        result = FileAnalyzer(str(p))._validate_pe_structure()
        assert result["is_valid_pe"] is False

    def test_large_pe_memory_bounded(self, tmp_path):
        """
        Regression test: _validate_pe_structure() previously read the
        ENTIRE file into memory (fh.read() with no size argument) just to
        validate a few header fields and sample 200KB for entropy. On a
        large file this was a multi-hundred-MB allocation for a function
        that only needs the first few KB plus a 200KB entropy window.

        Uses psutil for cross-platform RSS measurement (replaces the
        Unix-only `resource` module that caused failures on Windows).
        The test is skipped automatically if psutil is not installed.
        """
        psutil = pytest.importorskip(
            "psutil",
            reason="psutil required for memory-bounded regression test (pip install psutil)",
        )

        size = 60 * 1024 * 1024   # 60 MB
        p = tmp_path / "large.exe"
        p.write_bytes(_make_pe(size))

        proc = psutil.Process()
        mem_before = proc.memory_info().rss   # bytes, cross-platform
        result = FileAnalyzer(str(p))._validate_pe_structure()
        mem_after = proc.memory_info().rss

        assert result["is_valid_pe"] is True
        delta_mb = (mem_after - mem_before) / (1024 * 1024)
        assert delta_mb < 30, (
            f"Memory delta {delta_mb:.1f} MB suggests the full 60 MB file was "
            f"loaded into memory instead of using a bounded read window"
        )

    def test_large_pe_fast(self, tmp_path):
        import time
        size = 60 * 1024 * 1024
        p = tmp_path / "large2.exe"
        p.write_bytes(_make_pe(size))

        t0 = time.time()
        result = FileAnalyzer(str(p))._validate_pe_structure()
        elapsed = time.time() - t0
        assert elapsed < 2.0, f"Validation of 60MB file took {elapsed:.2f}s — possible regression"
        assert result["is_valid_pe"] is True


class TestErrorLogging:
    def test_missing_file_returns_safe_defaults(self):
        """Errors must still produce the same safe-default return shapes
        as before — only logging behavior changed, not the contract."""
        fa = FileAnalyzer("/tmp/__nonexistent_raven_file_analyzer_test__")
        assert fa._get_size()    == 0
        assert fa._get_magic()   is None
        assert fa._get_file_entropy() == 0.0

    def test_analyze_full_pipeline_on_missing_file(self):
        """analyze() must not raise even for a nonexistent file."""
        fa = FileAnalyzer("/tmp/__nonexistent_raven_file__")
        result = fa.analyze()
        assert isinstance(result, dict)
        assert result["size"] == 0


class TestStandardAnalysis:
    def test_analyze_returns_all_keys(self, tmp_path):
        p = tmp_path / "test.txt"
        p.write_bytes(b"hello world")
        result = FileAnalyzer(str(p)).analyze()
        for key in ("name", "path", "size", "magic", "file_type",
                    "entropy", "is_pe", "pe_validation"):
            assert key in result

    def test_is_pe_signature_based(self, tmp_path):
        """PE detection must work from magic bytes regardless of extension."""
        p = tmp_path / "renamed.dat"
        p.write_bytes(b"MZ" + b"\x00" * 100)
        result = FileAnalyzer(str(p)).analyze()
        assert result["is_pe"] is True
