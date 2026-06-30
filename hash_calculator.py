"""
Raven Malware Engine — Hash Calculator
========================================
Computes MD5, SHA-1, and SHA-256 hashes for a given file.
Includes retry logic to handle Windows file-locking (Errno 22 / Errno 13).

v2.0 (production hardening phase 1)
--------------------------------------
PERFORMANCE FIX: previously read the ENTIRE file into a single `bytes`
buffer via `fh.read()`, then iterated over that in-memory buffer in
_CHUNK_SIZE slices to feed the hashers — i.e. it allocated the full file
size in memory specifically to throw away the benefit of chunked hashing.
On the 397MB sample observed in production logs, that's a 397MB
allocation for a function whose entire purpose is to avoid exactly that.

Hashing now streams directly from disk in fixed-size chunks, so peak
memory usage is O(_CHUNK_SIZE) regardless of file size. On retry after a
transient OS error, all three hashers are recreated from scratch and the
read restarts from byte 0 — hashlib digests cannot be partially reset, so
a clean restart is the only correct way to retry a partially-consumed
hash. The returned dict shape and retry semantics observed by callers are
unchanged.
"""

import hashlib
import logging
import os
import time
from typing import Dict

logger = logging.getLogger(__name__)

_CHUNK_SIZE  = 1024 * 1024   # 1 MiB per read — bounds peak memory regardless
                              # of file size while keeping syscall overhead low
_MAX_RETRIES = 5
_RETRY_DELAY = 0.1           # seconds between retries


class HashCalculator:
    """
    Calculates cryptographic hashes for a file.

    Parameters
    ----------
    file_path : str
        Path to the file to hash.
    """

    def __init__(self, file_path: str) -> None:
        self.file_path = file_path.strip()

    # ── Public API ────────────────────────────────────────────────────────────

    def calculate_hashes(self) -> Dict[str, str]:
        """
        Return a dict of {algorithm: hexdigest} for MD5, SHA-1, and SHA-256.

        Streams the file from disk in fixed-size chunks rather than loading
        it fully into memory — peak memory usage is O(_CHUNK_SIZE) regardless
        of file size.

        Raises
        ------
        FileNotFoundError  — if the file does not exist.
        OSError            — if the file cannot be read after all retries.
        """
        if not os.path.exists(self.file_path):
            raise FileNotFoundError(f"File not found: {self.file_path}")

        last_error: Exception = OSError("Failed to read file after maximum retries.")

        for attempt in range(1, _MAX_RETRIES + 1):
            # Fresh hashers every attempt — hashlib digests cannot be
            # partially reset, so a retry after a transient I/O error must
            # restart hashing from byte 0 with clean hasher state.
            md5    = hashlib.md5()
            sha1   = hashlib.sha1()
            sha256 = hashlib.sha256()

            try:
                with open(self.file_path, "rb") as fh:
                    for chunk in iter(lambda: fh.read(_CHUNK_SIZE), b""):
                        md5.update(chunk)
                        sha1.update(chunk)
                        sha256.update(chunk)

                result = {
                    "md5":    md5.hexdigest(),
                    "sha1":   sha1.hexdigest(),
                    "sha256": sha256.hexdigest(),
                }
                logger.info("Hashes calculated — sha256: %s", result["sha256"])
                return result

            except OSError as exc:
                last_error = exc
                if attempt < _MAX_RETRIES:
                    logger.warning(
                        "File read attempt %d/%d failed (%s) — retrying in %.1fs",
                        attempt, _MAX_RETRIES, exc, _RETRY_DELAY,
                    )
                    time.sleep(_RETRY_DELAY)

        logger.error(
            "Hash calculation failed after %d attempts for %s: %s",
            _MAX_RETRIES, self.file_path, last_error,
        )
        raise last_error
