"""
Raven Malware Engine — Hash Calculator
========================================
Computes MD5, SHA-1, and SHA-256 hashes for a given file.
Includes retry logic to handle Windows file-locking (Errno 22 / Errno 13).
"""

import hashlib
import logging
import os
import time
from typing import Dict

logger = logging.getLogger(__name__)

_CHUNK_SIZE  = 8192          # bytes read per iteration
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

        Raises
        ------
        FileNotFoundError  — if the file does not exist.
        OSError            — if the file cannot be read after all retries.
        """
        if not os.path.exists(self.file_path):
            raise FileNotFoundError(f"File not found: {self.file_path}")

        md5    = hashlib.md5()
        sha1   = hashlib.sha1()
        sha256 = hashlib.sha256()

        data = self._read_with_retry()

        # Single pass — update all hashers from the same buffer
        for i in range(0, len(data), _CHUNK_SIZE):
            chunk = data[i:i + _CHUNK_SIZE]
            md5.update(chunk)
            sha1.update(chunk)
            sha256.update(chunk)

        result = {
            "md5":    md5.hexdigest(),
            "sha1":   sha1.hexdigest(),
            "sha256": sha256.hexdigest(),
        }
        logger.info(
            "Hashes calculated — sha256: %s", result["sha256"]
        )
        return result

    # ── Private ───────────────────────────────────────────────────────────────

    def _read_with_retry(self) -> bytes:
        """
        Read the entire file, retrying on transient OS errors (Windows
        file-lock race conditions after upload / AV scan).
        """
        for attempt in range(1, _MAX_RETRIES + 1):
            try:
                with open(self.file_path, "rb") as fh:
                    return fh.read()
            except OSError as exc:
                if attempt < _MAX_RETRIES:
                    logger.warning(
                        "File read attempt %d/%d failed (%s) — retrying in %.1fs",
                        attempt, _MAX_RETRIES, exc, _RETRY_DELAY,
                    )
                    time.sleep(_RETRY_DELAY)
                else:
                    raise
        # Unreachable, but satisfies type checkers
        raise OSError("Failed to read file after maximum retries.")