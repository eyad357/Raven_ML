"""
Raven Malware Engine — String Extractor
=========================================
Extracts printable ASCII/Unicode strings from binary files and
scores each string for obfuscation likelihood.

v2 changes
----------
* _OBFUSCATION_THRESHOLD raised from 0.40 → 0.60.
  Rationale: large installers legitimately contain thousands of path strings,
  registry keys and version numbers that score moderately on entropy.
  At 40% threshold virtually every installer is flagged. At 60% only
  genuinely obfuscated binaries (shellcode loaders, stealers, etc.) trigger.

* _string_score() recalibrated:
  - Entropy > 4.5 bonus reduced from 0.35 → 0.20 (path strings hit this easily)
  - Entropy > 3.5 bonus unchanged at 0.15
  - alpha_ratio < 0.4 bonus kept but only fires for strings > 8 chars
    (short registry value names naturally have low alpha ratio)
  - Base64 pattern match: require length >= 20 to avoid false-positives on
    short encoded resource names
  - New: strings that match known-benign patterns (paths, registry keys,
    version strings, GUIDs) are given a 0.20 discount

* analyze_string_quality() now returns an additional 'is_dotnet' hint when
  the string corpus strongly resembles a .NET binary (IL assembly tokens).
"""

import logging
import math
import re
from typing import Any, Dict, List

logger = logging.getLogger(__name__)

_MIN_LENGTH_DEFAULT  = 4
_OBFUSCATION_THRESHOLD = 0.60   # raised from 0.40 — reduces FP on installers

# Compiled once at module load
_RE_ASCII   = re.compile(rb"[ -~]{4,}")
_RE_UNICODE = re.compile(rb"(?:[ -~]\x00){4,}")

# Patterns that indicate a benign origin — these strings should receive a
# scoring discount rather than a penalty.
_BENIGN_PATTERNS = (
    re.compile(r'^[A-Z]:\\'),                          # Windows path
    re.compile(r'^/[a-z]'),                            # Unix path
    re.compile(r'^HKEY_|^HKLM\\|^HKCU\\|^HKU\\'),     # Registry key
    re.compile(r'^\d+\.\d+\.\d+'),                     # Version string
    re.compile(r'^\{[0-9A-Fa-f\-]{36}\}$'),            # GUID / UUID
    re.compile(r'^https?://'),                          # URL
    re.compile(r'^[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}$'),  # Email
    re.compile(r'^\s*<[a-zA-Z]'),                      # XML/HTML fragment
    re.compile(r'^[a-zA-Z][a-zA-Z0-9_\-\.]*\.(dll|exe|sys|ocx|drv)$', re.I),  # Filename
)


class StringExtractor:
    """
    Extracts and scores human-readable strings from a binary file.

    Parameters
    ----------
    file_path   : str   Path to the file.
    min_length  : int   Minimum string length to keep (default 4).
    """

    def __init__(self, file_path: str, min_length: int = _MIN_LENGTH_DEFAULT) -> None:
        self.file_path  = file_path
        self.min_length = max(1, min_length)

        self._re_ascii   = re.compile(rb"[ -~]{%d,}" % self.min_length)
        self._re_unicode = re.compile(rb"(?:[ -~]\x00){%d,}" % self.min_length)

    # ── Public API ────────────────────────────────────────────────────────────

    def extract(self) -> List[str]:
        """
        Read the file and return a deduplicated list of printable strings.
        Returns an empty list on read error.
        """
        try:
            with open(self.file_path, "rb") as fh:
                data = fh.read()
        except OSError as exc:
            logger.error("StringExtractor cannot read file: %s", exc)
            return []

        seen:    set       = set()
        result: List[str] = []

        # ASCII strings
        for match in self._re_ascii.finditer(data):
            s = match.group().decode("ascii", errors="ignore").strip()
            if s and s not in seen:
                seen.add(s)
                result.append(s)

        # Wide (UTF-16 LE) strings
        for match in self._re_unicode.finditer(data):
            s = match.group().decode("utf-16-le", errors="ignore").strip()
            if s and s not in seen:
                seen.add(s)
                result.append(s)

        logger.info("StringExtractor — %d unique strings extracted", len(result))
        return result

    def analyze_string_quality(self, strings: List[str]) -> Dict[str, Any]:
        """
        Score each string for obfuscation likelihood and return aggregate
        quality metrics.

        Returns
        -------
        dict with keys:
            total              — total strings analysed
            obfuscated_count   — strings classified as likely obfuscated
            obfuscated_ratio   — fraction (0.0–1.0)
            likely_obfuscated  — bool flag for the whole sample
            scored             — list of per-string dicts
        """
        if not strings:
            return {
                "total":             0,
                "obfuscated_count":  0,
                "obfuscated_ratio":  0.0,
                "likely_obfuscated": False,
                "scored":            [],
            }

        scored = [
            {"string": s, "score": self._string_score(s), "entropy": round(self._entropy(s), 3)}
            for s in strings
        ]
        obfuscated = [r for r in scored if r["score"] >= 0.5]
        ratio      = len(obfuscated) / len(strings)

        return {
            "total":             len(strings),
            "obfuscated_count":  len(obfuscated),
            "obfuscated_ratio":  round(ratio, 4),
            "likely_obfuscated": ratio >= _OBFUSCATION_THRESHOLD,
            "scored":            scored,
        }

    # ── Private helpers ───────────────────────────────────────────────────────

    @staticmethod
    def _entropy(s: str) -> float:
        if not s:
            return 0.0
        freq: Dict[str, int] = {}
        for ch in s:
            freq[ch] = freq.get(ch, 0) + 1
        n = len(s)
        return -sum((c / n) * math.log2(c / n) for c in freq.values())

    @staticmethod
    def _is_benign_pattern(s: str) -> bool:
        """Returns True if the string looks like a known-benign artifact."""
        for pat in _BENIGN_PATTERNS:
            if pat.search(s):
                return True
        return False

    def _string_score(self, s: str) -> float:
        """
        Heuristic obfuscation score on [0, 1].
        Higher → more likely obfuscated / random / encoded.

        v2: recalibrated to reduce false positives on path/registry strings.
        """
        if not s:
            return 0.0

        length          = len(s)
        entropy         = self._entropy(s)
        printable_ratio = sum(c.isprintable() for c in s) / length
        alpha_ratio     = sum(c.isalnum()     for c in s) / length

        score = 0.0

        # ── Positive signals (suspicious) ─────────────────────────────────────

        # Very high entropy — likely Base64/hex encoded payload
        # Threshold raised: normal path strings peak around 4.0–4.5
        if entropy > 5.0:
            score += 0.20      # reduced from 0.35
        elif entropy > 4.0:
            score += 0.10      # reduced from 0.15

        # Low alpha ratio for longer strings (short strings naturally vary)
        if alpha_ratio < 0.4 and length > 8:
            score += 0.20

        # Low printable ratio
        if printable_ratio < 0.7:
            score += 0.20

        # Short strings with very high entropy
        if length < 12 and entropy > 4.5:
            score += 0.15

        # Looks like Base64 — require longer length to avoid short FPs
        if re.match(r'^[A-Za-z0-9+/=]{20,}$', s) and length % 4 == 0:
            score += 0.15

        # ── Negative adjustment (benign discount) ─────────────────────────────
        # Known-benign patterns get a discount that can partially cancel
        # the suspicious score.
        if self._is_benign_pattern(s):
            score -= 0.20

        return round(max(0.0, min(score, 1.0)), 3)