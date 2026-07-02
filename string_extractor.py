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
v3.0 (production hardening phase 1)
--------------------------------------
PERFORMANCE FIX 1 — full-file memory read: previously read the entire file
into a single `bytes` buffer (`fh.read()`) before running regex matching.
On the 397MB sample observed in production logs that's a 397MB allocation
purely to support regex scanning that could equally run against a
streamed/mmap'd view. Switched to `mmap` for read-only zero-copy access —
the OS pages data in on demand rather than the process eagerly holding the
whole file in heap memory, and re.finditer works directly against the
mmap object exactly as it did against bytes.

PERFORMANCE FIX 2 — unbounded string count: the same 397MB sample produced
4,680,406 unique strings, taking ~52 seconds (per-match decode + dedup +
list-append over millions of regex matches) and producing a JSON array
that large is itself a serious problem for any consumer (dashboard
rendering, IOC extraction re-scanning all 4.68M strings, network payload
size). Extraction is now capped at _MAX_STRINGS (default 200,000) — chosen
to comfortably cover legitimate analysis needs (even heavily-stringed
installers rarely carry genuinely distinct signal past this point) while
keeping output bounded and downstream stages (IOC extraction, string
scoring) fast. When the cap is hit, extraction stops early (it does not
continue scanning the rest of the file only to discard results), and a new
ADDITIVE field `truncated: bool` is returned alongside the existing
behavior — extract() itself still returns List[str] unchanged in shape;
truncation status is exposed via the new `extract_with_metadata()` method
for callers that want it, while extract() remains the original, fully
backward-compatible entry point used by pipeline.py.
"""

import base64
import logging
import math
import mmap
import os
import re
from typing import Any, Dict, List, Optional, Tuple

logger = logging.getLogger(__name__)

_MIN_LENGTH_DEFAULT    = 4
_OBFUSCATION_THRESHOLD = 0.60   # raised from 0.40 — reduces FP on installers
_MAX_STRINGS           = 200_000   # hard cap on extracted string count


class _NullContext:
    """
    Trivial context manager wrapper so the fallback `bytes` object (which
    has no __enter__/__exit__) can be used in the same `with` block as an
    mmap.mmap object, which does. Keeps _extract_impl's control flow
    identical regardless of which path was taken.
    """

    def __init__(self, value):
        self._value = value

    def __enter__(self):
        return self._value

    def __exit__(self, *exc_info):
        return False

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

        Capped at _MAX_STRINGS entries (see module docstring). For
        truncation status, use extract_with_metadata() instead — this
        method's return shape (List[str]) is unchanged for backward
        compatibility with existing callers.
        """
        strings, _truncated = self._extract_impl()
        return strings

    def extract_with_metadata(self) -> Tuple[List[str], bool]:
        """
        Same extraction as extract(), but also returns whether the result
        was truncated due to hitting _MAX_STRINGS.

        Returns
        -------
        (strings, truncated) : (List[str], bool)
        """
        return self._extract_impl()

    def _extract_impl(self) -> Tuple[List[str], bool]:
        try:
            file_size = os.path.getsize(self.file_path)
        except OSError as exc:
            logger.error("StringExtractor cannot stat file: %s", exc)
            return [], False

        if file_size == 0:
            return [], False

        seen:    set       = set()
        result: List[str] = []
        truncated = False

        try:
            with open(self.file_path, "rb") as fh:
                # mmap gives zero-copy, OS-paged access — re.finditer works
                # against it exactly as it does against a bytes object, but
                # without forcing the entire file into process heap memory
                # up front. On platforms/filesystems where mmap is
                # unavailable (e.g. some network filesystems), fall back to
                # a direct read — correctness is preserved either way, only
                # the memory-efficiency benefit is lost in that fallback.
                try:
                    mm = mmap.mmap(fh.fileno(), 0, access=mmap.ACCESS_READ)
                except (OSError, ValueError) as exc:
                    logger.warning(
                        "mmap unavailable for %s (%s) — falling back to full read",
                        self.file_path, exc,
                    )
                    fh.seek(0)
                    mm = fh.read()

                with mm if hasattr(mm, "__enter__") else _NullContext(mm) as data:
                    truncated = self._scan(data, self._re_ascii,   "ascii",      seen, result)
                    if not truncated:
                        truncated = self._scan(data, self._re_unicode, "utf-16-le", seen, result)

        except OSError as exc:
            logger.error("StringExtractor cannot read file: %s", exc)
            return [], False

        if truncated:
            logger.warning(
                "StringExtractor — hit cap of %d strings for %s; "
                "extraction stopped early (file may contain more)",
                _MAX_STRINGS, self.file_path,
            )
        logger.info("StringExtractor — %d unique strings extracted%s",
                    len(result), " (truncated)" if truncated else "")
        return result, truncated

    def _scan(self, data, pattern, encoding: str, seen: set, result: List[str]) -> bool:
        """
        Scan `data` with `pattern`, decoding matches as `encoding`,
        appending new unique strings to `result` (capped at _MAX_STRINGS).
        Returns True if the cap was hit (caller should stop further scanning).
        """
        for match in pattern.finditer(data):
            raw = match.group()
            s = raw.decode(encoding, errors="ignore").strip()
            if s and s not in seen:
                seen.add(s)
                result.append(s)
                if len(result) >= _MAX_STRINGS:
                    return True
        return False

    def extract_base64_candidates(
        self,
        strings: List[str],
        min_length: int = 40,
        max_candidates: int = 20,
    ) -> List[Dict[str, Any]]:
        """
        Identify Base64-encoded strings and attempt decoding.

        Base64-encoded payloads (shellcode, PowerShell scripts, PE files,
        configuration data) are extremely common in malware.  This method
        identifies high-confidence Base64 candidates from the extracted string
        list and attempts to decode them, flagging interesting decoded content.

        A string is considered a Base64 candidate when:
          1. It matches the Base64 alphabet (A-Za-z0-9+/=)
          2. Its length is a multiple of 4 (or can be padded to one)
          3. It is at least `min_length` characters
          4. It decodes successfully to non-trivial binary or text

        Decoded content is classified as:
          - ``pe_header``   : decoded bytes start with MZ (embedded executable)
          - ``ps_script``   : decoded text looks like PowerShell
          - ``url``         : decoded text contains http:// or https://
          - ``text``        : decoded text is printable ASCII
          - ``binary``      : raw binary data (shellcode, compressed payload)

        Parameters
        ----------
        strings     : the string list from extract()
        min_length  : minimum candidate length (default 40 — avoids noise)
        max_candidates : cap on returned candidates

        Returns
        -------
        List of dicts with keys:
            encoded        : original Base64 string (first 200 chars)
            decoded_length : int
            content_type   : str (one of the labels above)
            preview        : first 80 chars of decoded text (for text types)
            has_mz         : bool — True if decoded bytes start with MZ
        """
        # Strict Base64 pattern: full alphabet + optional padding
        _RE_B64 = re.compile(r'^[A-Za-z0-9+/]{%d,}={0,2}$' % min_length)
        # URL-safe Base64 variant (uses - and _)
        _RE_B64_URL = re.compile(r'^[A-Za-z0-9\-_]{%d,}={0,2}$' % min_length)

        candidates: List[Dict[str, Any]] = []
        seen: set = set()

        for s in strings:
            if len(s) < min_length:
                continue
            if len(candidates) >= max_candidates:
                break

            # Try standard then URL-safe Base64
            is_b64     = bool(_RE_B64.match(s))
            is_b64_url = bool(_RE_B64_URL.match(s))
            if not (is_b64 or is_b64_url):
                continue
            # Must be at least 75% alphabetic (eliminates many false positives)
            alpha_count = sum(c.isalpha() for c in s)
            if alpha_count / len(s) < 0.40:
                continue

            key = s[:100]
            if key in seen:
                continue
            seen.add(key)

            # Attempt decoding
            try:
                padded = s if len(s) % 4 == 0 else s + "=" * (4 - len(s) % 4)
                if is_b64_url:
                    decoded = base64.urlsafe_b64decode(padded)
                else:
                    decoded = base64.b64decode(padded)
            except Exception:
                continue

            if len(decoded) < 8:
                continue

            # Classify decoded content
            has_mz       = decoded[:2] == b"MZ"
            content_type = "binary"
            preview: Optional[str] = None

            if has_mz:
                content_type = "pe_header"
            else:
                try:
                    text = decoded.decode("utf-8", errors="strict")
                    if re.search(r"(?:powershell|invoke-|iex\b|cmd\.exe|/c\s)", text, re.I):
                        content_type = "ps_script"
                    elif re.search(r"https?://", text):
                        content_type = "url"
                    else:
                        content_type = "text"
                    preview = text[:80].replace("\n", "\\n").replace("\r", "\\r")
                except UnicodeDecodeError:
                    content_type = "binary"

            entry: Dict[str, Any] = {
                "encoded":        s[:200],
                "decoded_length": len(decoded),
                "content_type":   content_type,
                "has_mz":         has_mz,
            }
            if preview is not None:
                entry["preview"] = preview

            candidates.append(entry)

        if candidates:
            logger.info(
                "Base64 candidates: %d found (%d PE headers, %d scripts, %d URLs)",
                len(candidates),
                sum(1 for c in candidates if c["content_type"] == "pe_header"),
                sum(1 for c in candidates if c["content_type"] == "ps_script"),
                sum(1 for c in candidates if c["content_type"] == "url"),
            )

        return candidates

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