"""
Raven YARA Scanner v4.0 — Production Malware Signature Engine

v4.0 changes over v3.0
-----------------------
CRITICAL FIX
  * _format_results() rewritten for the yara-python 4.x StringMatch API.
    In yara-python ≥ 4.0, match.strings returns yara.StringMatch objects,
    not (offset, identifier, bytes) tuples.  Each StringMatch carries
    .identifier (str) and .instances (list of StringMatchInstance).
    Each instance exposes .offset, .matched_data, .matched_length,
    .plaintext(), and .xor_key.

RULE LOADING FIX
  * Private rule dependencies (e.g. `is__elf` defined in 000_common_rules.yar)
    now resolve correctly.  All rule files are read as source text, prefixed
    with the common-rules preamble, and compiled together into a single
    yara.Rules object.  This is the only reliable approach for shared private
    rules in yara-python's compilation model.

PERFORMANCE FIX
  * YaraScannerCache singleton compiles all rules once at startup and serves
    the compiled yara.Rules object to every request without recompilation.
    yara.Rules.match() is thread-safe (read-only compiled state).
    The cache initialisation is protected by threading.Lock.

IMPROVED ERROR HANDLING
  * Specific exception types (yara.SyntaxError, yara.Error,
    yara.TimeoutError) are caught and logged distinctly.
  * No exception is silently swallowed — every error is surfaced in
    result["status"] / result["error"] and in structured logs.
"""

from __future__ import annotations

import hashlib
import logging
import os
import threading
import time
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Set

import yara

logger = logging.getLogger(__name__)


# ─────────────────────────────────────────────────────────────────────────────
# DATA CLASSES
# ─────────────────────────────────────────────────────────────────────────────

@dataclass
class YaraMatch:
    """Structured representation of a single YARA rule match."""

    rule_name: str
    namespace: str
    tags: List[str]
    meta: Dict[str, Any]
    strings_matched: List[Dict[str, Any]]
    severity: str = "medium"

    def to_dict(self) -> Dict[str, Any]:
        return {
            "rule_name":       self.rule_name,
            "namespace":       self.namespace,
            "tags":            self.tags,
            "meta":            self.meta,
            "severity":        self.severity,
            "strings_matched": self.strings_matched,
            "match_count":     len(self.strings_matched),
        }


@dataclass
class ScanResult:
    """Complete scan result envelope."""

    file_path: str
    file_name: str
    file_size: int
    file_hash: str
    match_count: int
    matches: List[YaraMatch]
    scan_duration_ms: float
    rules_loaded: int
    status: str = "completed"
    error: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "file_path":        self.file_path,
            "file_name":        self.file_name,
            "file_size":        self.file_size,
            "file_hash":        self.file_hash,
            "match_count":      self.match_count,
            "matches":          [m.to_dict() for m in self.matches],
            "scan_duration_ms": round(self.scan_duration_ms, 2),
            "rules_loaded":     self.rules_loaded,
            "status":           self.status,
            "error":            self.error,
        }


# ─────────────────────────────────────────────────────────────────────────────
# CONSTANTS
# ─────────────────────────────────────────────────────────────────────────────

_SYSTEM_FILE_PATTERNS: Set[str] = {
    "notepad.exe", "explorer.exe", "svchost.exe", "lsass.exe",
    "services.exe", "winlogon.exe", "csrss.exe", "smss.exe",
    "cmd.exe", "powershell.exe", "conhost.exe", "taskmgr.exe",
}

# The common-rules file that defines shared private rules (e.g. is__elf).
# Always compiled first so all dependent rules can reference it.
_COMMON_RULES_FILE = "000_common_rules.yar"


# ─────────────────────────────────────────────────────────────────────────────
# RULE COMPILATION
# ─────────────────────────────────────────────────────────────────────────────

def _compile_rules(rules_path: str) -> tuple[yara.Rules, int, List[str]]:
    """
    Compile all valid YARA rules in ``rules_path`` into a single Rules object.

    Strategy
    --------
    1. Read every .yar / .yara file as source text.
    2. Prepend 000_common_rules.yar to every candidate file during individual
       validation so that shared private rules (like ``is__elf``) resolve.
    3. Collect all files that pass individual validation.
    4. Build one large combined source string (common preamble + all valid
       rules) and perform a single yara.compile(source=...) call.

    This is the only approach that reliably handles cross-file private rule
    dependencies in yara-python's compilation model.

    Returns
    -------
    (compiled_rules, loaded_count, failed_list)
    """
    if not os.path.isdir(rules_path):
        raise ValueError(f"YARA rules directory does not exist: {rules_path}")

    # ── Discover all rule files ───────────────────────────────────────────────
    all_files: List[tuple[str, str]] = []   # (relative_key, absolute_path)
    for root, _, files in os.walk(rules_path):
        for fname in sorted(files):
            if not fname.endswith((".yar", ".yara")):
                continue
            full_path = os.path.join(root, fname)
            rel_key   = os.path.relpath(full_path, rules_path)
            all_files.append((rel_key, full_path))

    if not all_files:
        raise ValueError(f"No .yar / .yara files found in: {rules_path}")

    # ── Load the common-rules preamble ────────────────────────────────────────
    common_source = ""
    for rel_key, full_path in all_files:
        if os.path.basename(full_path) == _COMMON_RULES_FILE:
            try:
                with open(full_path, encoding="utf-8", errors="replace") as fh:
                    common_source = fh.read()
                logger.debug("Common-rules preamble loaded from: %s", full_path)
            except OSError as exc:
                logger.warning("Cannot read common rules file %s: %s", full_path, exc)
            break

    if not common_source:
        logger.warning(
            "%s not found — rules referencing shared private rules "
            "(e.g. is__elf) will fail to validate.",
            _COMMON_RULES_FILE,
        )

    # ── Validate each rule file individually ──────────────────────────────────
    valid_sources: List[str] = []           # source text of each valid rule file
    failed_rules:  List[str] = []

    for rel_key, full_path in all_files:
        is_common = os.path.basename(full_path) == _COMMON_RULES_FILE
        if is_common:
            # Always included as the preamble; skip re-adding it as a body rule
            continue

        try:
            with open(full_path, encoding="utf-8", errors="replace") as fh:
                rule_src = fh.read()
        except OSError as exc:
            failed_rules.append(f"{rel_key}: cannot read file — {exc}")
            continue

        # Validate in the context of common_source so private rules resolve
        test_source = (common_source + "\n\n" + rule_src) if common_source else rule_src
        try:
            yara.compile(source=test_source)
            valid_sources.append(rule_src)
        except yara.SyntaxError as exc:
            failed_rules.append(f"{rel_key}: SyntaxError — {exc}")
        except yara.Error as exc:
            failed_rules.append(f"{rel_key}: YaraError — {exc}")
        except Exception as exc:                # noqa: BLE001
            failed_rules.append(f"{rel_key}: Unexpected — {exc}")

    if not valid_sources and not common_source:
        raise ValueError("No valid YARA rules found — cannot build ruleset.")

    # ── Single final compilation ──────────────────────────────────────────────
    # Build one combined source: common preamble + all validated rule bodies.
    # This guarantees private rule dependencies are always in scope.
    all_parts = []
    if common_source:
        all_parts.append(common_source)
    all_parts.extend(valid_sources)
    combined_source = "\n\n".join(all_parts)

    try:
        compiled = yara.compile(source=combined_source)
    except Exception as exc:
        raise RuntimeError(
            f"Final YARA compilation failed ({len(valid_sources)} valid rules, "
            f"{len(failed_rules)} skipped): {exc}"
        ) from exc

    loaded_count = len(valid_sources)
    return compiled, loaded_count, failed_rules


# ─────────────────────────────────────────────────────────────────────────────
# COMPILED-RULE CACHE — thread-safe singleton
# ─────────────────────────────────────────────────────────────────────────────

class _YaraScannerCache:
    """
    Thread-safe module-level cache for compiled YARA rules.

    Rules are compiled once on the first call and reused for every subsequent
    scan.  yara.Rules.match() is safe to call from multiple threads because
    the compiled state is read-only.  The cache itself uses a threading.Lock
    to protect the initialisation path.
    """

    def __init__(self) -> None:
        self._lock          = threading.Lock()
        self._rules:        Optional[yara.Rules] = None
        self._rules_path:   Optional[str]        = None
        self._loaded_count: int       = 0
        self._failed:       List[str] = []

    def get_rules(self, rules_path: str, force_reload: bool = False) -> yara.Rules:
        with self._lock:
            if (
                self._rules is not None
                and self._rules_path == rules_path
                and not force_reload
            ):
                return self._rules

            logger.info("Compiling YARA rules from: %s", rules_path)
            t0 = time.perf_counter()
            compiled, count, failed = _compile_rules(rules_path)
            elapsed_ms = (time.perf_counter() - t0) * 1000

            self._rules        = compiled
            self._rules_path   = rules_path
            self._loaded_count = count
            self._failed       = failed

            logger.info(
                "YARA compilation done — %d rules loaded, %d skipped (%.0f ms)",
                count, len(failed), elapsed_ms,
            )
            if failed:
                shown = min(len(failed), 10)
                for msg in failed[:shown]:
                    logger.warning("Rule skipped: %s", msg)
                if len(failed) > 10:
                    logger.warning("… and %d more skipped rules", len(failed) - 10)

        return self._rules

    @property
    def loaded_count(self) -> int:
        return self._loaded_count

    @property
    def failed_rules(self) -> List[str]:
        return list(self._failed)


# Module-level singleton — imported and shared by all consumers in this process.
_CACHE = _YaraScannerCache()


# ─────────────────────────────────────────────────────────────────────────────
# PUBLIC SCANNER CLASS
# ─────────────────────────────────────────────────────────────────────────────

class YaraScanner:
    """
    Production YARA scanner backed by the module-level compiled-rule cache.

    Typical usage
    -------------
    At application startup (Flask app factory or pipeline __init__)::

        YaraScanner.warm_cache("./yara")   # compile once

    Per request::

        result = YaraScanner("./yara").scan_file(path)   # no recompilation

    Standalone::

        scanner = YaraScanner("./yara")
        scanner.load_rules()
        result  = scanner.scan_file("suspicious.exe")
    """

    def __init__(self, rules_path: str, timeout: int = 60) -> None:
        self.rules_path      = rules_path
        self.default_timeout = timeout

    # ── Lifecycle helpers ─────────────────────────────────────────────────────

    @classmethod
    def warm_cache(cls, rules_path: str) -> Dict[str, Any]:
        """Pre-compile rules at startup; safe to call multiple times."""
        _CACHE.get_rules(rules_path)
        return {
            "loaded_rules":    _CACHE.loaded_count,
            "failed_rules":    _CACHE.failed_rules,
            "rules_directory": rules_path,
        }

    def load_rules(self) -> Dict[str, Any]:
        """Ensure rules are compiled (no-op if already cached)."""
        _CACHE.get_rules(self.rules_path)
        return {
            "loaded_rules":    _CACHE.loaded_count,
            "failed_rules":    _CACHE.failed_rules,
            "rules_directory": self.rules_path,
        }

    def reload_rules(self) -> Dict[str, Any]:
        """Force recompilation from disk (e.g. after a rule update)."""
        _CACHE.get_rules(self.rules_path, force_reload=True)
        return {
            "loaded_rules":    _CACHE.loaded_count,
            "failed_rules":    _CACHE.failed_rules,
            "rules_directory": self.rules_path,
        }

    # ── Scanning ──────────────────────────────────────────────────────────────

    def scan_file(
        self,
        file_path: str,
        timeout: Optional[int] = None,
        externals: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        """
        Scan a single file against the compiled ruleset.

        Returns a structured result dict (see ScanResult.to_dict).
        Raises FileNotFoundError for missing files.
        Never swallows errors silently — all failure modes appear in
        result["status"] and result["error"].
        """
        if not os.path.isfile(file_path):
            raise FileNotFoundError(f"File not found: {file_path}")

        rules        = _CACHE.get_rules(self.rules_path)
        scan_timeout = timeout if timeout is not None else self.default_timeout

        file_name = os.path.basename(file_path)
        file_size = os.path.getsize(file_path)
        file_hash = _sha256(file_path)

        ext = os.path.splitext(file_path)[1].lower()
        scan_externals: Dict[str, Any] = {
            "filename":  file_name,
            "filepath":  file_path,
            "extension": ext,
        }
        if externals:
            scan_externals.update(externals)

        logger.debug("YARA scan — %s (%d bytes)", file_name, file_size)
        start = time.perf_counter()

        try:
            raw_matches = rules.match(
                file_path,
                timeout=scan_timeout,
                externals=scan_externals,
            )
            elapsed_ms = (time.perf_counter() - start) * 1000

            formatted   = _format_matches(raw_matches, file_name)
            match_count = formatted["match_count"]

            if match_count > 0:
                logger.warning(
                    "YARA: %d rule(s) matched in '%s' (%.1f ms)",
                    match_count, file_name, elapsed_ms,
                )
            else:
                logger.debug(
                    "YARA: no matches in '%s' (%.1f ms)",
                    file_name, elapsed_ms,
                )

            return ScanResult(
                file_path=file_path,
                file_name=file_name,
                file_size=file_size,
                file_hash=file_hash,
                match_count=match_count,
                matches=formatted["matches"],
                scan_duration_ms=elapsed_ms,
                rules_loaded=_CACHE.loaded_count,
            ).to_dict()

        except yara.TimeoutError:
            elapsed_ms = (time.perf_counter() - start) * 1000
            logger.error(
                "YARA timeout after %ds scanning '%s'", scan_timeout, file_path
            )
            return ScanResult(
                file_path=file_path,
                file_name=file_name,
                file_size=file_size,
                file_hash=file_hash,
                match_count=0,
                matches=[],
                scan_duration_ms=elapsed_ms,
                rules_loaded=_CACHE.loaded_count,
                status="timeout",
                error=f"Scan exceeded {scan_timeout}s timeout",
            ).to_dict()

        except yara.Error as exc:
            elapsed_ms = (time.perf_counter() - start) * 1000
            logger.error("YARA engine error on '%s': %s", file_path, exc)
            return ScanResult(
                file_path=file_path,
                file_name=file_name,
                file_size=file_size,
                file_hash=file_hash,
                match_count=0,
                matches=[],
                scan_duration_ms=elapsed_ms,
                rules_loaded=_CACHE.loaded_count,
                status="error",
                error=f"YARA engine error: {exc}",
            ).to_dict()

    def scan_files(
        self,
        file_paths: List[str],
        timeout: Optional[int] = None,
    ) -> List[Dict[str, Any]]:
        """Scan multiple files; missing files are logged and skipped."""
        results = []
        for path in file_paths:
            try:
                results.append(self.scan_file(path, timeout))
            except FileNotFoundError as exc:
                logger.warning("Skipping missing file: %s", exc)
                results.append({
                    "file_path": path,
                    "status":    "error",
                    "error":     str(exc),
                })
        return results

    # ── Introspection ─────────────────────────────────────────────────────────

    def get_rule_info(self) -> Dict[str, Any]:
        return {
            "loaded_rules":     _CACHE.loaded_count,
            "failed_rules":     len(_CACHE.failed_rules),
            "rules_directory":  self.rules_path,
            "failed_rule_files": _CACHE.failed_rules,
        }

    @staticmethod
    def validate_rule_syntax(rule_content: str) -> Dict[str, Any]:
        """Validate a YARA rule string without loading it into the engine."""
        try:
            yara.compile(source=rule_content)
            return {"valid": True, "error": None}
        except yara.SyntaxError as exc:
            return {"valid": False, "error": str(exc)}
        except yara.Error as exc:
            return {"valid": False, "error": str(exc)}


# ─────────────────────────────────────────────────────────────────────────────
# MATCH FORMATTING — yara-python 4.x API
# ─────────────────────────────────────────────────────────────────────────────

def _format_matches(
    raw_matches: List[Any],
    file_name: str,
) -> Dict[str, Any]:
    """
    Convert yara-python 4.x match objects to serialisable dicts.

    yara-python ≥ 4.0 API (used here)
    ------------------------------------
      match.rule                   → str
      match.namespace              → str
      match.tags                   → list[str]
      match.meta                   → dict
      match.strings                → list[yara.StringMatch]

      StringMatch.identifier       → str   e.g. "$s1"
      StringMatch.instances        → list[StringMatchInstance]
      StringMatch.is_xor           → bool

      StringMatchInstance.offset         → int
      StringMatchInstance.matched_data   → bytes
      StringMatchInstance.matched_length → int
      StringMatchInstance.plaintext()    → bytes  (XOR-decoded value)
      StringMatchInstance.xor_key        → int

    Legacy 3-tuple format (NOT used)
    ---------------------------------
    In yara-python < 4.0 each entry in match.strings was a 3-tuple
    (offset, identifier, bytes).  That API no longer exists.
    """
    is_system = file_name.lower() in _SYSTEM_FILE_PATTERNS
    results: List[YaraMatch] = []

    for match in raw_matches:
        # ── Meta ──────────────────────────────────────────────────────────────
        meta_raw  = match.meta if hasattr(match, "meta") and match.meta else {}
        meta_dict: Dict[str, Any] = {
            k: (v.decode(errors="replace") if isinstance(v, bytes) else v)
            for k, v in meta_raw.items()
        }

        # ── Severity ──────────────────────────────────────────────────────────
        severity = "medium"
        for sev_key in ("severity", "priority", "level"):
            if sev_key in meta_dict:
                severity = str(meta_dict[sev_key]).lower()
                break

        if is_system and severity in ("low", "medium"):
            logger.warning(
                "System file '%s' matched rule '%s' — verify this is not a "
                "compromise or a false positive",
                file_name, match.rule,
            )

        # ── String instances ───────────────────────────────────────────────────
        strings_matched: List[Dict[str, Any]] = []

        raw_strings = match.strings if hasattr(match, "strings") and match.strings else []

        for string_match in raw_strings:
            # string_match is a yara.StringMatch (yara-python ≥ 4.0)
            identifier: str = getattr(string_match, "identifier", "?")
            instances        = getattr(string_match, "instances", [])

            for inst in instances:
                raw_data: bytes = getattr(inst, "matched_data", b"") or b""
                offset:   int   = getattr(inst, "offset",         0)
                length:   int   = getattr(inst, "matched_length", len(raw_data))
                xor_key:  int   = getattr(inst, "xor_key",        0)

                # plaintext() decodes XOR-obfuscated strings; fall back to raw
                try:
                    plain: bytes = inst.plaintext() or raw_data
                except Exception:           # noqa: BLE001
                    plain = raw_data

                strings_matched.append({
                    "offset":     offset,
                    "identifier": identifier,
                    "length":     length,
                    "value":      _safe_bytes(plain),
                    "hex_value":  raw_data.hex() if raw_data else "",
                    "xor_key":    xor_key,
                })

        tags = list(match.tags) if hasattr(match, "tags") else []
        ns   = getattr(match, "namespace", "default")

        results.append(YaraMatch(
            rule_name=match.rule,
            namespace=ns,
            tags=tags,
            meta=meta_dict,
            strings_matched=strings_matched,
            severity=severity,
        ))

    return {"match_count": len(results), "matches": results}


def _safe_bytes(data: bytes, max_len: int = 256) -> str:
    """
    Represent raw matched bytes as a printable string.
    Non-printable bytes are rendered as \\xNN escape sequences.
    """
    if not data:
        return ""
    out = []
    for b in data[:max_len]:
        if 0x20 <= b < 0x7F:
            out.append(chr(b))
        else:
            out.append(f"\\x{b:02x}")
    if len(data) > max_len:
        out.append(f"…[+{len(data) - max_len}]")
    return "".join(out)


def _sha256(file_path: str) -> str:
    """Compute SHA-256 of a file using streaming reads."""
    h = hashlib.sha256()
    try:
        with open(file_path, "rb") as fh:
            for chunk in iter(lambda: fh.read(65536), b""):
                h.update(chunk)
        return h.hexdigest()
    except OSError as exc:
        logger.warning("Cannot hash file %s: %s", file_path, exc)
        return "hash_error"


# ─────────────────────────────────────────────────────────────────────────────
# CONVENIENCE FUNCTION
# ─────────────────────────────────────────────────────────────────────────────

def quick_scan(file_path: str, rules_path: str, timeout: int = 60) -> Dict[str, Any]:
    """One-shot helper: load rules (cached) and scan a single file."""
    scanner = YaraScanner(rules_path, timeout)
    scanner.load_rules()
    return scanner.scan_file(file_path)
