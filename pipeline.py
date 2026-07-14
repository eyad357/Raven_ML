"""
Raven Malware Engine — Analysis Pipeline v8.0
==============================================
End-to-end malware analysis pipeline.

v8.0 changes over v7.0
-----------------------
PERFORMANCE
  * YARA rules are compiled ONCE at pipeline startup using YaraScanner.warm_cache().
    All subsequent calls to _run_yara() reuse the cached compiled ruleset.
    Previously rules were recompiled on every analysis request (~1.5s overhead).

YARA PROPAGATION
  * _run_yara() now returns the full scan result dict, not just matches[].
    match_count, scan_duration_ms, rules_loaded are preserved in the report.

IOC ENRICHMENT
  * Additional IOC fields from IOCExtractor v10.0 (ipv6, registry_keys,
    win_paths, unix_paths, hashes, bitcoin_addresses, ethereum_addresses,
    powershell_commands) are passed through to the output formatter.

FILE ANALYSIS
  * _parse_pe() now relies on PEParser v3.0 signature-based detection
    (MZ header check rather than extension whitelist), so renamed PE files
    are parsed correctly.

ERROR HANDLING
  * Stage-level exceptions log the stage name and original error with
    exc_info=True at WARNING level — errors are visible but don't abort
    the pipeline.
  * Fatal pipeline errors log at ERROR level with full traceback.

BACKWARD COMPATIBILITY
  * All public names, constructor signature, and run() return keys are
    identical to v7.0.  api_server.py imports work without modification.
"""

from __future__ import annotations

import json
import logging
import os
import sys
from typing import Dict, List

from data_cleaning import DataCleaner
from feature_engineering import attach_features
from file_analyzer import FileAnalyzer
from hash_calculator import HashCalculator
from ioc_extractor import IOCExtractor
from logger import setup_logger
from output_formatter import OutputFormatter, extract_mitre_techniques
from pe_parser import PEParser
from string_extractor import StringExtractor
from threat_scorer import build_default_scorer

# Pre-build the threat scorer at import time (loads weight/reputation DBs once
# per process rather than on every pipeline invocation).
try:
    _THREAT_SCORER = build_default_scorer()
except Exception as _scorer_exc:
    logger.error("Failed to build threat scorer at startup: %s", _scorer_exc)
    _THREAT_SCORER = None
from trust_manager import TrustManager
from yara_scanner import YaraScanner

logger = logging.getLogger(__name__)

# Resolve YARA rules directory relative to this file so the pipeline works
# regardless of the current working directory.
_HERE = os.path.dirname(os.path.abspath(__file__))
_YARA_RULES_DIR = os.path.join(_HERE, "yara")
_REPORTS_DIR    = os.path.join(_HERE, "reports")

# Pre-warm the YARA rule cache at import time.
# This runs once per process — all pipeline instances share the compiled rules.
try:
    _yara_cache_info = YaraScanner.warm_cache(_YARA_RULES_DIR)
    logger.info(
        "YARA cache warm: %d rules loaded, %d skipped",
        _yara_cache_info["loaded_rules"],
        len(_yara_cache_info["failed_rules"]),
    )
except Exception as _warm_exc:
    logger.error("YARA cache warm failed: %s", _warm_exc)
    _yara_cache_info = {"loaded_rules": 0, "failed_rules": [str(_warm_exc)]}


class MalwareAnalysisPipeline:
    """
    End-to-end malware analysis pipeline.

    Each stage is wrapped in its own try/except so a failure in one layer
    (e.g. PE parsing on a non-PE file) never aborts the whole run.
    Partial results are always returned.
    """

    def __init__(self, file_path: str) -> None:
        normalized = os.path.normpath(file_path.strip())
        if not os.path.isfile(normalized):
            raise FileNotFoundError(f"Target file not found: {normalized}")
        self.file_path: str = normalized
        self._trust_mgr = TrustManager()

    # ── Public API ────────────────────────────────────────────────────────────

    def run(self) -> dict:
        """Execute the full analysis pipeline and return a structured report."""
        setup_logger()
        logger.info("Pipeline v8.0 started — %s", self.file_path)
        try:
            return self._run_stages()
        except Exception as exc:
            logger.error("Pipeline fatal error: %s", exc, exc_info=True)
            return {"status": "failed", "error": str(exc)}

    # ── Stage orchestration ───────────────────────────────────────────────────

    def _run_stages(self) -> dict:

        # ── Stage 1: File metadata ────────────────────────────────────────────
        file_info = self._stage("file_metadata", self._file_metadata)

        # ── Stage 2: Hashes ───────────────────────────────────────────────────
        hashes = self._stage("hashes", self._calculate_hashes)
        sha256 = hashes.get("sha256", "")
        if not isinstance(sha256, str) or len(sha256) != 64:
            raise ValueError(f"Invalid SHA-256 produced: {sha256!r}")

        # ── Stage 3: PE parsing ───────────────────────────────────────────────
        apis, pe_analysis, import_count = self._stage("pe_parsing", self._parse_pe)

        # ── Stage 4: String extraction ────────────────────────────────────────
        strings, string_analysis = self._stage("string_extraction", self._extract_strings)

        # ── Stage 5: IOC extraction ───────────────────────────────────────────
        iocs = self._stage("ioc_extraction", lambda: IOCExtractor(strings).extract())

        ips        = iocs.get("ips",        []) or []
        ipv6       = iocs.get("ipv6",       []) or []
        domains    = iocs.get("domains",    []) or []
        urls       = iocs.get("urls",       []) or []
        emails     = iocs.get("emails",     []) or []
        reg_keys   = iocs.get("registry_keys", []) or []
        hashes_ioc = iocs.get("hashes",    {}) or {}
        ps_cmds    = iocs.get("powershell_commands", []) or []
        endpoints  = iocs.get("suspicious_endpoints", []) or []

        # ── Stage 6: Domain risk analysis ─────────────────────────────────────
        domain_analysis  = self._stage(
            "domain_analysis",
            lambda: FileAnalyzer(self.file_path).analyze_domains(domains),
        )
        domains_detailed = _merge_domains_detailed(
            domain_analysis,
            iocs.get("domains_detailed", []),
        )

        # ── Stage 7: YARA scanning ────────────────────────────────────────────
        yara_result  = self._stage("yara_scan", self._run_yara)
        yara_matches = yara_result.get("matches",    []) or []
        yara_meta    = {
            "match_count":      yara_result.get("match_count",       0),
            "scan_duration_ms": yara_result.get("scan_duration_ms",  0.0),
            "rules_loaded":     yara_result.get("rules_loaded",       0),
            "status":           yara_result.get("status",        "unknown"),
        }

        # ── Stage 8: Data cleaning ────────────────────────────────────────────
        raw_data = {
            "string_analysis":  string_analysis,
            "apis":             apis,
            "strings":          strings,
            "ips":              ips,
            "domains":          domains,
            "yara_matches":     yara_matches,
            "domain_analysis":  domain_analysis,
            "domains_detailed": domains_detailed,
        }
        cleaned = DataCleaner(raw_data).clean()
        cleaned.setdefault("string_analysis",  string_analysis)
        cleaned.setdefault("domain_analysis",  domain_analysis)
        cleaned.setdefault("domains_detailed", domains_detailed)

        # ── Stage 9: Output formatting ────────────────────────────────────────
        # Pass full extended IOC data so the formatter can expose them
        extended_iocs = {
            "ipv6":                iocs.get("ipv6",               []),
            "urls":                urls,
            "emails":              emails,
            "registry_keys":       reg_keys,
            "win_paths":           iocs.get("win_paths",          []),
            "unix_paths":          iocs.get("unix_paths",         []),
            "hashes":              hashes_ioc,
            "bitcoin_addresses":   iocs.get("bitcoin_addresses",  []),
            "ethereum_addresses":  iocs.get("ethereum_addresses", []),
            "powershell_commands": ps_cmds,
            "suspicious_endpoints": endpoints,
            "user_agents":         iocs.get("user_agents",        []),
            "yara_meta":           yara_meta,
        }
        result = OutputFormatter(
            file_info, hashes, cleaned, pe_analysis, extended_iocs
        ).format()

        # ── Stage 10: Threat scoring ──────────────────────────────────────────
        iocs_for_scoring = {
            "ips":              cleaned.get("ips",              []),
            "domains_detailed": cleaned.get("domains_detailed", []),
            "apis":             apis,
            "string_analysis":  cleaned.get("string_analysis",  string_analysis),
            "yara_matches":     yara_matches,
        }
        scorer = _THREAT_SCORER or build_default_scorer()
        raw_intel = scorer.score(
            file_info     = file_info,
            pe_analysis   = pe_analysis,
            iocs          = iocs_for_scoring,
            imports_count = import_count,
        )

        result["threat_intel"] = self._trust_mgr.apply(
            raw_score_result = raw_intel,
            file_info        = file_info,
            hashes           = hashes,
            pe_analysis      = pe_analysis,
            domain_analysis  = cleaned.get("domain_analysis",  []),
            domains_detailed = cleaned.get("domains_detailed", []),
            apis             = apis,
        )

        # ── Stage 10b: MITRE ATT&CK mapping ──────────────────────────────────
        try:
            mitre = extract_mitre_techniques(
                yara_matches = yara_matches,
                flags        = result["threat_intel"].get("flags", []),
                pe_analysis  = pe_analysis,
            )
            result["mitre_attack"] = mitre
        except Exception as exc:
            logger.warning("MITRE mapping failed: %s", exc)
            result["mitre_attack"] = {
                "techniques": [], "technique_count": 0,
                "tactic_summary": {}, "top_tactics": [],
            }

        # ── Stage 11: Feature engineering (Phase 4) ───────────────────────────
        # Purely additive: appends result["features"] using data already
        # computed by earlier stages (pe_analysis, file_info). Never
        # re-parses the file and never touches any existing report field.
        self._stage(
            "feature_engineering",
            lambda: attach_features(
                result, raw_pe_analysis=pe_analysis, raw_file_info=file_info,
            ),
        )

        # ── Stage 12: Persist report ──────────────────────────────────────────
        self._stage("save_report", lambda: self._save_result(result))

        logger.info(
            "Pipeline v8.0 completed — score=%d class=%s yara_matches=%d",
            result["threat_intel"].get("score", -1),
            result["threat_intel"].get("classification", "?"),
            len(yara_matches),
        )
        return result

    # ── Stage runner ──────────────────────────────────────────────────────────

    def _stage(self, name: str, fn):
        """
        Execute a pipeline stage function with structured error handling.

        On failure: logs the error (with traceback) and returns a safe default.
        Never raises — the pipeline always continues to subsequent stages.
        """
        try:
            return fn()
        except Exception as exc:
            logger.warning(
                "Stage '%s' failed: %s",
                name, exc,
                exc_info=True,
            )
            # Return safe defaults per stage type
            if name == "hashes":
                return {"md5": "", "sha1": "", "sha256": "0" * 64}
            if name == "pe_parsing":
                return [], {"is_pe": False, "structure_consistent": True}, 0
            if name == "string_extraction":
                return [], {"total": 0, "obfuscated_ratio": 0.0, "likely_obfuscated": False, "truncated": False}
            if name == "ioc_extraction":
                return {}
            if name == "domain_analysis":
                return []
            if name == "yara_scan":
                return {"matches": [], "match_count": 0, "status": "error", "error": str(exc)}
            if name == "file_metadata":
                return {"name": os.path.basename(self.file_path), "path": self.file_path}
            return {}

    # ── Stage implementations ─────────────────────────────────────────────────

    def _file_metadata(self) -> dict:
        return FileAnalyzer(self.file_path).analyze()

    def _calculate_hashes(self) -> dict:
        return HashCalculator(self.file_path).calculate_hashes()

    def _parse_pe(self) -> tuple:
        """Returns (apis, pe_analysis, import_count). Degrades gracefully."""
        try:
            pe_data      = PEParser(self.file_path).parse()
            apis         = pe_data.get("imports", []) or []
            import_count = len(apis)
            return apis, pe_data, import_count
        except (FileNotFoundError, ValueError) as exc:
            logger.debug("PE parsing not applicable: %s", exc)
            return [], {"is_pe": False, "structure_consistent": True}, 0

    def _extract_strings(self) -> tuple:
        """Returns (strings, string_analysis)."""
        extractor = StringExtractor(self.file_path)
        strings, truncated = extractor.extract_with_metadata()
        try:
            analysis = extractor.analyze_string_quality(strings)
        except Exception as exc:
            logger.debug("String quality analysis skipped: %s", exc)
            analysis = {
                "total":             len(strings),
                "obfuscated_ratio":  0.0,
                "likely_obfuscated": False,
            }
        # v4.0: Extract Base64 candidates for embedded payload detection
        base64_candidates: List[Dict] = []
        try:
            base64_candidates = extractor.extract_base64_candidates(strings)
        except Exception as exc:
            logger.debug("Base64 candidate extraction skipped: %s", exc)

        safe_analysis = {
            "total":              analysis.get("total",             len(strings)),
            "obfuscated_ratio":   analysis.get("obfuscated_ratio",  0.0),
            "likely_obfuscated":  bool(analysis.get("likely_obfuscated", False)),
            # Phase 1: truncation flag
            "truncated":          truncated,
            # v4.0: Base64 candidate detection
            "base64_candidates":  base64_candidates,
            "has_embedded_pe":    any(c.get("has_mz") for c in base64_candidates),
        }
        return strings, safe_analysis

    def _run_yara(self) -> dict:
        """Run YARA scan using cached compiled rules. Returns full scan result dict."""
        scanner = YaraScanner(_YARA_RULES_DIR)
        return scanner.scan_file(self.file_path)

    def _save_result(self, result: dict) -> None:
        os.makedirs(_REPORTS_DIR, exist_ok=True)
        fname = os.path.basename(self.file_path)
        output_path = os.path.join(_REPORTS_DIR, f"{fname}.json")
        with open(output_path, "w", encoding="utf-8") as fh:
            json.dump(result, fh, indent=4, ensure_ascii=False)
        logger.info("Report saved: %s", output_path)


# ── Helpers ───────────────────────────────────────────────────────────────────

def _merge_domains_detailed(
    domain_analysis: list,
    extractor_details: list,
) -> list:
    """Merge FileAnalyzer risk metadata with IOCExtractor whitelist flags."""
    extractor_wl: dict = {}
    for d in (extractor_details or []):
        if isinstance(d, dict) and "domain" in d:
            extractor_wl[d["domain"].lower()] = bool(d.get("whitelisted", False))

    merged = []
    for entry in (domain_analysis or []):
        if not isinstance(entry, dict):
            continue
        dom = entry.get("domain", "")
        wl  = bool(entry.get("whitelisted", False)) or extractor_wl.get(dom.lower(), False)
        merged.append({**entry, "whitelisted": wl})
    return merged


# ── CLI entry point ───────────────────────────────────────────────────────────

if __name__ == "__main__":
    if len(sys.argv) > 1:
        path = os.path.normpath(sys.argv[1].strip().strip('"'))
    else:
        raw  = input("Enter file path: ").strip().strip('"')
        path = os.path.normpath(raw.split(">")[-1].strip())

    if not os.path.isfile(path):
        raise SystemExit(f"File not found: {path}")

    setup_logger()
    report = MalwareAnalysisPipeline(path).run()
    # Write the JSON report to stdout so the caller can pipe or redirect it.
    # Use sys.stdout explicitly; logger uses stderr so they don't interleave.
    sys.stdout.write(json.dumps(report, indent=4, ensure_ascii=False) + "\n")
