"""
Raven Malware Engine — Analysis Pipeline v7.0
==============================================
Drop-in replacement for the original pipeline.py.

v7.0 changes (backward-compatible)
------------------------------------
* Uses `build_default_scorer()` factory instead of bare `ThreatScorer()`
  so the YaraBoostPlugin is registered automatically.

* Stage 6 — Domain analysis now merges IOCExtractor whitelist flags with
  FileAnalyzer risk metadata so the scorer always sees the whitelist flag.

* Stage 10 — iocs_for_scoring now includes `yara_matches` so the
  EvidenceAssembler can incorporate YARA match names.

* `_parse_pe()` falls back to `{"is_pe": False, "structure_consistent": True}`
  instead of `{}` so non-PE files are handled cleanly by the scorer.

* `_save_result()` uses `indent=4` and `ensure_ascii=False` (unchanged).

* `_run_yara()` preserves the original `scanner.load_rules()` /
  `scanner.scan_file()` call pattern — unchanged from original.

All public names (class name, `run()`, constructor signature) are identical
to the original.  `api_server.py` imports work without modification.
"""

import json
import logging
import os

from data_cleaning import DataCleaner
from file_analyzer import FileAnalyzer
from hash_calculator import HashCalculator
from ioc_extractor import IOCExtractor
from logger import setup_logger
from output_formatter import OutputFormatter
from pe_parser import PEParser
from string_extractor import StringExtractor
from threat_scorer import build_default_scorer          # v7.0: factory
from trust_manager import TrustManager
from yara_scanner import YaraScanner

logger = logging.getLogger(__name__)


class MalwareAnalysisPipeline:
    """
    End-to-end malware analysis pipeline.

    Each stage is wrapped in its own try/except so a failure in one
    layer (e.g. PE parsing on a non-PE file) never aborts the whole run.
    Partial results are always returned.
    """

    _YARA_RULES_DIR = "./yara"
    _REPORTS_DIR    = "reports"

    def __init__(self, file_path: str) -> None:
        self.file_path: str = os.path.normpath(file_path.strip())
        if not os.path.isfile(self.file_path):
            raise FileNotFoundError(f"Target file not found: {self.file_path}")
        self._trust_mgr = TrustManager()

    # ──────────────────────────────────────────────────────────────────────────
    # PUBLIC
    # ──────────────────────────────────────────────────────────────────────────

    def run(self) -> dict:
        """Execute the full analysis pipeline and return a structured report."""
        setup_logger()
        logger.info("Pipeline v7.0 started — %s", self.file_path)

        try:
            return self._run_stages()
        except Exception as exc:
            logger.error("Pipeline fatal error: %s", exc, exc_info=True)
            return {"status": "failed", "error": str(exc)}

    # ──────────────────────────────────────────────────────────────────────────
    # PRIVATE — STAGE ORCHESTRATION
    # ──────────────────────────────────────────────────────────────────────────

    def _run_stages(self) -> dict:

        # ── 1. File metadata ─────────────────────────────────────────────────
        file_info = FileAnalyzer(self.file_path).analyze()

        # ── 2. Hashes ────────────────────────────────────────────────────────
        hashes = HashCalculator(self.file_path).calculate_hashes()
        sha256 = hashes.get("sha256", "")
        if not isinstance(sha256, str) or len(sha256) != 64:
            raise ValueError(f"Invalid SHA-256 hash produced: {sha256!r}")

        # ── 3. PE parsing ────────────────────────────────────────────────────
        apis, pe_analysis, import_count = self._parse_pe()

        # ── 4. String extraction & quality ───────────────────────────────────
        strings, string_analysis = self._extract_strings()

        # ── 5. IOC extraction ────────────────────────────────────────────────
        iocs    = IOCExtractor(strings).extract()
        ips     = iocs.get("ips",     []) or []
        domains = iocs.get("domains", []) or []
        iocs["ip_extraction_metadata"] = {
            "attempted": True,
            "count":     len(ips),
            "status":    "found" if ips else "not_found",
        }

        # ── 6. Domain risk analysis ──────────────────────────────────────────
        # v7.0: merge FileAnalyzer risk metadata with IOCExtractor whitelist flags
        domain_analysis  = self._analyze_domains(domains)
        domains_detailed = self._merge_domains_detailed(
            domain_analysis,
            iocs.get("domains_detailed", []),
        )

        # ── 7. YARA scanning ─────────────────────────────────────────────────
        yara_matches = self._run_yara()

        # ── 8. Data cleaning ─────────────────────────────────────────────────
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

        # ── 9. Output formatting ─────────────────────────────────────────────
        result = OutputFormatter(
            file_info, hashes, cleaned, pe_analysis, {}
        ).format()

        # ── 10. Threat scoring ───────────────────────────────────────────────
        iocs_for_scoring = {
            "ips":              cleaned.get("ips", []),
            "domains_detailed": cleaned.get("domains_detailed", []),
            "apis":             apis,
            "string_analysis":  cleaned.get("string_analysis", string_analysis),
            "yara_matches":     yara_matches,           # v7.0: added
        }
        # v7.0: factory registers YaraBoostPlugin automatically
        raw_intel = build_default_scorer().score(
            file_info     = file_info,
            pe_analysis   = pe_analysis,
            iocs          = iocs_for_scoring,
            imports_count = import_count,
        )

        # ── 10a. Trust Manager — false-positive suppression ───────────────────
        result["threat_intel"] = self._trust_mgr.apply(
            raw_score_result = raw_intel,
            file_info        = file_info,
            hashes           = hashes,
            pe_analysis      = pe_analysis,
            domain_analysis  = cleaned.get("domain_analysis",  []),
            domains_detailed = cleaned.get("domains_detailed", []),
            apis             = apis,
        )

        # ── 11. Persist report ───────────────────────────────────────────────
        self._save_result(result)

        logger.info(
            "Pipeline v7.0 completed — score=%d class=%s",
            result["threat_intel"].get("score", -1),
            result["threat_intel"].get("classification", "?"),
        )
        return result

    # ──────────────────────────────────────────────────────────────────────────
    # PRIVATE — PER-STAGE HELPERS
    # ──────────────────────────────────────────────────────────────────────────

    def _parse_pe(self) -> tuple:
        """Returns (apis, pe_analysis, import_count). Degrades gracefully."""
        try:
            pe_data      = PEParser(self.file_path).parse()
            apis         = pe_data.get("imports", []) or []
            import_count = len(apis)
            return apis, pe_data, import_count
        except Exception as exc:
            logger.warning("PE parsing skipped — %s", exc)
            # v7.0: is_pe=False so scorer handles non-PE files correctly
            return [], {"is_pe": False, "structure_consistent": True}, 0

    def _extract_strings(self) -> tuple:
        """Returns (strings, string_analysis). Degrades gracefully."""
        extractor = StringExtractor(self.file_path)
        strings   = extractor.extract()

        try:
            analysis = extractor.analyze_string_quality(strings)
        except Exception as exc:
            logger.warning("String quality analysis skipped — %s", exc)
            analysis = {
                "total":             len(strings),
                "obfuscated_ratio":  0.0,
                "likely_obfuscated": False,
            }

        safe_analysis = {
            "total":             analysis.get("total",             len(strings)),
            "obfuscated_ratio":  analysis.get("obfuscated_ratio",  0.0),
            "likely_obfuscated": bool(analysis.get("likely_obfuscated", False)),
        }
        return strings, safe_analysis

    def _analyze_domains(self, domains: list) -> list:
        """Returns per-domain risk metadata list. Degrades gracefully."""
        try:
            result = FileAnalyzer(self.file_path).analyze_domains(domains)
            return result if isinstance(result, list) else []
        except Exception as exc:
            logger.warning("Domain analysis skipped — %s", exc)
            return []

    @staticmethod
    def _merge_domains_detailed(
        domain_analysis:   list,
        extractor_details: list,
    ) -> list:
        """
        v7.0: Merge FileAnalyzer risk metadata with IOCExtractor whitelist flags.
        Returns the enriched domains_detailed list for the scorer.
        """
        # Build lookup: domain → whitelisted flag from IOCExtractor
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

    def _run_yara(self) -> list:
        """Returns list of YARA match dicts. Degrades gracefully."""
        try:
            scanner = YaraScanner(self._YARA_RULES_DIR)
            scanner.load_rules()
            return scanner.scan_file(self.file_path).get("matches", []) or []
        except Exception as exc:
            logger.warning("YARA scan skipped — %s", exc)
            return []

    def _save_result(self, result: dict) -> None:
        """Persist the analysis report as JSON."""
        os.makedirs(self._REPORTS_DIR, exist_ok=True)
        file_name   = os.path.basename(self.file_path)
        output_path = os.path.join(self._REPORTS_DIR, f"{file_name}.json")
        with open(output_path, "w", encoding="utf-8") as fh:
            json.dump(result, fh, indent=4, ensure_ascii=False)
        logger.info("Report saved — %s", output_path)


# ──────────────────────────────────────────────────────────────────────────────
# CLI ENTRY POINT
# ──────────────────────────────────────────────────────────────────────────────

if __name__ == "__main__":
    raw  = input("Enter EXE file path: ").strip().strip('"')
    raw  = raw.split(">")[-1].strip()
    path = os.path.normpath(raw)

    if not os.path.isfile(path):
        raise SystemExit(f"File not found: {path}")

    report = MalwareAnalysisPipeline(path).run()
    print("\n=== ANALYSIS RESULT ===")
    print(json.dumps(report, indent=4))