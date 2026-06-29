"""
Raven YARA Scanner v3.0 — Professional Malware Signature Engine

Features:
  - Robust rule compilation with detailed error handling
  - File scanning with timeout protection
  - System file whitelist awareness (reduces false positives on known good files)
  - Structured result formatting with match metadata
  - Performance optimization for large file sets

Author: Raven Security Team
Version: 3.0.0
"""

import yara
import os
import time
import logging
import hashlib
from typing import Dict, List, Any, Optional, Set
from dataclasses import dataclass, field

logger = logging.getLogger(__name__)


# =========================
# DATA CLASSES
# =========================
@dataclass
class YaraMatch:
    """Structured representation of a YARA match."""
    rule_name: str
    tags: List[str]
    meta: Dict[str, Any]
    strings_matched: List[Dict[str, Any]]
    severity: str = "medium"  # Extracted from meta if available
    
    def to_dict(self) -> Dict[str, Any]:
        return {
            "rule_name": self.rule_name,
            "tags": self.tags,
            "meta": self.meta,
            "severity": self.severity,
            "strings_matched": self.strings_matched,
            "match_count": len(self.strings_matched)
        }


@dataclass
class ScanResult:
    """Complete scan result with metadata."""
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
            "file_path": self.file_path,
            "file_name": self.file_name,
            "file_size": self.file_size,
            "file_hash": self.file_hash,
            "match_count": self.match_count,
            "matches": [m.to_dict() for m in self.matches],
            "scan_duration_ms": round(self.scan_duration_ms, 2),
            "rules_loaded": self.rules_loaded,
            "status": self.status,
            "error": self.error
        }


# =========================
# SYSTEM FILE WHITELIST
# =========================
# Files that should be scanned but matches treated with lower severity
# or require additional confirmation before flagging
SYSTEM_FILE_PATTERNS: Set[str] = {
    "notepad.exe", "explorer.exe", "svchost.exe", "lsass.exe",
    "services.exe", "winlogon.exe", "csrss.exe", "smss.exe",
    "cmd.exe", "powershell.exe", "conhost.exe", "taskmgr.exe"
}


# =========================
# YARA SCANNER CLASS
# =========================
class YaraScanner:
    """
    Professional YARA Scanner for Malware Detection.
    
    Handles:
      - Rule loading with syntax validation
      - File scanning with timeout protection
      - System file context awareness
      - Structured result reporting
    
    Usage:
        scanner = YaraScanner("./yara_rules")
        scanner.load_rules()
        result = scanner.scan_file("suspicious.exe")
    """

    def __init__(self, rules_path: str, timeout: int = 30):
        """
        Initialize scanner.
        
        Args:
            rules_path: Directory containing .yar/.yara rule files
            timeout: Default scan timeout in seconds
        """
        self.rules_path = rules_path
        self.default_timeout = timeout
        self.rules: Optional[yara.Rules] = None
        self.loaded_rules_count: int = 0
        self.failed_rules: List[str] = []
        self.valid_rule_paths: Dict[str, str] = {}
        
        logger.info("YaraScanner initialized (rules_path=%s, timeout=%ds)", 
                   rules_path, timeout)

    # =========================
    # RULE LOADING
    # =========================
    def load_rules(self) -> Dict[str, Any]:
        """
        Load and compile all YARA rules from the rules directory.
        
        Returns:
            Dict with loaded_rules count and failed_rules list
        """
        logger.info("🔍 Loading YARA rules from: %s", self.rules_path)

        if not os.path.exists(self.rules_path):
            raise ValueError(f"Rules path does not exist: {self.rules_path}")

        valid_rules: Dict[str, str] = {}
        failed_rules: List[str] = []

        # Walk directory tree for rule files
        for root, _, files in os.walk(self.rules_path):
            for file in files:
                if not file.endswith((".yar", ".yara")):
                    continue

                full_path = os.path.join(root, file)
                rule_key = os.path.relpath(full_path, self.rules_path)

                try:
                    # Validate rule syntax by compiling individually
                    yara.compile(filepath=full_path)
                    valid_rules[rule_key] = full_path
                    logger.debug("Rule validated: %s", rule_key)

                except yara.SyntaxError as e:
                    logger.warning("[SKIPPED] %s → Syntax Error: %s", file, str(e))
                    failed_rules.append(f"{rule_key}: {str(e)}")

                except yara.Error as e:
                    logger.warning("[SKIPPED] %s → YARA Error: %s", file, str(e))
                    failed_rules.append(f"{rule_key}: {str(e)}")

                except Exception as e:
                    logger.warning("[ERROR] %s → %s", file, str(e))
                    failed_rules.append(f"{rule_key}: {str(e)}")

        if not valid_rules:
            raise ValueError("❌ No valid YARA rules found in specified directory")

        # Compile all valid rules together
        try:
            self.rules = yara.compile(filepaths=valid_rules)
            self.loaded_rules_count = len(valid_rules)
            self.failed_rules = failed_rules
            self.valid_rule_paths = valid_rules
            
            logger.info("✅ Loaded %d valid rules", self.loaded_rules_count)
            if failed_rules:
                logger.info("⚠️ Skipped %d invalid rules", len(failed_rules))

            return {
                "loaded_rules": self.loaded_rules_count,
                "failed_rules": self.failed_rules,
                "rules_directory": self.rules_path
            }

        except Exception as e:
            raise RuntimeError(f"❌ Final rule compilation failed: {str(e)}")

    def reload_rules(self) -> Dict[str, Any]:
        """Reload rules from disk (useful for rule updates without restart)."""
        logger.info("Reloading YARA rules...")
        self.rules = None
        self.loaded_rules_count = 0
        self.failed_rules = []
        return self.load_rules()

    # =========================
    # FILE SCANNING
    # =========================
    def scan_file(self, file_path: str, timeout: Optional[int] = None,
                  externals: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        """
        Scan a single file against loaded YARA rules.
        
        Args:
            file_path: Path to file to scan
            timeout: Override default timeout (seconds)
            externals: External variables for YARA rules
        
        Returns:
            Structured scan result dict
        """
        if not self.rules:
            raise RuntimeError("YARA rules not loaded. Call load_rules() first.")

        if not os.path.exists(file_path):
            raise FileNotFoundError(f"File not found: {file_path}")

        scan_timeout = timeout or self.default_timeout
        file_name = os.path.basename(file_path)
        file_size = os.path.getsize(file_path)
        
        # Calculate file hash for result correlation
        file_hash = self._calculate_file_hash(file_path)

        logger.info("Scanning file: %s (%d bytes, %s)", 
                   file_path, file_size, file_hash[:16] + "...")

        # Prepare externals
        file_ext = os.path.splitext(file_path)[1]
        default_externals = {
            "filename": file_name,
            "filepath": file_path,
            "extension": file_ext
        }
        if externals:
            default_externals.update(externals)

        start_time = time.time()

        try:
            matches = self.rules.match(
                file_path,
                timeout=scan_timeout,
                externals=default_externals
            )
            
            scan_duration = (time.time() - start_time) * 1000  # ms
            
            # Format results
            formatted = self._format_results(matches, file_path)
            
            result = ScanResult(
                file_path=file_path,
                file_name=file_name,
                file_size=file_size,
                file_hash=file_hash,
                match_count=formatted["match_count"],
                matches=formatted["matches"],
                scan_duration_ms=scan_duration,
                rules_loaded=self.loaded_rules_count
            )

            if result.match_count > 0:
                logger.warning("⚠️  YARA matches found in %s: %d rules triggered",
                             file_name, result.match_count)
            else:
                logger.info("✅ No YARA matches in %s", file_name)

            return result.to_dict()

        except yara.TimeoutError:
            logger.error("⏱️  YARA scan timeout for: %s", file_path)
            return ScanResult(
                file_path=file_path,
                file_name=file_name,
                file_size=file_size,
                file_hash=file_hash,
                match_count=0,
                matches=[],
                scan_duration_ms=(time.time() - start_time) * 1000,
                rules_loaded=self.loaded_rules_count,
                status="timeout",
                error=f"Scan exceeded {scan_timeout} second timeout"
            ).to_dict()

        except Exception as e:
            logger.error("Scan error for %s: %s", file_path, str(e))
            return ScanResult(
                file_path=file_path,
                file_name=file_name,
                file_size=file_size,
                file_hash=file_hash,
                match_count=0,
                matches=[],
                scan_duration_ms=(time.time() - start_time) * 1000,
                rules_loaded=self.loaded_rules_count,
                status="error",
                error=str(e)
            ).to_dict()

    def scan_files(self, file_paths: List[str], timeout: Optional[int] = None) -> List[Dict[str, Any]]:
        """
        Scan multiple files and return aggregated results.
        
        Args:
            file_paths: List of file paths to scan
            timeout: Optional timeout override
        
        Returns:
            List of scan result dicts
        """
        results = []
        for path in file_paths:
            try:
                result = self.scan_file(path, timeout)
                results.append(result)
            except Exception as e:
                logger.error("Failed to scan %s: %s", path, str(e))
                results.append({
                    "file_path": path,
                    "status": "error",
                    "error": str(e)
                })
        return results

    # =========================
    # RESULT FORMATTING
    # =========================
    def _format_results(self, matches, file_path: str) -> Dict[str, Any]:
        """Convert raw YARA matches to structured data."""
        results: List[YaraMatch] = []
        file_name = os.path.basename(file_path).lower()
        is_system_file = file_name in SYSTEM_FILE_PATTERNS

        for match in matches:
            # Extract severity from meta if available
            severity = "medium"
            if hasattr(match, 'meta') and match.meta:
                meta_dict = dict(match.meta)
                if 'severity' in meta_dict:
                    severity = str(meta_dict['severity']).lower()
                elif 'priority' in meta_dict:
                    severity = str(meta_dict['priority']).lower()

            # For system files, elevate severity threshold consideration
            # System files matching malware rules require extra scrutiny
            if is_system_file and severity in ["low", "medium"]:
                logger.warning(
                    "System file %s matched rule '%s' — possible false positive or serious compromise",
                    file_name, match.rule
                )

            strings_matched = []
            if hasattr(match, 'strings') and match.strings:
                for string in match.strings:
                    # Handle different YARA versions' string tuple formats
                    if len(string) == 3:
                        offset, identifier, value = string
                    else:
                        # Fallback for different YARA versions
                        offset = string[0] if len(string) > 0 else 0
                        identifier = string[1] if len(string) > 1 else "unknown"
                        value = string[2] if len(string) > 2 else b""

                    strings_matched.append({
                        "offset": offset,
                        "identifier": identifier,
                        "value": str(value) if isinstance(value, bytes) else value,
                        "hex_value": value.hex() if isinstance(value, bytes) else ""
                    })

            results.append(YaraMatch(
                rule_name=match.rule,
                tags=list(match.tags) if hasattr(match, 'tags') else [],
                meta=dict(match.meta) if hasattr(match, 'meta') else {},
                strings_matched=strings_matched,
                severity=severity
            ))

        return {
            "match_count": len(results),
            "matches": results
        }

    # =========================
    # UTILITY METHODS
    # =========================
    def _calculate_file_hash(self, file_path: str, algorithm: str = "sha256") -> str:
        """Calculate file hash for result correlation."""
        hash_func = hashlib.new(algorithm)
        try:
            with open(file_path, "rb") as f:
                for chunk in iter(lambda: f.read(8192), b""):
                    hash_func.update(chunk)
            return hash_func.hexdigest()
        except Exception as e:
            logger.warning("Could not calculate hash for %s: %s", file_path, str(e))
            return "hash_error"

    def get_rule_info(self) -> Dict[str, Any]:
        """Get information about loaded rules."""
        if not self.rules:
            return {"status": "not_loaded"}
        
        return {
            "loaded_rules": self.loaded_rules_count,
            "failed_rules": len(self.failed_rules),
            "rules_directory": self.rules_path,
            "valid_rule_files": list(self.valid_rule_paths.keys()),
            "failed_rule_files": self.failed_rules
        }

    def validate_rule_syntax(self, rule_content: str) -> Dict[str, Any]:
        """
        Validate YARA rule syntax without loading.
        
        Args:
            rule_content: YARA rule string to validate
        
        Returns:
            Validation result dict
        """
        try:
            yara.compile(source=rule_content)
            return {"valid": True, "error": None}
        except yara.SyntaxError as e:
            return {"valid": False, "error": str(e)}
        except Exception as e:
            return {"valid": False, "error": str(e)}


# =========================
# CONVENIENCE FUNCTIONS
# =========================
def quick_scan(file_path: str, rules_path: str, timeout: int = 30) -> Dict[str, Any]:
    """
    One-shot scan function for simple use cases.
    
    Args:
        file_path: File to scan
        rules_path: Directory containing YARA rules
        timeout: Scan timeout
    
    Returns:
        Scan result dict
    """
    scanner = YaraScanner(rules_path, timeout)
    scanner.load_rules()
    return scanner.scan_file(file_path)