"""
Raven Malware Engine — Feature Engineering Layer  (Phase 4)
=============================================================
Converts a completed static-analysis report into a flat, ML-ready feature
vector. This module is purely additive: it consumes data that earlier
pipeline stages have *already computed* and never re-parses the target
file, never touches the network, and never mutates the existing report
schema. It is designed to sit at the very end of the pipeline:

    File -> Static Analysis -> JSON Report -> Feature Engineering -> Feature Vector

Usage
-----
    from feature_engineering import FeatureExtractor

    extractor = FeatureExtractor(analysis_report)
    features  = extractor.extract()
    analysis_report["features"] = features

`analysis_report` is the same dict produced by `OutputFormatter.format()`
(and returned by `MalwareAnalysisPipeline.run()`), i.e. it has the shape:

    {
        "file_info":     {...},
        "static_analysis": {"apis": [...], "strings": [...], ...},
        "pe_analysis":    {...},
        "threat_intel":   {...},
        "mitre_attack":   {...},
    }

Two optional keyword arguments — `raw_pe_analysis` and `raw_file_info` —
let a caller with access to pipeline internals (e.g. `pipeline.py`, which
still holds the *un-trimmed* `PEParser.parse()` / `FileAnalyzer.analyze()`
dictionaries before `OutputFormatter` narrows them for the API/UI) pass
that richer data through. This lets a small number of PE-level features
(overlay, debug/PDB, digital signature, exports, TLS callbacks) be
computed from data that was already extracted in Stage 3/1 of the
pipeline, instead of being silently zeroed out or — worse — re-parsed
from the file a second time. When those extra dicts are not supplied
(e.g. when `FeatureExtractor` is run standalone against a saved
`reports/*.json` file) every feature still gets a safe, well-defined
default and extraction never raises.

Design goals
------------
* Flat output only. No nested dicts/lists — every value is a bool, int,
  float, or (for the handful of identifier-style fields) a short string.
* No feature is computed from data the pipeline hasn't already produced.
* Every extractor method degrades to safe defaults on missing/malformed
  input; a missing section of the report can never raise an exception.
* Threat-style features (`possible_dropper`, `possible_ransomware`, ...)
  are *engineered signals* for a future model to consume — they are
  heuristic combinations of lower-level features, not verdicts. They are
  intentionally uncorrelated with (and independent of) the existing
  `threat_intel.classification` field produced by `threat_scorer.py`.
"""

from __future__ import annotations

import re
import statistics
from typing import Any, Dict, Iterable, List, Optional, Sequence

# ─────────────────────────────────────────────────────────────────────────────
# SEMANTIC API CATEGORIES
# ─────────────────────────────────────────────────────────────────────────────
# Import strings in this codebase are formatted as "dll:FunctionName"
# (see PEParser._get_imports). Matching is done case-insensitively against
# the function-name portion so DLL casing/aliasing never affects results.
#
# These lists intentionally favor precision over recall: each entry is a
# well-known WinAPI symbol with a specific, documented behavioral meaning.
# Generic/ambiguous APIs are deliberately excluded to keep signal quality
# high (per the "senior detection engineer" guidance — no noisy features).

_PROCESS_INJECTION_APIS = frozenset({
    "virtualallocex", "writeprocessmemory", "createremotethread",
    "ntcreatethreadex", "rtlcreateuserthread", "queueuserapc",
    "ntmapviewofsection", "mapviewofsection", "ntunmapviewofsection",
    "ntwritevirtualmemory", "ntqueueapcthread", "setwindowshookexa",
    "setwindowshookexw", "ntcreateprocessex", "ntcreatesection",
    "processhollowing", "setthreadcontext", "ntresumethread",
})

_NETWORKING_APIS = frozenset({
    "socket", "connect", "send", "recv", "wsastartup", "wsasocketa",
    "wsasocketw", "internetopena", "internetopenw", "internetconnecta",
    "internetconnectw", "httpsendrequesta", "httpsendrequestw",
    "httpopenrequesta", "httpopenrequestw", "urldownloadtofilea",
    "urldownloadtofilew", "winhttpopen", "winhttpconnect",
    "winhttpsendrequest", "winhttpopenrequest", "gethostbyname",
    "getaddrinfo", "wsaconnect", "bind", "listen", "accept",
})

_REGISTRY_APIS = frozenset({
    "regopenkeya", "regopenkeyw", "regopenkeyexa", "regopenkeyexw",
    "regsetvalueexa", "regsetvalueexw", "regcreatekeya", "regcreatekeyw",
    "regcreatekeyexa", "regcreatekeyexw", "regdeletekeya", "regdeletekeyw",
    "regdeletevaluea", "regdeletevaluew", "regqueryvalueexa",
    "regqueryvalueexw", "regenumkeyexa", "regenumkeyexw",
})

_CRYPTO_APIS = frozenset({
    "cryptencrypt", "cryptdecrypt", "cryptacquirecontexta",
    "cryptacquirecontextw", "cryptgenkey", "cryptderivekey",
    "cryptcreatehash", "crypthashdata", "cryptexportkey",
    "cryptimportkey", "bcryptencrypt", "bcryptdecrypt",
    "bcryptgenrandom", "bcryptderivekeypbkdf2", "cryptprotectdata",
    "cryptunprotectdata", "cryptstringtobinarya", "cryptstringtobinaryw",
})

_PERSISTENCE_APIS = frozenset({
    "regsetvalueexa", "regsetvalueexw", "regcreatekeyexa",
    "regcreatekeyexw", "createservicea", "createservicew",
    "setserviceobjectstatus", "iactivescheduledworkdefinition",
    "taskschedulerclass", "setfileattributesa", "setfileattributesw",
    "startservicea", "startservicew", "changeserviceconfiga",
    "changeserviceconfigw",
})

_SERVICE_APIS = frozenset({
    "createservicea", "createservicew", "openscmanagera",
    "openscmanagerw", "startservicea", "startservicew",
    "controlservice", "deleteservice", "changeserviceconfiga",
    "changeserviceconfigw", "queryservicestatus", "openservicea",
    "openservicew",
})

_DEBUG_APIS = frozenset({
    "isdebuggerpresent", "checkremotedebuggerpresent",
    "ntqueryinformationprocess", "outputdebugstringa",
    "outputdebugstringw", "ntsetinformationthread", "ntquerysysteminformation",
    "getthreadcontext", "setthreadcontext", "closehandle",
    "findwindowa", "findwindoww", "zwqueryinformationprocess",
})

_MEMORY_APIS = frozenset({
    "virtualalloc", "virtualallocex", "virtualprotect", "virtualprotectex",
    "virtualfree", "heapalloc", "heapcreate", "mapviewoffile",
    "unmapviewoffile", "ntallocatevirtualmemory", "ntprotectvirtualmemory",
    "ntfreevirtualmemory", "writeprocessmemory", "readprocessmemory",
})

_FILESYSTEM_APIS = frozenset({
    "createfilea", "createfilew", "writefile", "readfile", "deletefilea",
    "deletefilew", "movefilea", "movefilew", "copyfilea", "copyfilew",
    "findfirstfilea", "findfirstfilew", "setfileattributesa",
    "setfileattributesw", "createdirectorya", "createdirectoryw",
    "removedirectorya", "removedirectoryw",
})

_TOKEN_APIS = frozenset({
    "opentokenprocess", "openprocesstoken", "openthreadtoken",
    "adjusttokenprivileges", "duplicatetokenex", "settokeninformation",
    "gettokeninformation", "createprocesswithtokenw",
    "createprocesswithlogonw", "impersonateloggedonuser",
    "lookupprivilegevaluea", "lookupprivilegevaluew",
})

_PROCESS_CREATION_APIS = frozenset({
    "createprocessa", "createprocessw", "createprocessasusera",
    "createprocessasuserw", "shellexecutea", "shellexecutew",
    "shellexecuteexa", "shellexecuteexw", "winexec", "wmiexecuteonelock",
    "createprocesswithtokenw", "ntcreateuserprocess",
})

_API_CATEGORY_MAP = {
    "process_injection": _PROCESS_INJECTION_APIS,
    "networking":         _NETWORKING_APIS,
    "registry":            _REGISTRY_APIS,
    "crypto":              _CRYPTO_APIS,
    "persistence":         _PERSISTENCE_APIS,
    "service":             _SERVICE_APIS,
    "debug":               _DEBUG_APIS,
    "memory":              _MEMORY_APIS,
    "filesystem":          _FILESYSTEM_APIS,
    "token":               _TOKEN_APIS,
    "process_creation":    _PROCESS_CREATION_APIS,
}

# ─────────────────────────────────────────────────────────────────────────────
# STRING / BEHAVIORAL PATTERNS
# ─────────────────────────────────────────────────────────────────────────────

_POWERSHELL_RE = re.compile(r"powershell(?:\.exe)?", re.IGNORECASE)
_ENCODED_CMD_RE = re.compile(
    r"-(?:e|enc|encodedcommand)\b|-nop\b|-noni\b|-w(?:indowstyle)?\s+hidden|-exec(?:utionpolicy)?\s+bypass",
    re.IGNORECASE,
)
_BASE64_RE = re.compile(r"(?:[A-Za-z0-9+/]{40,}={0,2})")
_CMD_USAGE_RE = re.compile(r"cmd(?:\.exe)?\s*/c\b", re.IGNORECASE)
_WMI_RE = re.compile(r"\bwmic\b|winmgmts:|root\\cimv2", re.IGNORECASE)
_OFFICE_MACRO_RE = re.compile(
    r"autoopen|auto_open|document_open|vbaproject|thisdocument|shell\(|createobject\(",
    re.IGNORECASE,
)
_SUSPICIOUS_UA_RE = re.compile(
    r"^(?:curl|python-requests|wget|go-http-client|java/)|mozilla/4\.0 \(compatible; msie 6\.0",
    re.IGNORECASE,
)
_ZW_UNICODE_RE = re.compile(r"[\u200b-\u200f\u202a-\u202e\ufeff]")

_LOLBIN_NAMES = (
    "rundll32", "regsvr32", "certutil", "mshta", "bitsadmin",
    "wmic", "installutil", "msbuild", "forfiles", "cscript", "wscript",
    "regasm", "regsvcs", "msiexec", "schtasks",
)

# Rule-name / namespace prefixes used throughout this project's YARA corpus
# (see yara/*.yar file naming convention: APT_, MALW_, RAT_, RANSOM_, POS_,
# EK_, TOOLKIT_). Used to derive coarse "matched rule category" features
# without needing per-rule metadata.
_YARA_CATEGORY_PREFIXES = {
    "ransomware": ("ransom_",),
    "rat":        ("rat_",),
    "apt":        ("apt_",),
    "trojan":     ("malw_", "trojan_"),
    "packer":     ("packer",),
    "toolkit":    ("toolkit_",),
    "pos":        ("pos_",),
    "exploit_kit": ("ek_",),
}

_HIGH_ENTROPY_THRESHOLD = 7.2  # bits/byte; matches PEParser section heuristic
_LONG_STRING_THRESHOLD = 200   # chars


def _lower(value: Any) -> str:
    return str(value or "").lower()


def _safe_float(value: Any, default: float = 0.0) -> float:
    try:
        return float(value)
    except (TypeError, ValueError):
        return default


def _safe_int(value: Any, default: int = 0) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


class FeatureExtractor:
    """
    Builds a flat, machine-learning-ready feature dictionary from an
    already-completed Raven static analysis report.

    Parameters
    ----------
    analysis : dict
        The standard pipeline report (`file_info`, `static_analysis`,
        `pe_analysis`, `threat_intel`, `mitre_attack`). This is the same
        object `OutputFormatter.format()` returns and that gets written
        to `reports/*.json` — nothing about its schema is changed.
    raw_pe_analysis : dict, optional
        The *un-trimmed* dict returned by `PEParser.parse()`, if the
        caller still has it (pipeline.py does, before OutputFormatter
        narrows it). Adds overlay / debug / signature / exports / TLS
        features. Safe to omit.
    raw_file_info : dict, optional
        The *un-trimmed* dict returned by `FileAnalyzer.analyze()`.
        Adds installer-framework / embedded-PE features. Safe to omit.
    """

    def __init__(
        self,
        analysis: Dict[str, Any],
        raw_pe_analysis: Optional[Dict[str, Any]] = None,
        raw_file_info: Optional[Dict[str, Any]] = None,
    ) -> None:
        self.analysis = analysis or {}
        self.file_info = self.analysis.get("file_info") or {}
        self.static = self.analysis.get("static_analysis") or {}
        self.pe = self.analysis.get("pe_analysis") or {}
        self.threat_intel = self.analysis.get("threat_intel") or {}
        self.mitre = self.analysis.get("mitre_attack") or {}

        # Optional richer sources (pipeline-internal, pre-trim)
        self.raw_pe = raw_pe_analysis or {}
        self.raw_file_info = raw_file_info or {}

        # Reused across multiple extractors — computed once.
        self._apis: List[str] = list(self.pe.get("imports") or self.static.get("apis") or [])
        self._strings: List[str] = list(self.static.get("strings") or [])

    # ── Public API ───────────────────────────────────────────────────────────

    def extract(self) -> Dict[str, Any]:
        """Return the complete flat feature dictionary."""
        features: Dict[str, Any] = {}
        features.update(self._pe_features())
        features.update(self._api_features())
        features.update(self._string_features())
        features.update(self._ioc_features())
        features.update(self._yara_features())
        features.update(self._trust_features())
        features.update(self._threat_heuristic_features())
        return features

    # ── PE features ──────────────────────────────────────────────────────────

    def _pe_features(self) -> Dict[str, Any]:
        sections: List[Dict[str, Any]] = self.pe.get("sections") or []
        imports: List[str] = self._apis
        entry_point = self.pe.get("entry_point") or {}

        entropies = [
            _safe_float(s.get("entropy")) for s in sections if isinstance(s, dict)
        ]
        high_entropy_sections = sum(1 for e in entropies if e > _HIGH_ENTROPY_THRESHOLD)
        avg_section_entropy = round(statistics.fmean(entropies), 4) if entropies else 0.0
        any_packer_name = any(
            isinstance(s, dict) and s.get("is_packer_name") for s in sections
        )
        any_wx_section = any(
            isinstance(s, dict) and s.get("is_wx") for s in sections
        )
        any_large_virtual = any(
            isinstance(s, dict) and s.get("large_virtual") for s in sections
        )

        # Overlay / debug / exports / signature / TLS: prefer the raw,
        # un-trimmed PE dict if the caller supplied one (pipeline.py does);
        # otherwise fall back to whatever the trimmed `pe_analysis` exposes.
        pe_rich = self.raw_pe or self.pe
        overlay = pe_rich.get("overlay") or {}
        debug_info = pe_rich.get("debug_info") or {}
        exports = pe_rich.get("exports") or {}
        signature = pe_rich.get("signature") or {}
        tls = pe_rich.get("tls") or {}

        entry_in_exec_section = self._entry_point_in_executable_section(
            entry_point, sections
        )

        return {
            "has_pe": bool(self.file_info.get("is_pe") or bool(self.pe)),
            "has_imports": bool(imports),
            "import_count": len(imports),
            "export_count": _safe_int(exports.get("count", 0)),
            "section_count": len(sections),
            "resource_count": _safe_int(pe_rich.get("resource_count", 0)),
            "debug_present": bool(debug_info.get("pdb_path")) or bool(debug_info.get("debug_guid")),
            "pdb_path_leaked": bool(debug_info.get("pdb_path")),
            "suspicious_pdb_path": bool(debug_info.get("suspicious_pdb")),
            "certificate_present": bool(signature.get("is_signed")),
            "overlay_exists": bool(overlay.get("present")),
            "overlay_high_entropy": _safe_float(overlay.get("entropy")) > _HIGH_ENTROPY_THRESHOLD,
            "packed": bool(any_packer_name or high_entropy_sections > 0),
            "high_entropy_sections": high_entropy_sections,
            "avg_section_entropy": avg_section_entropy,
            "entry_point_in_executable_section": entry_in_exec_section,
            "has_wx_section": bool(any_wx_section),
            "has_large_virtual_size_section": bool(any_large_virtual),
            "has_tls_callbacks": bool(tls.get("present")),
            "tls_callback_count": _safe_int(tls.get("callback_count", 0)),
            "is_dotnet": bool(self.pe.get("is_dotnet")),
            "has_critical_apis": bool(self.pe.get("has_critical_apis")),
            "has_dangerous_apis": bool(self.pe.get("has_dangerous_apis")),
        }

    @staticmethod
    def _entry_point_in_executable_section(
        entry_point: Dict[str, Any], sections: Sequence[Dict[str, Any]]
    ) -> bool:
        ep = entry_point.get("decimal") if isinstance(entry_point, dict) else None
        if ep is None:
            return False
        for sec in sections:
            if not isinstance(sec, dict) or not sec.get("executable"):
                continue
            va = sec.get("virtual_address") or {}
            start = va.get("decimal") if isinstance(va, dict) else None
            size = sec.get("virtual_size")
            if start is None or size is None:
                continue
            if start <= ep < start + size:
                return True
        return False

    # ── API / import semantic features ──────────────────────────────────────

    def _api_features(self) -> Dict[str, Any]:
        names = [self._api_func_name(a) for a in self._apis]
        out: Dict[str, Any] = {}
        for category, api_set in _API_CATEGORY_MAP.items():
            count = sum(1 for n in names if n in api_set)
            out[f"uses_{category}_apis"] = count > 0
            out[f"{category}_api_count"] = count
        return out

    @staticmethod
    def _api_func_name(api_entry: str) -> str:
        """'kernel32:CreateFileW' -> 'createfilew'."""
        text = str(api_entry or "")
        func = text.split(":", 1)[1] if ":" in text else text
        return func.strip().lower()

    # ── String features ──────────────────────────────────────────────────────

    def _string_features(self) -> Dict[str, Any]:
        strings = self._strings
        joined_sample = "\n".join(strings[:20000])  # cap for perf on huge dumps

        powershell_count = len(_POWERSHELL_RE.findall(joined_sample))
        encoded_cmd_count = len(_ENCODED_CMD_RE.findall(joined_sample))
        base64_count = len(_BASE64_RE.findall(joined_sample))
        cmd_count = len(_CMD_USAGE_RE.findall(joined_sample))
        wmi_count = len(_WMI_RE.findall(joined_sample))
        office_macro_hit = bool(_OFFICE_MACRO_RE.search(joined_sample))
        suspicious_ua_hit = any(_SUSPICIOUS_UA_RE.search(s) for s in strings)
        unicode_abuse_hit = bool(_ZW_UNICODE_RE.search(joined_sample))

        lower_strings = [s.lower() for s in strings]
        lolbin_hits = {name for name in _LOLBIN_NAMES if any(name in s for s in lower_strings)}

        long_encoded = sum(
            1 for s in strings
            if len(s) >= _LONG_STRING_THRESHOLD and _BASE64_RE.search(s)
        )

        lengths = [len(s) for s in strings]
        avg_len = round(statistics.fmean(lengths), 2) if lengths else 0.0
        unique_ratio = round(len(set(strings)) / len(strings), 4) if strings else 0.0

        string_analysis = self.static.get("string_analysis") or {}

        return {
            "has_powershell": powershell_count > 0,
            "powershell_count": powershell_count,
            "has_encoded_commands": encoded_cmd_count > 0,
            "encoded_command_count": encoded_cmd_count,
            "has_base64": base64_count > 0,
            "base64_count": base64_count,
            "has_long_encoded_strings": long_encoded > 0,
            "long_encoded_string_count": long_encoded,
            "has_cmd_usage": cmd_count > 0,
            "cmd_usage_count": cmd_count,
            "has_wmi": wmi_count > 0,
            "wmi_count": wmi_count,
            "has_rundll32": "rundll32" in lolbin_hits,
            "has_regsvr32": "regsvr32" in lolbin_hits,
            "has_certutil": "certutil" in lolbin_hits,
            "has_mshta": "mshta" in lolbin_hits,
            "has_bitsadmin": "bitsadmin" in lolbin_hits,
            "has_lolbins": len(lolbin_hits) > 0,
            "lolbin_count": len(lolbin_hits),
            "has_office_macro": office_macro_hit,
            "has_suspicious_user_agent": suspicious_ua_hit,
            "has_unicode_abuse": unicode_abuse_hit,
            "has_obfuscation_indicators": bool(
                string_analysis.get("likely_obfuscated")
            ) or unicode_abuse_hit,
            "obfuscated_ratio": _safe_float(string_analysis.get("obfuscated_ratio")),
            "string_total_count": _safe_int(string_analysis.get("total", len(strings))),
            "string_avg_length": avg_len,
            "string_unique_ratio": unique_ratio,
            "has_embedded_pe": bool(string_analysis.get("has_embedded_pe")),
            "strings_truncated": bool(string_analysis.get("truncated")),
        }

    # ── IOC features ─────────────────────────────────────────────────────────

    def _ioc_features(self) -> Dict[str, Any]:
        ips: List[str] = self.static.get("ips") or []
        ipv6: List[str] = self.static.get("ipv6") or []
        domains: List[str] = self.static.get("domains") or []
        urls: List[str] = self.static.get("urls") or []
        emails: List[str] = self.static.get("emails") or []
        reg_keys: List[str] = self.static.get("registry_keys") or []
        win_paths: List[str] = self.static.get("win_paths") or []
        unix_paths: List[str] = self.static.get("unix_paths") or []
        embedded_hashes: Dict[str, Any] = self.static.get("embedded_hashes") or {}
        btc: List[str] = self.static.get("bitcoin_addresses") or []
        eth: List[str] = self.static.get("ethereum_addresses") or []
        endpoints: List[Any] = self.static.get("suspicious_endpoints") or []
        user_agents: List[str] = self.static.get("user_agents") or []

        public_ip_count = sum(1 for ip in ips if not self._is_private_ip(ip))
        private_ip_count = len(ips) - public_ip_count

        hash_count = 0
        if isinstance(embedded_hashes, dict):
            hash_count = sum(
                len(v) for v in embedded_hashes.values() if isinstance(v, (list, tuple))
            )
        elif isinstance(embedded_hashes, (list, tuple)):
            hash_count = len(embedded_hashes)

        wallet_count = len(btc) + len(eth)

        return {
            "public_ip_count": public_ip_count,
            "private_ip_count": private_ip_count,
            "ipv6_count": len(ipv6),
            "has_ip": bool(ips or ipv6),
            "domain_count": len(domains),
            "has_domain": bool(domains),
            "url_count": len(urls),
            "has_url": bool(urls),
            "email_count": len(emails),
            "has_email": bool(emails),
            "registry_count": len(reg_keys),
            "has_registry_keys": bool(reg_keys),
            "windows_path_count": len(win_paths),
            "linux_path_count": len(unix_paths),
            "hash_count": hash_count,
            "bitcoin_address_count": len(btc),
            "ethereum_address_count": len(eth),
            "has_wallet_address": wallet_count > 0,
            "suspicious_endpoint_count": len(endpoints),
            "has_suspicious_endpoints": bool(endpoints),
            "user_agent_count": len(user_agents),
            "has_user_agent": bool(user_agents),
        }

    @staticmethod
    def _is_private_ip(ip: str) -> bool:
        parts = str(ip).split(".")
        if len(parts) != 4 or not all(p.isdigit() for p in parts):
            return False
        octets = [int(p) for p in parts]
        a, b = octets[0], octets[1]
        if a == 10:
            return True
        if a == 172 and 16 <= b <= 31:
            return True
        if a == 192 and b == 168:
            return True
        if a == 127:
            return True
        return False

    # ── YARA features ────────────────────────────────────────────────────────

    def _yara_features(self) -> Dict[str, Any]:
        matches: List[Dict[str, Any]] = self.static.get("yara_matches") or []
        scan_meta: Dict[str, Any] = self.static.get("yara_scan_meta") or {}

        severities = [_lower(m.get("severity")) for m in matches if isinstance(m, dict)]
        rule_names = [_lower(m.get("rule_name")) for m in matches if isinstance(m, dict)]

        category_hits = {
            cat: any(
                name.startswith(prefixes) for name in rule_names
            )
            for cat, prefixes in _YARA_CATEGORY_PREFIXES.items()
        }
        matched_categories = sum(1 for hit in category_hits.values() if hit)

        critical = severities.count("critical")
        high = severities.count("high")
        medium = severities.count("medium")
        low = severities.count("low")
        total = len(matches)

        family_confidence = round((critical * 1.0 + high * 0.6) / total, 4) if total else 0.0

        return {
            "yara_match_count": total or _safe_int(scan_meta.get("match_count", 0)),
            "critical_rule_matched": critical > 0,
            "high_rule_matched": high > 0,
            "medium_rule_matched": medium > 0,
            "low_rule_matched": low > 0,
            "suspicious_family_match": matched_categories > 0,
            "malware_family_confidence": family_confidence,
            "matched_rule_categories_count": matched_categories,
            "ransomware_rule_matched": category_hits["ransomware"],
            "rat_rule_matched": category_hits["rat"],
            "apt_rule_matched": category_hits["apt"],
            "trojan_rule_matched": category_hits["trojan"],
            "packer_rule_matched": category_hits["packer"],
            "toolkit_rule_matched": category_hits["toolkit"],
        }

    # ── Trust / signing features ────────────────────────────────────────────

    def _trust_features(self) -> Dict[str, Any]:
        pe_rich = self.raw_pe or self.pe
        signature = pe_rich.get("signature") or {}
        trust_decision = self.threat_intel.get("trust_decision") or {}
        context = self.threat_intel.get("context") or {}
        identity = context.get("identity") or {}

        digitally_signed = bool(signature.get("is_signed"))
        signature_valid = bool(signature.get("signature_valid"))
        publisher_trusted = bool(
            identity.get("publisher_trusted") or trust_decision.get("publisher_trusted")
        )

        tier = _lower(trust_decision.get("tier"))
        score_cap = _safe_int(trust_decision.get("score_cap", 100), 100)

        return {
            "digitally_signed": digitally_signed,
            "signature_valid": signature_valid,
            "trusted_publisher": publisher_trusted,
            "known_vendor": publisher_trusted,
            "unknown_vendor": digitally_signed and not publisher_trusted,
            "certificate_expired": bool(signature.get("certificate_expired", False)),
            "trust_score_cap": score_cap,
            "is_high_trust_tier": tier in {"tier1_verified", "tier2_trusted", "trusted", "verified"},
            "is_untrusted_tier": tier in {"tier5_untrusted", "untrusted"},
        }

    # ── Engineered threat heuristics (NOT final labels) ─────────────────────

    def _threat_heuristic_features(self) -> Dict[str, Any]:
        pe_feats = self._pe_features()
        api_feats = self._api_features()
        str_feats = self._string_features()
        ioc_feats = self._ioc_features()
        yara_feats = self._yara_features()
        trust_feats = self._trust_features()

        file_entropy = _safe_float(self.file_info.get("entropy"))
        high_entropy = file_entropy > _HIGH_ENTROPY_THRESHOLD or pe_feats["high_entropy_sections"] > 0

        suspicious_sections = bool(
            pe_feats["has_wx_section"]
            or pe_feats["high_entropy_sections"] > 0
            or pe_feats["has_large_virtual_size_section"]
        )
        suspicious_imports = bool(pe_feats["has_dangerous_apis"] or pe_feats["has_critical_apis"])
        suspicious_strings = bool(
            str_feats["has_obfuscation_indicators"]
            or str_feats["has_encoded_commands"]
            or str_feats["has_lolbins"]
        )
        obfuscated = bool(
            str_feats["has_obfuscation_indicators"]
            or str_feats["obfuscated_ratio"] >= 0.5
            or pe_feats["packed"]
        )

        has_net = api_feats["uses_networking_apis"] or ioc_feats["has_url"] or ioc_feats["has_domain"]
        has_persist = api_feats["uses_persistence_apis"] or api_feats["uses_service_apis"]
        has_inject = api_feats["uses_process_injection_apis"] or api_feats["uses_token_apis"]
        has_fs = api_feats["uses_filesystem_apis"]
        has_proc_create = api_feats["uses_process_creation_apis"]
        has_crypto = api_feats["uses_crypto_apis"]
        no_trust = not trust_feats["trusted_publisher"]

        possible_dropper = bool(
            has_proc_create and has_fs and no_trust and not str_feats["has_office_macro"]
        )
        possible_downloader = bool(
            has_net and (str_feats["has_lolbins"] or str_feats["has_bitsadmin"]
                         or str_feats["has_certutil"]) and ioc_feats["has_url"]
        )
        possible_rat = bool(
            has_net and has_inject and has_persist and no_trust
        )
        possible_infostealer = bool(
            ioc_feats["has_wallet_address"]
            or (has_crypto and has_fs and has_net and ioc_feats["has_registry_keys"])
        )
        possible_ransomware = bool(
            yara_feats["ransomware_rule_matched"]
            or (has_crypto and has_fs and pe_feats["has_dangerous_apis"] and no_trust)
        )
        possible_loader = bool(
            pe_feats["has_tls_callbacks"]
            or (has_inject and pe_feats["overlay_exists"] and api_feats["uses_memory_apis"])
        )
        possible_trojan = bool(
            has_persist and has_net and no_trust and not trust_feats["digitally_signed"]
        )

        return {
            "packed": pe_feats["packed"],
            "obfuscated": obfuscated,
            "suspicious_imports": suspicious_imports,
            "suspicious_strings": suspicious_strings,
            "suspicious_resources": pe_feats["resource_count"] > 50,
            "suspicious_sections": suspicious_sections,
            "high_entropy": high_entropy,
            "possible_dropper": possible_dropper,
            "possible_downloader": possible_downloader,
            "possible_rat": possible_rat,
            "possible_infostealer": possible_infostealer,
            "possible_ransomware": possible_ransomware,
            "possible_loader": possible_loader,
            "possible_trojan": possible_trojan,
        }


# ─────────────────────────────────────────────────────────────────────────────
# MODULE-LEVEL CONVENIENCE FUNCTIONS
# ─────────────────────────────────────────────────────────────────────────────

def extract_features(
    analysis: Dict[str, Any],
    raw_pe_analysis: Optional[Dict[str, Any]] = None,
    raw_file_info: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Convenience wrapper: build a `FeatureExtractor` and run `extract()`."""
    return FeatureExtractor(
        analysis, raw_pe_analysis=raw_pe_analysis, raw_file_info=raw_file_info
    ).extract()


def attach_features(
    analysis: Dict[str, Any],
    raw_pe_analysis: Optional[Dict[str, Any]] = None,
    raw_file_info: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """
    Compute the feature vector and append it to `analysis["features"]`
    in place, then return `analysis` for convenient chaining.

    This is the exact integration point pipeline.py uses:
        result = attach_features(result, raw_pe_analysis=pe_analysis,
                                  raw_file_info=file_info)
    Every existing key in `analysis` is left untouched.
    """
    analysis["features"] = extract_features(
        analysis, raw_pe_analysis=raw_pe_analysis, raw_file_info=raw_file_info
    )
    return analysis
