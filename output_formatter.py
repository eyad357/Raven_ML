# file: output_formatter.py
"""
Raven Malware Engine — Output Formatter v9.0
=============================================
Assembles the final structured analysis report from per-stage results.

v9.0 changes over v8.0
-----------------------
NETWORK REGRESSION FIX  (HIGH PRIORITY)
  * `_is_noise_domain()` over-filtering corrected:
    - SLD minimum length reduced from 3 to 2 chars (valid domains like "go.io",
      "t.co", "dl.acm.org" were wrongly excluded)
    - `_INTERNAL_SYMBOL_DOMAINS` no longer blindly removes SLDs; it now only
      applies when the domain has NO tld or when the tld itself is clearly junk.
      Previously, entries like "api.malicious.xyz" could be stripped if "api"
      appeared in the symbol list as the SLD — this was wrong.
    - Additional noise guard: domains where ALL labels are single characters
      (e.g. "a.b.c") are now filtered — these are not real FQDNs.
    - Digit-only SLD check remains but only applies when the SLD is >= 3 digits
      (e.g. "192.net" is now kept; "1234.net" is filtered).

  * `_compute_network_risk_summary()` enriched:
    - `urls_detected`    : count of raw URLs found (new field)
    - `suspicious_paths` : list of URL paths matching C2/malware patterns
    - `ip_risk_summary`  : summarized IP risk from ip metadata if available
    - `raw_indicators`   : full list of all risk_indicator strings across all
      non-whitelisted domains (capped at 20) — powers Expert Mode IOC table
    - `all_suspicious`   : combined list of all non-whitelisted, non-low-risk
      domain entries (sorted by risk) — powers Expert Mode domain table

  * Expert Mode IOC table data pre-computed server-side so frontend doesn't
    need to iterate and re-sort raw domain lists.

BACKWARD COMPATIBILITY
  * All existing output keys preserved verbatim.
  * New fields are additive.
"""

import logging
from typing import Any, Dict, List, Optional, Tuple

logger = logging.getLogger(__name__)

# ── Strings that look like domains but are framework/system symbols ─────────
# IMPORTANT: these are matched against the SLD ONLY when the full domain has
# no real TLD context (i.e. the "domain" is just one or two labels that
# are clearly not a hostname). The symbol list is NOT applied to SLDs of
# multi-part domains that have legitimate TLDs.
_INTERNAL_SYMBOL_DOMAINS = frozenset({
    "v8", "gl", "nan", "inf", "nil", "null", "true", "false",
    "yes", "no", "err", "log",
    "net", "ftp", "ssh", "ssl", "tls", "dns", "udp", "tcp",
    "rpc", "ipc", "oid", "uid", "gid", "pid", "tid",
})

# TLDs that confirm a domain entry is a real hostname (not a junk artifact)
_REAL_TLDS = frozenset({
    "com", "net", "org", "io", "co", "dev", "app", "gov", "edu",
    "uk", "de", "fr", "ca", "au", "nl", "se", "ch", "jp", "kr",
    "sg", "us", "ru", "cn", "br", "in", "it", "es", "mx", "pl",
    "xyz", "top", "club", "pw", "icu", "vip", "ltd", "link", "buzz",
    "cyou", "cc", "tk", "ml", "ga", "cf", "gq",
    "info", "biz", "online", "site", "live", "store", "shop",
    "tech", "cloud", "network", "systems", "solutions",
})

# URL paths that strongly suggest C2 or malware infrastructure
_SUSPICIOUS_PATHS = frozenset({
    "/gate", "/panel", "/admin", "/c2", "/cnc", "/payload",
    "/upload", "/download/", "/cmd", "/command", "/beacon",
    "/check", "/update", "/ping", "/callback", "/shell",
    "/bot", "/bot.php", "/gate.php", "/panel.php", "/connect",
    "/task", "/tasks", "/worker", "/relay", "/proxy",
    "/index.php", "/post.php", "/data.php", "/info.php",
})


def _is_noise_domain(entry: Dict[str, Any]) -> bool:
    """
    Return True for domain entries that are almost certainly not real
    external hostnames and should be excluded from the network view.

    v9.0 fix: significantly less aggressive filtering.

    Filters applied
    ---------------
    1. Empty or missing domain field
    2. All-digit-and-dot entries (misclassified IPs)
    3. Domain has no dot at all (single-label — not a real domain)
    4. All labels are single characters (e.g. "a.b.c") — not a real FQDN
    5. TLD is purely numeric (shouldn't happen)
    6. SLD starts with a digit AND the SLD is 4+ chars (version strings like
       "3141.net"; short numeric SLDs like "1x.net" could be legit short codes)
    7. SLD is purely numeric AND >= 3 digits (IP-like artifact)
    8. Exact match against known framework symbol names AND the TLD is not in
       _REAL_TLDS (prevents filtering "api.malicious.xyz" while still catching
       junk two-label artifacts like "net.log")
    """
    domain = entry.get("domain", "")
    if not domain:
        return True

    # Must contain at least one dot to be a real FQDN
    if "." not in domain:
        return True

    # All digits and dots → IP-like, already handled elsewhere
    if all(c in "0123456789." for c in domain):
        return True

    parts = domain.split(".")
    tld   = parts[-1].lower() if len(parts) >= 1 else ""
    sld   = parts[-2].lower() if len(parts) >= 2 else parts[0].lower()

    # TLD that's purely numeric (shouldn't happen, but defend against it)
    if tld.isdigit():
        return True

    # All labels are single characters → "a.b.c" style junk
    if all(len(p) == 1 for p in parts):
        return True

    # Very short sld (1 char) — almost certainly junk UNLESS whitelisted or has real TLD
    if len(sld) == 1 and tld not in _REAL_TLDS:
        return True

    # SLD starts with digit AND is long → version string like "3141.net"
    if sld and sld[0].isdigit() and len(sld) >= 4:
        return True

    # SLD is purely numeric AND 3+ digits → IP-like artifact (e.g. "192.net")
    if sld.isdigit() and len(sld) >= 3:
        return True

    # Known framework/internal symbol — ONLY filter if TLD is not a real hostname TLD
    # This prevents "api.evil.xyz" from being filtered because "api" is in the list
    if sld in _INTERNAL_SYMBOL_DOMAINS and tld not in _REAL_TLDS:
        return True

    return False


def _classify_url_path_risk(url: str) -> Optional[str]:
    """
    Check if a URL's path matches known C2/malware infrastructure patterns.
    Returns the suspicious path component if matched, None otherwise.
    """
    try:
        # Strip protocol
        after_proto = url.split("://", 1)[1] if "://" in url else url
        # Get path component
        path_start = after_proto.find("/")
        if path_start == -1:
            return None
        path = after_proto[path_start:].lower()

        for pattern in _SUSPICIOUS_PATHS:
            if path.startswith(pattern) or path == pattern.rstrip("/"):
                return path[:60]  # cap length for display
    except Exception as exc:
        logger.debug("URL path risk classification skipped for %r: %s", url, exc)
    return None


class OutputFormatter:
    """
    Converts raw, per-stage analysis data into a single structured report dict.

    Parameters
    ----------
    file_info    : dict   From FileAnalyzer.analyze()
    hashes       : dict   From HashCalculator.calculate_hashes()
    data         : dict   Cleaned feature dict from DataCleaner.clean()
    pe_analysis  : dict   From PEParser.parse()
    threat_intel : dict   Pre-populated threat scoring result (may be empty {}
                          at format time; the pipeline injects it afterward).
    """

    def __init__(
        self,
        file_info:     Dict[str, Any],
        hashes:        Dict[str, Any],
        data:          Dict[str, Any],
        pe_analysis:   Dict[str, Any],
        extended_iocs: Dict[str, Any],   # v10.0: was threat_intel; now carries
                                         # extended IOC data from IOCExtractor v10.0
    ) -> None:
        self.file_info     = file_info     or {}
        self.hashes        = hashes        or {}
        self.data          = data          or {}
        self.pe_analysis   = pe_analysis   or {}
        self.extended_iocs = extended_iocs or {}
        # threat_intel is injected by the pipeline after scoring
        self.threat_intel: Dict[str, Any] = {}

    # ── Public API ────────────────────────────────────────────────────────────

    def format(self) -> Dict[str, Any]:
        """Return the complete, structured report dict."""
        ips  = self.data.get("ips", [])
        # URLs: prefer extended_iocs (authoritative), fall back to data dict
        urls = self.extended_iocs.get("urls") or self.data.get("urls", [])

        # Filter noise domains before including in output
        raw_domain_analysis = self.data.get("domain_analysis", [])
        filtered_domain_analysis = [
            d for d in raw_domain_analysis
            if isinstance(d, dict) and not _is_noise_domain(d)
        ]

        # Pre-compute network risk summary for frontend
        network_risk_summary = self._compute_network_risk_summary(
            filtered_domain_analysis, ips, urls
        )

        # Extended IOCs from IOCExtractor v10.0
        ei = self.extended_iocs

        return {
            "file_info": {
                "name":    self.file_info.get("name"),
                "size":    self.file_info.get("size"),
                "path":    self.file_info.get("path"),
                "type":    self.file_info.get("file_type"),
                "entropy": self.file_info.get("entropy"),
                "is_pe":   self.file_info.get("is_pe"),
                "hashes": {
                    "md5":    self.hashes.get("md5"),
                    "sha1":   self.hashes.get("sha1"),
                    "sha256": self.hashes.get("sha256"),
                },
            },

            "static_analysis": {
                "apis":    self.data.get("apis",    []),
                "strings": self.data.get("strings", []),

                # IPv4
                "ips": ips,
                "ip_status": (
                    "No IP addresses identified in static analysis"
                    if not ips else
                    f"{len(ips)} IP address(es) identified"
                ),
                "ip_metadata": self.data.get("ip_extraction_metadata", {}),

                # IPv6 (v10.0)
                "ipv6": ei.get("ipv6", []),

                "domains":          self.data.get("domains", []),
                "domains_analysis": filtered_domain_analysis,
                "urls":             urls,

                # Extended IOC fields (v10.0)
                "emails":               ei.get("emails",              []),
                "registry_keys":        ei.get("registry_keys",       []),
                "win_paths":            ei.get("win_paths",           []),
                "unix_paths":           ei.get("unix_paths",          []),
                "embedded_hashes":      ei.get("hashes",              {}),
                "bitcoin_addresses":    ei.get("bitcoin_addresses",   []),
                "ethereum_addresses":   ei.get("ethereum_addresses",  []),
                "powershell_commands":  ei.get("powershell_commands", []),
                "suspicious_endpoints": ei.get("suspicious_endpoints",[]),
                "user_agents":          ei.get("user_agents",         []),

                "yara_matches":    self.data.get("yara_matches",    []),
                "yara_scan_meta":  ei.get("yara_meta",              {}),
                "string_analysis": self.data.get("string_analysis", {}),

                # Pre-computed network summary
                "network_risk_summary": network_risk_summary,
            },

            "pe_analysis": {
                "entry_point":                self.pe_analysis.get("entry_point"),
                "image_base":                 self.pe_analysis.get("image_base"),
                "sections":                   self.pe_analysis.get("sections",              []),
                "imports":                    self.pe_analysis.get("imports",               []),
                "suspicious_indicators":      self.pe_analysis.get("suspicious_indicators", []),
                "suspicious_indicators_tiered": self.pe_analysis.get(
                    "suspicious_indicators_tiered", {}
                ),
                "has_critical_apis":          self.pe_analysis.get("has_critical_apis",  False),
                "has_dangerous_apis":         self.pe_analysis.get("has_dangerous_apis", False),
                "is_dotnet":                  self.pe_analysis.get("is_dotnet",          False),
                "metadata":                   self.pe_analysis.get("pe_metadata",           {}),
            },

            # Populated by the pipeline after threat scoring
            "threat_intel": self.threat_intel,
        }

    # ── Private helpers ───────────────────────────────────────────────────────

    @staticmethod
    def _compute_network_risk_summary(
        domain_analysis: List[Dict[str, Any]],
        ips:             List[str],
        urls:            List[str] = None,
    ) -> Dict[str, Any]:
        """
        Produce a concise, frontend-friendly network risk summary.

        v9.0: further enriched with:
          - urls_detected       : count of raw URLs
          - suspicious_paths    : URL paths matching C2/malware patterns
          - ip_risk_summary     : IP count and any flagged ranges
          - raw_indicators      : all risk_indicator strings (capped at 20)
          - all_suspicious      : all non-whitelisted non-low domains sorted by risk
          - expert_ioc_table    : pre-formatted IOC table entries for Expert Mode
        """
        urls = urls or []
        total          = len(domain_analysis) + len(ips)
        whitelisted    = sum(1 for d in domain_analysis if d.get("whitelisted"))
        high_risk      = sum(1 for d in domain_analysis
                             if d.get("risk_level") == "high" and not d.get("whitelisted"))
        medium_risk    = sum(1 for d in domain_analysis
                             if d.get("risk_level") == "medium" and not d.get("whitelisted"))
        c2_suspect     = sum(1 for d in domain_analysis if d.get("c2_suspicion"))
        wl_ratio       = whitelisted / max(len(domain_analysis), 1) if domain_analysis else 0.0

        # DGA-scored domains (non-whitelisted, dga_score >= 0.40)
        dga_domains = [
            d for d in domain_analysis
            if not d.get("whitelisted") and (d.get("dga_score") or 0.0) >= 0.40
        ]
        dga_domains_sorted = sorted(dga_domains, key=lambda d: d.get("dga_score", 0.0), reverse=True)

        # High-risk domain details for UI
        high_risk_domains = [
            d for d in domain_analysis
            if d.get("risk_level") == "high" and not d.get("whitelisted")
        ]

        # All suspicious/medium/high domains sorted by risk level (for Expert Mode)
        risk_order = {"high": 0, "medium": 1, "low": 2}
        all_suspicious = sorted(
            [d for d in domain_analysis if not d.get("whitelisted") and d.get("risk_level") in ("high", "medium")],
            key=lambda d: risk_order.get(d.get("risk_level", "low"), 2)
        )

        # Suspicious TLDs found
        suspicious_tlds_seen: List[str] = []
        seen_tld_set = set()
        for d in domain_analysis:
            if not d.get("whitelisted") and d.get("tld"):
                tld = d["tld"]
                if tld not in seen_tld_set and d.get("risk_level") in ("medium", "high"):
                    seen_tld_set.add(tld)
                    suspicious_tlds_seen.append(tld)

        # Long subdomains (DNS tunneling heuristic)
        long_subdomains = [
            d for d in domain_analysis
            if not d.get("whitelisted") and d.get("is_long_subdomain")
        ]

        # Aggregate ALL risk indicators from non-whitelisted domains (v9.0)
        all_indicators: List[str] = []
        for d in domain_analysis:
            if not d.get("whitelisted"):
                for ind in (d.get("risk_indicators") or []):
                    if ind not in all_indicators:
                        all_indicators.append(ind)
        top_indicators = all_indicators[:8]   # cap for summary panel
        raw_indicators = all_indicators[:20]  # broader cap for expert table

        # v9.0: URL suspicious path detection
        suspicious_paths: List[str] = []
        seen_paths: set = set()
        for url in urls:
            path = _classify_url_path_risk(url)
            if path and path not in seen_paths:
                seen_paths.add(path)
                suspicious_paths.append(path)

        # v9.0: Build Expert Mode IOC table entries
        # Each entry: {indicator, type, risk, confidence, detail}
        expert_ioc_table: List[Dict[str, Any]] = []

        # Add domain IOCs
        for d in domain_analysis:
            if d.get("whitelisted"):
                continue
            rl = d.get("risk_level", "low")
            if rl not in ("high", "medium"):
                continue
            conf = "High" if d.get("c2_suspicion") else ("Medium" if rl == "high" else "Low")
            expert_ioc_table.append({
                "indicator": d.get("domain", ""),
                "type":      "Domain",
                "risk":      rl.capitalize(),
                "confidence": conf,
                "detail":    "; ".join((d.get("risk_indicators") or [])[:2]) or f"Risk level: {rl}",
                "dga_score": round(d.get("dga_score") or 0.0, 3),
                "c2":        d.get("c2_suspicion", False),
            })

        # Add IP IOCs (public IPs are always worth noting)
        for ip in ips:
            expert_ioc_table.append({
                "indicator": ip,
                "type":      "IP Address",
                "risk":      "Medium",
                "confidence": "Medium",
                "detail":    "Public IP address extracted from binary",
                "dga_score": 0.0,
                "c2":        False,
            })

        # Add suspicious URL IOCs
        for url in urls[:10]:
            path = _classify_url_path_risk(url)
            expert_ioc_table.append({
                "indicator": url[:80],
                "type":      "URL",
                "risk":      "High" if path else "Medium",
                "confidence": "High" if path else "Low",
                "detail":    f"Suspicious path: {path}" if path else "Embedded URL reference",
                "dga_score": 0.0,
                "c2":        path is not None,
            })

        # Sort IOC table: C2 first, then by risk
        expert_ioc_table.sort(key=lambda x: (
            0 if x.get("c2") else 1,
            0 if x["risk"] == "High" else (1 if x["risk"] == "Medium" else 2)
        ))

        # Determine profile and description
        if total == 0:
            profile = "none"
            desc    = "No external network connections detected."
        elif c2_suspect > 0:
            profile = "c2_indicators"
            desc    = (
                f"{c2_suspect} connection(s) flagged as possible "
                f"C2 — manual investigation recommended."
            )
        elif high_risk > 0:
            profile = "high_risk"
            desc    = (
                f"{high_risk} high-risk domain(s) detected among "
                f"{total} total connections."
            )
        elif len(dga_domains) > 0:
            profile = "dga_patterns"
            desc    = (
                f"{len(dga_domains)} domain(s) exhibit DGA-like patterns "
                f"among {total} total connections."
            )
        elif medium_risk > 0:
            profile = "medium_risk"
            desc    = (
                f"{medium_risk} medium-risk domain(s) among "
                f"{total} total connections."
            )
        elif wl_ratio >= 0.80:
            profile = "known_good"
            desc    = (
                f"{total} connection(s) detected — "
                f"{int(wl_ratio * 100)}% are verified, whitelisted hosts."
            )
        else:
            profile = "low_risk"
            desc    = (
                f"{total} connection(s) detected — "
                f"no confirmed high-risk indicators."
            )

        return {
            # Core counts (v7.1 keys preserved)
            "total_connections": total,
            "whitelisted":       whitelisted,
            "high_risk":         high_risk,
            "medium_risk":       medium_risk,
            "c2_suspect":        c2_suspect,
            "whitelisted_ratio": round(wl_ratio, 3),
            "profile":           profile,
            "description":       desc,

            # v8.0: enriched intelligence fields (preserved)
            "dga_domain_count":  len(dga_domains),
            "dga_domains":       dga_domains_sorted[:5],
            "high_risk_domains": high_risk_domains[:10],
            "suspicious_tlds":   suspicious_tlds_seen[:10],
            "long_subdomains":   long_subdomains[:5],
            "top_indicators":    top_indicators,
            "risk_breakdown": {
                "high":        high_risk,
                "medium":      medium_risk,
                "low":         max(0, len(domain_analysis) - whitelisted - high_risk - medium_risk),
                "trusted":     whitelisted,
                "dga_pattern": len(dga_domains),
                "c2_suspect":  c2_suspect,
                "ip_count":    len(ips),
            },

            # v9.0: new enrichment fields
            "urls_detected":   len(urls),
            "suspicious_paths": suspicious_paths[:8],
            "raw_indicators":  raw_indicators,
            "all_suspicious":  all_suspicious[:20],   # up to 20 for Expert Mode
            "expert_ioc_table": expert_ioc_table[:30],  # cap for UI performance
        }

# ══════════════════════════════════════════════════════════════════════════════
# MITRE ATT&CK MAPPING (v4.0 NEW)
# ══════════════════════════════════════════════════════════════════════════════
# Maps YARA rule names, tags, meta descriptions, and behavioral signals to
# MITRE ATT&CK technique IDs and names.
#
# Design rationale:
# Most YARA rules in this engine's ruleset do not carry explicit ATT&CK IDs
# in their metadata.  This mapping uses keyword matching against:
#   1. YARA rule names (e.g. "Inject_RemoteThread" → T1055)
#   2. YARA tags
#   3. YARA meta "description" fields
#   4. Behavioral signals from the threat scorer (API calls, PE anomalies)
#
# Each entry maps a keyword pattern to a (technique_id, technique_name, tactic)
# tuple.  Patterns are matched case-insensitively against the concatenated
# string "rulename:tags:description" for each YARA match.
# ═══════════════════════════════════════════════════════════════════════════════

_MITRE_KEYWORD_MAP: List[Tuple[str, str, str, str]] = [
    # (keyword, technique_id, technique_name, tactic)
    # — Process injection
    ("inject",              "T1055",    "Process Injection",                             "Defense Evasion"),
    ("remotethre",          "T1055.003","Process Injection: Thread Execution Hijacking", "Defense Evasion"),
    ("hollowing",           "T1055.012","Process Injection: Process Hollowing",          "Defense Evasion"),
    ("unmapview",           "T1055.012","Process Injection: Process Hollowing",          "Defense Evasion"),
    ("apc",                 "T1055.004","Process Injection: Asynchronous Procedure Call","Defense Evasion"),
    # — Defense evasion
    ("antidebug",           "T1622",    "Debugger Evasion",                              "Defense Evasion"),
    ("antivm",              "T1497",    "Virtualization/Sandbox Evasion",                "Defense Evasion"),
    ("antivirtualization",  "T1497",    "Virtualization/Sandbox Evasion",                "Defense Evasion"),
    ("sandbox",             "T1497",    "Virtualization/Sandbox Evasion",                "Defense Evasion"),
    ("antidump",            "T1027",    "Obfuscated Files or Information",               "Defense Evasion"),
    ("obfuscat",            "T1027",    "Obfuscated Files or Information",               "Defense Evasion"),
    ("encod",               "T1027",    "Obfuscated Files or Information",               "Defense Evasion"),
    ("pack",                "T1027.002","Obfuscated Files or Information: Software Packing","Defense Evasion"),
    ("upx",                 "T1027.002","Obfuscated Files or Information: Software Packing","Defense Evasion"),
    ("vmp",                 "T1027.009","Obfuscated Files or Information: Embedded Payloads","Defense Evasion"),
    ("hook",                "T1056.004","Input Capture: Credential API Hooking",         "Collection"),
    ("masquerad",           "T1036",    "Masquerading",                                  "Defense Evasion"),
    ("timestomp",           "T1070.006","Indicator Removal: Timestomp",                  "Defense Evasion"),
    # — Persistence
    ("autorun",             "T1547",    "Boot or Logon Autostart Execution",             "Persistence"),
    ("startup",             "T1547.001","Boot or Logon Autostart Execution: Registry Run Keys","Persistence"),
    ("service",             "T1543.003","Create or Modify System Process: Windows Service","Persistence"),
    ("schedule",            "T1053",    "Scheduled Task/Job",                            "Persistence"),
    ("taskscheduler",       "T1053.005","Scheduled Task/Job: Scheduled Task",            "Persistence"),
    ("wmi",                 "T1047",    "Windows Management Instrumentation",            "Execution"),
    ("tlscallback",         "T1055.005","Process Injection: Thread Local Storage",       "Defense Evasion"),
    # — Credential access
    ("credential",          "T1003",    "OS Credential Dumping",                         "Credential Access"),
    ("mimikatz",            "T1003",    "OS Credential Dumping",                         "Credential Access"),
    ("lsass",               "T1003.001","OS Credential Dumping: LSASS Memory",           "Credential Access"),
    ("keylog",              "T1056.001","Input Capture: Keylogging",                     "Collection"),
    ("screenshot",          "T1113",    "Screen Capture",                                "Collection"),
    # — C2
    ("beacon",              "T1071",    "Application Layer Protocol",                    "Command and Control"),
    ("c2",                  "T1071",    "Application Layer Protocol",                    "Command and Control"),
    ("cnc",                 "T1071",    "Application Layer Protocol",                    "Command and Control"),
    ("dga",                 "T1568.002","Dynamic Resolution: Domain Generation Algorithms","Command and Control"),
    ("dns tunnel",          "T1071.004","Application Layer Protocol: DNS",               "Command and Control"),
    ("backdoor",            "T1059",    "Command and Scripting Interpreter",             "Execution"),
    ("rat",                 "T1059",    "Command and Scripting Interpreter",             "Execution"),
    # — Execution
    ("powershell",          "T1059.001","Command and Scripting Interpreter: PowerShell", "Execution"),
    ("shellcode",           "T1059",    "Command and Scripting Interpreter",             "Execution"),
    ("exploit",             "T1203",    "Exploitation for Client Execution",             "Execution"),
    ("download",            "T1105",    "Ingress Tool Transfer",                         "Command and Control"),
    # — Discovery
    ("enum",                "T1082",    "System Information Discovery",                  "Discovery"),
    ("sysinfo",             "T1082",    "System Information Discovery",                  "Discovery"),
    ("screenshot",          "T1113",    "Screen Capture",                                "Collection"),
    ("network scan",        "T1046",    "Network Service Discovery",                     "Discovery"),
    # — Exfiltration
    ("exfil",               "T1041",    "Exfiltration Over C2 Channel",                  "Exfiltration"),
    ("stealer",             "T1005",    "Data from Local System",                        "Collection"),
    ("clipper",             "T1115",    "Clipboard Data",                                "Collection"),
    ("ransomware",          "T1486",    "Data Encrypted for Impact",                     "Impact"),
    ("ransom",              "T1486",    "Data Encrypted for Impact",                     "Impact"),
    ("wiper",               "T1485",    "Data Destruction",                              "Impact"),
    # — Malware families by capability
    ("meterpreter",         "T1055",    "Process Injection",                             "Defense Evasion"),
    ("cobaltstrike",        "T1055",    "Process Injection",                             "Defense Evasion"),
    ("emotet",              "T1055",    "Process Injection",                             "Defense Evasion"),
    ("trickbot",            "T1055",    "Process Injection",                             "Defense Evasion"),
]



def extract_mitre_techniques(
    yara_matches: List[Dict[str, Any]],
    flags: List[str],
    pe_analysis: Dict[str, Any],
) -> Dict[str, Any]:
    """
    Map YARA matches and behavioral signals to MITRE ATT&CK techniques.

    Algorithm
    ---------
    1. For each YARA match, build a searchable string from rule_name + tags +
       meta["description"].
    2. Match that string against _MITRE_KEYWORD_MAP using case-insensitive
       substring search.
    3. Also map known behavioral flags (from ThreatScorer / TrustManager)
       to ATT&CK techniques.
    4. Deduplicate by technique_id (keep first encounter's context).
    5. Return a structured dict with techniques grouped by tactic.

    Returns
    -------
    {
        "techniques": [
            {
                "id":          "T1055",
                "name":        "Process Injection",
                "tactic":      "Defense Evasion",
                "confidence":  "Medium",
                "source":      "yara:RAT_Meterpreter",
            },
            ...
        ],
        "technique_count":  int,
        "tactic_summary":   {"Defense Evasion": 3, "Execution": 1, ...},
        "top_tactics":      ["Defense Evasion", "Execution"],
    }
    """
    seen_ids: Dict[str, Dict[str, Any]] = {}   # technique_id → entry

    def _add(tech_id: str, name: str, tactic: str, source: str, confidence: str = "Medium") -> None:
        if tech_id not in seen_ids:
            seen_ids[tech_id] = {
                "id":         tech_id,
                "name":       name,
                "tactic":     tactic,
                "confidence": confidence,
                "source":     source,
            }

    # ── 1. YARA matches ───────────────────────────────────────────────────────
    for match in (yara_matches or []):
        if not isinstance(match, dict):
            continue
        rule_name = (match.get("rule_name") or "").lower()
        tags      = " ".join(match.get("tags") or []).lower()
        meta      = match.get("meta") or {}
        desc      = (meta.get("description") or "").lower()
        severity  = (match.get("severity") or "medium").lower()

        searchable = f"{rule_name} {tags} {desc}"
        confidence = "High" if severity in ("high", "critical") else "Medium"
        source     = f"yara:{match.get('rule_name', '?')}"

        for kw, tid, tname, tactic in _MITRE_KEYWORD_MAP:
            if kw in searchable:
                _add(tid, tname, tactic, source, confidence)

    # ── 2. Behavioral flags ───────────────────────────────────────────────────
    flag_map: Dict[str, Tuple[str, str, str]] = {
        "C2_ACTIVE":              ("T1071",     "Application Layer Protocol",              "Command and Control"),
        "BEACONING_PATTERN":      ("T1071",     "Application Layer Protocol",              "Command and Control"),
        "DGA_DETECTED":           ("T1568.002", "Dynamic Resolution: Domain Generation",   "Command and Control"),
        "KNOWN_BAD_HASH":         ("T1027",     "Obfuscated Files or Information",         "Defense Evasion"),
        "PROCESS_INJECTION":      ("T1055",     "Process Injection",                       "Defense Evasion"),
        "CRITICAL_API":           ("T1055",     "Process Injection",                       "Defense Evasion"),
        "DANGEROUS_API":          ("T1059",     "Command and Scripting Interpreter",       "Execution"),
        "HIGH_ENTROPY_SECTIONS":  ("T1027.002", "Software Packing",                        "Defense Evasion"),
        "PACKED_SUSPICION":       ("T1027.002", "Software Packing",                        "Defense Evasion"),
        "OBFUSCATED_STRINGS":     ("T1027",     "Obfuscated Files or Information",         "Defense Evasion"),
        "AUTOSTART":              ("T1547",     "Boot or Logon Autostart Execution",       "Persistence"),
    }
    for flag in (flags or []):
        flag_upper = flag.upper()
        for pattern, (tid, tname, tactic) in flag_map.items():
            if pattern in flag_upper:
                _add(tid, tname, tactic, f"flag:{flag}", "Medium")

    # ── 3. PE-level indicators ────────────────────────────────────────────────
    if isinstance(pe_analysis, dict):
        # TLS callbacks
        tls = pe_analysis.get("tls") or {}
        if tls.get("present"):
            _add("T1055.005", "Process Injection: Thread Local Storage",
                 "Defense Evasion", "pe:tls_callbacks", "High")

        # WX sections
        sections = pe_analysis.get("sections") or []
        for sec in sections:
            if isinstance(sec, dict) and sec.get("is_wx"):
                _add("T1027.002", "Obfuscated Files or Information: Software Packing",
                     "Defense Evasion", f"pe:wx_section:{sec.get('name','?')}", "Medium")
                break

        # Overlay with high entropy
        overlay = pe_analysis.get("overlay") or {}
        if overlay.get("high_entropy"):
            _add("T1027", "Obfuscated Files or Information",
                 "Defense Evasion", "pe:high_entropy_overlay", "Medium")

        # Export suspicious PDB
        debug = pe_analysis.get("debug_info") or {}
        if debug.get("suspicious_pdb"):
            _add("T1027", "Obfuscated Files or Information",
                 "Defense Evasion", f"pe:suspicious_pdb:{debug.get('pdb_filename','?')}", "Low")

    # ── 4. Deduplicate and build output ───────────────────────────────────────
    techniques = list(seen_ids.values())

    # Tactic summary
    tactic_counts: Dict[str, int] = {}
    for t in techniques:
        tac = t["tactic"]
        tactic_counts[tac] = tactic_counts.get(tac, 0) + 1

    top_tactics = sorted(tactic_counts, key=lambda k: tactic_counts[k], reverse=True)[:5]

    return {
        "techniques":      techniques,
        "technique_count": len(techniques),
        "tactic_summary":  tactic_counts,
        "top_tactics":     top_tactics,
    }
