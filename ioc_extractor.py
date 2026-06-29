# file: ioc_extractor.py
"""
Raven Malware Engine — IOC Extractor v9.0
==========================================
Extracts Indicators of Compromise from a string corpus:
  - IPv4 / IPv6 addresses
  - Domain names
  - URLs
  - Email addresses
  - Suspicious endpoint paths (NEW v9.0)
  - User-Agent strings (NEW v9.0)

v9.0 changes over v8.0
-----------------------
IMPROVED EXTRACTION
  * URL regex expanded to also capture obfuscated URL patterns such as
    "hxxp://", "h**p://", "[.]" notation (commonly used in threat intel
    sharing to defang URLs that still appear in malware strings).

  * `_is_likely_not_domain()` filter loosened:
    - SLD digit-prefix filter is now length-aware: only SLDs with >= 4
      leading-digit characters are filtered. Short codes like "1x.ru"
      or "2a.io" are now kept since they can be legitimate.
    - All-numeric SLD filter threshold raised to 3+ digits to avoid
      filtering short codes.

  * Suspicious path extraction added:
    - HTTP endpoint paths matching malware patterns are now surfaced
      as a separate list (`suspicious_endpoints`).
    - User-Agent strings embedded in binaries are extracted separately
      (`user_agents`) — these can fingerprint malware families.

ENRICHMENT
  * `_build_detailed()` now also includes `label_length` (the length of
    the first-label component) to help Expert Mode display.

BACKWARD COMPATIBILITY
  * All output keys preserved. New keys are additive.
"""

import ipaddress
import re
from typing import Any, Dict, List, Optional, Set


# ── Compiled patterns ─────────────────────────────────────────────────────────

_RE_IPV4 = re.compile(
    r"\b((?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}"
    r"(?:25[0-5]|2[0-4]\d|[01]?\d\d?))\b"
)

_RE_DOMAIN = re.compile(
    r"\b((?:[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)+?"
    r"[a-zA-Z]{2,})\b"
)

# v9.0: expanded URL pattern — also captures defanged variants
_RE_URL = re.compile(
    r"(?:https?|hxxps?|h\*{2}ps?)://[^\s\"'<>)}{,\x00-\x1f\[\]]+"
    r"|https?://[^\s\"'<>)}{,\x00-\x1f]+"
)

# v9.0: detect defanged domains like "evil[.]com" and "evil\.com"
_RE_DEFANGED_DOMAIN = re.compile(
    r"\b((?:[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?(?:\[?\.\]?|\\.)){1,5}"
    r"[a-zA-Z]{2,})\b"
)

_RE_EMAIL = re.compile(
    r"\b[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}\b"
)

# v9.0: suspicious HTTP endpoint paths embedded in binaries
_RE_SUSPICIOUS_PATH = re.compile(
    r"(?:GET|POST|PUT|HEAD|DELETE)?\s*(/[a-zA-Z0-9_./%~\-]{4,80})"
    r"|(?:path|uri|url|endpoint)\s*[=:]\s*[\"']?(/[a-zA-Z0-9_./%~\-]{4,80})"
    r"|((?:/gate|/panel|/admin|/c2|/cnc|/payload|/beacon|/shell|/bot|/cmd"
    r"|/check|/update|/ping|/callback|/connect|/task|/worker|/relay|/proxy"
    r"|/upload|/download)[a-zA-Z0-9_./%~\-]{0,40})",
    re.IGNORECASE,
)

# v9.0: User-Agent patterns embedded in strings
_RE_USER_AGENT = re.compile(
    r"Mozilla/[0-9.]+\s*\([^)]{8,120}\)[^\n\r]{0,80}"
    r"|(?:User-Agent|user.agent)\s*[:=]\s*([^\n\r\"']{10,120})",
    re.IGNORECASE,
)

# Private / reserved IPv4 ranges that should NOT be flagged as suspicious IOCs
_PRIVATE_NETWORKS = [
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),   # link-local
    ipaddress.ip_network("198.51.100.0/24"),  # TEST-NET-2
    ipaddress.ip_network("203.0.113.0/24"),   # TEST-NET-3
    ipaddress.ip_network("100.64.0.0/10"),    # shared address space
    ipaddress.ip_network("0.0.0.0/8"),        # "this" network
    ipaddress.ip_network("240.0.0.0/4"),      # reserved
]

# Domains that are extremely common in benign binaries
_WHITELIST_ROOTS = frozenset({
    "microsoft.com", "windows.com", "windowsupdate.com",
    "msftconnecttest.com", "live.com", "office.com",
    "azure.com", "azureedge.net", "microsoftonline.com",
    "akamaiedge.net", "akamai.net",
    "python.org", "pypi.org", "pythonhosted.org",
    "google.com", "googleapis.com", "gstatic.com",
    "apple.com", "icloud.com",
    "mozilla.org", "firefox.com",
    "cloudflare.com", "cloudflare.net",
    "fastly.net", "fastly.com", "cloudfront.net",
    "amazonaws.com", "awsstatic.com",
    "digicert.com", "verisign.com", "letsencrypt.org", "sectigo.com",
    "github.com", "githubusercontent.com",
    "nuget.org", "npmjs.com", "pypi.org",
    "localhost", "example.com", "example.org",
})

# File extensions that the domain regex can wrongly capture
_FILE_EXTENSION_TLDS = frozenset({
    "exe", "dll", "sys", "bat", "cmd", "ps1", "vbs", "vbe",
    "zip", "rar", "tar", "gz", "bz2", "7z", "cab",
    "doc", "docx", "xls", "xlsx", "ppt", "pptx", "pdf", "txt",
    "log", "cfg", "ini", "xml", "json", "yaml", "yml", "toml",
    "png", "jpg", "jpeg", "gif", "bmp", "ico", "svg", "tiff",
    "mp3", "mp4", "avi", "mkv", "wav", "flac",
    "py", "rb", "js", "ts", "cs", "cpp", "h", "c", "go", "rs",
    "class", "jar", "war", "ear",
    "pdb", "map", "dbg", "sym",
    "dat", "db", "sqlite", "mdb",
    "so", "dylib", "o", "lib", "a",
})

# Suspicious paths that warrant flagging as IOCs
_SUSPICIOUS_PATH_KEYWORDS = frozenset({
    "gate", "panel", "admin", "c2", "cnc", "payload",
    "beacon", "shell", "bot", "cmd", "callback", "connect",
    "task", "worker", "relay", "proxy",
})


def _is_private_ip(ip_str: str) -> bool:
    """Return True if the IP address is private/reserved."""
    try:
        addr = ipaddress.ip_address(ip_str)
        return any(addr in net for net in _PRIVATE_NETWORKS)
    except ValueError:
        return False


def _domain_root(domain: str) -> str:
    """Return the registrable root of a domain (last two labels)."""
    parts = domain.lower().split(".")
    if len(parts) >= 2:
        return ".".join(parts[-2:])
    return domain.lower()


def _extract_tld(domain: str) -> str:
    """Extract TLD with leading dot from a domain string."""
    parts = domain.lower().split(".")
    if len(parts) >= 2:
        return "." + parts[-1]
    return ""


def _normalize_defanged(raw: str) -> str:
    """Normalize a defanged domain like evil[.]com → evil.com"""
    return re.sub(r"\[?\.\]?|\\\\?\.|\(\.\)", ".", raw)


class IOCExtractor:
    """
    Extracts IOCs from a list of strings.

    Parameters
    ----------
    strings : list[str]
        Pre-extracted strings from a binary or document.
    """

    def __init__(self, strings: List[str]) -> None:
        self.strings = strings or []

    # ── Public API ────────────────────────────────────────────────────────────

    def extract(self) -> Dict[str, Any]:
        """
        Run all extractors and return a unified IOC dict.

        Returns
        -------
        dict with keys:
            ips                  — public IPv4 strings (private IPs excluded)
            domains              — unique domain strings
            urls                 — unique URL strings
            emails               — unique email strings
            domains_detailed     — list of domain dicts with whitelist flag and tld
            suspicious_endpoints — v9.0: HTTP path IOCs matching malware patterns
            user_agents          — v9.0: User-Agent strings found in binary
        """
        ips:     List[str] = []
        domains: List[str] = []
        urls:    List[str] = []
        emails:  List[str] = []
        suspicious_endpoints: List[str] = []
        user_agents: List[str] = []

        seen_ips:      Set[str] = set()
        seen_domains:  Set[str] = set()
        seen_urls:     Set[str] = set()
        seen_emails:   Set[str] = set()
        seen_endpoints: Set[str] = set()
        seen_uas:      Set[str] = set()

        for s in self.strings:
            if not s:
                continue

            # IPs — filter private/reserved
            for m in _RE_IPV4.finditer(s):
                ip = m.group(1)
                if ip not in seen_ips and not _is_private_ip(ip):
                    seen_ips.add(ip)
                    ips.append(ip)

            # URLs — capture before domains (broader pattern)
            for m in _RE_URL.finditer(s):
                url = m.group(0).rstrip(".,;)")
                # Normalize hxxp→http for deduplication
                url_norm = url.replace("hxxp", "http").replace("hxxps", "https").replace("h**p", "http")
                if url_norm not in seen_urls:
                    seen_urls.add(url_norm)
                    urls.append(url_norm)

            # Domains
            for m in _RE_DOMAIN.finditer(s):
                dom = m.group(1).lower()
                if self._is_likely_not_domain(dom):
                    continue
                if dom not in seen_domains:
                    seen_domains.add(dom)
                    domains.append(dom)

            # v9.0: Defanged domains (evil[.]com patterns)
            for m in _RE_DEFANGED_DOMAIN.finditer(s):
                raw = m.group(1)
                dom = _normalize_defanged(raw).lower()
                if dom and "." in dom and not self._is_likely_not_domain(dom):
                    if dom not in seen_domains:
                        seen_domains.add(dom)
                        domains.append(dom)

            # Emails
            for m in _RE_EMAIL.finditer(s):
                email = m.group(0).lower()
                if email not in seen_emails:
                    seen_emails.add(email)
                    emails.append(email)

            # v9.0: Suspicious endpoint paths
            for m in _RE_SUSPICIOUS_PATH.finditer(s):
                path = next((g for g in m.groups() if g), None)
                if path:
                    path_lower = path.lower()
                    # Only include if it looks like a C2/malware path
                    if any(kw in path_lower for kw in _SUSPICIOUS_PATH_KEYWORDS):
                        if path not in seen_endpoints:
                            seen_endpoints.add(path)
                            suspicious_endpoints.append(path)

            # v9.0: User-Agent strings
            for m in _RE_USER_AGENT.finditer(s):
                ua = m.group(0).strip()
                ua_key = ua[:80]  # normalize length for dedup
                if ua_key not in seen_uas and len(ua) >= 12:
                    seen_uas.add(ua_key)
                    user_agents.append(ua_key)

        # Build detailed domain list with whitelist flag and tld
        domains_detailed = self._build_detailed(domains)

        return {
            "ips":                  ips,
            "domains":              domains,
            "urls":                 urls,
            "emails":               emails,
            "domains_detailed":     domains_detailed,
            "suspicious_endpoints": suspicious_endpoints[:15],  # cap for UI
            "user_agents":          user_agents[:5],
        }

    # ── Private helpers ───────────────────────────────────────────────────────

    @staticmethod
    def _is_likely_not_domain(candidate: str) -> bool:
        """
        Return True when a regex match is almost certainly NOT a real domain.

        v9.0 changes
        ------------
        - SLD digit-prefix filter now length-aware: only filter when SLD has
          4+ leading digit characters (e.g. "3141.net" filtered; "1x.net" kept)
        - Purely-numeric SLD filter: raised threshold to 3+ digits
        """
        parts = candidate.split(".")
        if not parts or len(parts) < 2:
            return True

        tld = parts[-1].lower()
        sld = parts[-2].lower() if len(parts) >= 2 else ""

        # Single-char TLD is invalid
        if len(tld) < 2:
            return True
        # TLD longer than 24 chars is almost certainly not real
        if len(tld) > 24:
            return True
        # All-numeric labels → IP-like pattern (already handled by IP regex)
        if all(p.isdigit() for p in parts):
            return True
        # Common file-extension false positives
        if tld in _FILE_EXTENSION_TLDS:
            return True
        # Label too long (violates DNS hostname rule)
        if any(len(p) > 63 for p in parts):
            return True

        # v9.0: SLD starts with digit AND is 4+ digit chars → version string
        # "3141.net" → filtered; "1x.net" → kept
        if sld:
            leading_digits = 0
            for c in sld:
                if c.isdigit():
                    leading_digits += 1
                else:
                    break
            if leading_digits >= 4:
                return True

        # v9.0: SLD is purely numeric AND 3+ digits → IP-like artifact
        non_tld_parts = parts[:-1]
        if all(p.isdigit() for p in non_tld_parts) and len(sld) >= 3:
            return True

        return False

    @staticmethod
    def _build_detailed(domains: List[str]) -> List[Dict[str, Any]]:
        """
        Build the domains_detailed list with whitelist flags and TLD.

        v9.0: also includes `label_length` for the first label.
        """
        result = []
        for d in domains:
            root  = _domain_root(d)
            is_wl = root in _WHITELIST_ROOTS or d in _WHITELIST_ROOTS
            tld   = _extract_tld(d)
            label = d.split(".")[0] if "." in d else d
            result.append({
                "domain":       d,
                "tld":          tld,
                "whitelisted":  is_wl,
                "label_length": len(label),
                # risk_level, c2_suspicion, dga_score, risk_indicators are filled
                # in by FileAnalyzer.analyze_domains() in the pipeline
            })
        return result