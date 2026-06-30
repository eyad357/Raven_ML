"""
Raven Malware Engine — IOC Extractor v10.0
===========================================
Extracts Indicators of Compromise from a string corpus.

v10.0 changes over v9.0
------------------------
FALSE-POSITIVE FIXES
  * Domain extraction now strips URL paths before classification, so
    "gate.php" (a path component) is never extracted as a domain.
  * URL-extracted hostnames are excluded from the standalone domain list
    to avoid duplication and path-component mis-classification.
  * File-extension TLD blocklist expanded to include common path suffixes.

NEW IOC TYPES
  * IPv6 addresses (RFC 5952 canonical and common variants).
  * Windows registry key paths (HKEY_* prefixes).
  * Windows and Unix file paths.
  * Cryptocurrency wallet addresses (Bitcoin, Ethereum — heuristic).
  * File hashes embedded in strings (MD5, SHA-1, SHA-256).
  * Suspicious PowerShell command patterns.

IMPROVED ACCURACY
  * URL regex tightened to avoid over-matching.
  * Domain regex now requires at least one non-TLD label with 2+ chars.
  * Private/reserved IPv4 ranges correctly excluded (unchanged from v9.0).
  * Defanged domain normalisation preserved.
"""

from __future__ import annotations

import ipaddress
import re
from typing import Any, Dict, List, Optional, Set

# ─────────────────────────────────────────────────────────────────────────────
# COMPILED PATTERNS
# ─────────────────────────────────────────────────────────────────────────────

# IPv4 — strict octet validation
_RE_IPV4 = re.compile(
    r"(?<!\d)"
    r"((?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?))"
    r"(?!\d)"
)

# IPv6 — full and compressed forms (no link-local % zone IDs)
_RE_IPV6 = re.compile(
    r"(?<![:\w])"
    r"("
    r"(?:[0-9a-fA-F]{1,4}:){7}[0-9a-fA-F]{1,4}"           # full
    r"|(?:[0-9a-fA-F]{1,4}:){1,7}:"                         # trailing ::
    r"|(?:[0-9a-fA-F]{1,4}:){1,6}:[0-9a-fA-F]{1,4}"
    r"|(?:[0-9a-fA-F]{1,4}:){1,5}(?::[0-9a-fA-F]{1,4}){1,2}"
    r"|(?:[0-9a-fA-F]{1,4}:){1,4}(?::[0-9a-fA-F]{1,4}){1,3}"
    r"|(?:[0-9a-fA-F]{1,4}:){1,3}(?::[0-9a-fA-F]{1,4}){1,4}"
    r"|(?:[0-9a-fA-F]{1,4}:){1,2}(?::[0-9a-fA-F]{1,4}){1,5}"
    r"|[0-9a-fA-F]{1,4}:(?::[0-9a-fA-F]{1,4}){1,6}"
    r"|::(?:[fF]{4}(?::0{1,4})?:)?(?:25[0-5]|(?:2[0-4]|1?\d)?\d)(?:\.(?:25[0-5]|(?:2[0-4]|1?\d)?\d)){3}"  # IPv4-mapped
    r"|::(?:[0-9a-fA-F]{1,4}:){0,5}[0-9a-fA-F]{1,4}"
    r"|::(?:[0-9a-fA-F]{1,4}:){0,6}[0-9a-fA-F]{1,4}"
    r"|::"
    r")"
    r"(?![:\w])"
)

# URLs — standard and defanged variants (hxxp, h**p, [://])
_RE_URL = re.compile(
    r"(?:https?|hxxps?|h\*{2}ps?)"
    r"(?:://|\[://\]|\[:\]\[//\])"
    r"[^\s\"'<>(){}\[\],\x00-\x1f]{4,2000}",
    re.IGNORECASE,
)

# Domains — standalone (not inside a URL — those are parsed from URLs separately)
_RE_DOMAIN = re.compile(
    r"(?<![/@\w])"
    r"((?:[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.){1,}[a-zA-Z]{2,})"
    r"(?![.\w])"
)

# Defanged domains  evil[.]com  evil\.com  evil(.)com
_RE_DEFANGED = re.compile(
    r"(?<![/@\w])"
    r"((?:[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?(?:\[\.\]|\\\.|(?:\(\.\)))){1,}"
    r"[a-zA-Z]{2,})"
    r"(?![.\w])"
)

# Email addresses
_RE_EMAIL = re.compile(
    r"\b[a-zA-Z0-9._%+\-]{1,64}@[a-zA-Z0-9.\-]{1,253}\.[a-zA-Z]{2,}\b"
)

# Windows registry key paths
_RE_REGISTRY = re.compile(
    r"(?:HKEY_LOCAL_MACHINE|HKEY_CURRENT_USER|HKEY_CLASSES_ROOT"
    r"|HKEY_USERS|HKEY_CURRENT_CONFIG|HKLM|HKCU|HKU|HKCR)"
    r"(?:\\[^\x00-\x1f\"'<>{}\[\]]{1,255})+",
    re.IGNORECASE,
)

# Windows file paths (absolute)
_RE_WIN_PATH = re.compile(
    r"[A-Za-z]:\\(?:[^\x00-\x1f\"'<>|?*\\/]{1,255}\\)*[^\x00-\x1f\"'<>|?*\\/]{1,255}"
)

# Unix file paths (absolute, ≥ 2 components)
_RE_UNIX_PATH = re.compile(
    r"(?<!\w)/(?:[a-zA-Z0-9_.\-]{1,255}/){1,}[a-zA-Z0-9_.\-]{1,255}"
)

# File hashes embedded as hex strings
_RE_MD5    = re.compile(r"(?<![0-9a-fA-F])([0-9a-fA-F]{32})(?![0-9a-fA-F])")
_RE_SHA1   = re.compile(r"(?<![0-9a-fA-F])([0-9a-fA-F]{40})(?![0-9a-fA-F])")
_RE_SHA256 = re.compile(r"(?<![0-9a-fA-F])([0-9a-fA-F]{64})(?![0-9a-fA-F])")

# Suspicious PowerShell command patterns
_RE_POWERSHELL = re.compile(
    r"(?:powershell|pwsh)(?:\.[eE][xX][eE])?\s+"
    r"(?:[^\n\r]{10,500}(?:-(?:ep|enc|encodedcommand|nop|noni|w|win|windowstyle"
    r"|exec|executionpolicy|bypass|hidden|sta|mta|noninteractive)"
    r"[^\n\r]{0,500})){1,}",
    re.IGNORECASE,
)

# Bitcoin addresses (P2PKH, P2SH, bech32)
_RE_BTC = re.compile(r"\b(?:[13][a-km-zA-HJ-NP-Z1-9]{25,34}|bc1[a-z0-9]{6,87})\b")

# Ethereum addresses
_RE_ETH = re.compile(r"\b0x[0-9a-fA-F]{40}\b")

# User-Agent strings embedded in binary strings
_RE_USER_AGENT = re.compile(
    r"Mozilla/[0-9.]+\s*\([^)]{8,120}\)[^\n\r]{0,80}"
    r"|(?:User-Agent|user.agent)\s*[:=]\s*([^\n\r\"']{10,120})",
    re.IGNORECASE,
)

# Suspicious HTTP endpoint paths
_RE_SUSPICIOUS_PATH = re.compile(
    r"(?:GET|POST|PUT|HEAD|DELETE)\s+(/[a-zA-Z0-9_./%~\-]{4,80})"
    r"|(?:path|uri|url|endpoint)\s*[=:]\s*[\"']?(/[a-zA-Z0-9_./%~\-]{4,80})"
    r"|((?:/gate|/panel|/admin|/c2|/cnc|/payload|/beacon|/shell|/bot|/cmd"
    r"|/check|/update|/ping|/callback|/connect|/task|/worker|/relay|/proxy"
    r"|/upload|/download)[a-zA-Z0-9_./%~\-]{0,40})",
    re.IGNORECASE,
)

# ─────────────────────────────────────────────────────────────────────────────
# CONSTANTS
# ─────────────────────────────────────────────────────────────────────────────

_PRIVATE_NETWORKS = [
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("198.51.100.0/24"),
    ipaddress.ip_network("203.0.113.0/24"),
    ipaddress.ip_network("100.64.0.0/10"),
    ipaddress.ip_network("0.0.0.0/8"),
    ipaddress.ip_network("240.0.0.0/4"),
]

_IPV6_LOOPBACK = {"::1", "::"}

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
    "nuget.org", "npmjs.com",
    "localhost", "example.com", "example.org",
})

# Extensions that appear as TLDs in path components — never real domain TLDs
_PATH_EXTENSION_TLDS = frozenset({
    "exe", "dll", "sys", "bat", "cmd", "ps1", "vbs", "vbe", "scr",
    "zip", "rar", "tar", "gz", "bz2", "7z", "cab",
    "doc", "docx", "xls", "xlsx", "ppt", "pptx", "pdf", "txt",
    "log", "cfg", "ini", "xml", "json", "yaml", "yml", "toml",
    "png", "jpg", "jpeg", "gif", "bmp", "ico", "svg",
    "mp3", "mp4", "avi", "mkv", "wav",
    "py", "rb", "js", "ts", "cs", "cpp", "h", "c", "go", "rs",
    "class", "jar", "war",
    "pdb", "map", "dbg",
    "dat", "db", "sqlite",
    "so", "dylib", "o", "lib", "a",
    "php", "asp", "aspx", "jsp", "cgi", "pl",   # web path suffixes
    "html", "htm", "css",
})

_C2_PATH_KEYWORDS = frozenset({
    "gate", "panel", "admin", "c2", "cnc", "payload",
    "beacon", "shell", "bot", "cmd", "callback", "connect",
    "task", "worker", "relay", "proxy",
})


# ─────────────────────────────────────────────────────────────────────────────
# HELPERS
# ─────────────────────────────────────────────────────────────────────────────

def _is_private_ipv4(ip_str: str) -> bool:
    try:
        addr = ipaddress.IPv4Address(ip_str)
        return any(addr in net for net in _PRIVATE_NETWORKS)
    except ValueError:
        return False


def _is_loopback_ipv6(ip_str: str) -> bool:
    return ip_str.lower() in _IPV6_LOOPBACK


def _domain_root(domain: str) -> str:
    parts = domain.lower().split(".")
    return ".".join(parts[-2:]) if len(parts) >= 2 else domain.lower()


def _extract_tld(domain: str) -> str:
    parts = domain.lower().split(".")
    return ("." + parts[-1]) if len(parts) >= 2 else ""


def _normalize_defanged(raw: str) -> str:
    return re.sub(r"\[\.\]|\\\.|\(\.\)", ".", raw)


def _hostname_from_url(url: str) -> Optional[str]:
    """Extract hostname from a URL string, stripping path/query/port."""
    # Remove scheme
    m = re.match(r"[a-zA-Z*]+:///*([^/?#\s]+)", url)
    if not m:
        return None
    host = m.group(1).lower()
    # Strip port
    if ":" in host:
        host = host.split(":")[0]
    # Strip trailing punctuation
    host = host.rstrip(".,;)")
    return host if host else None


def _is_likely_not_domain(candidate: str) -> bool:
    """Return True when a candidate string is almost certainly not a real domain."""
    parts = candidate.split(".")
    if len(parts) < 2:
        return True

    tld = parts[-1].lower()
    sld = parts[-2].lower() if len(parts) >= 2 else ""

    if len(tld) < 2 or len(tld) > 24:
        return True
    if tld in _PATH_EXTENSION_TLDS:
        return True
    if all(p.isdigit() for p in parts):
        return True
    if any(len(p) > 63 for p in parts):
        return True

    # SLD starts with 4+ digit chars → version string artifact
    if sld:
        leading_digits = len(sld) - len(sld.lstrip("0123456789"))
        if leading_digits >= 4:
            return True

    # All non-TLD labels are numeric with 3+ digits → IP-like
    non_tld = parts[:-1]
    if all(p.isdigit() for p in non_tld) and len(sld) >= 3:
        return True

    return False


# ─────────────────────────────────────────────────────────────────────────────
# IOC EXTRACTOR
# ─────────────────────────────────────────────────────────────────────────────

class IOCExtractor:
    """
    Extracts Indicators of Compromise from a list of strings.

    Parameters
    ----------
    strings : list[str]
        Pre-extracted strings from a binary or document.
    """

    def __init__(self, strings: List[str]) -> None:
        self.strings: List[str] = strings or []

    def extract(self) -> Dict[str, Any]:
        """
        Run all extractors and return a unified IOC dict.

        Returns
        -------
        dict with keys:
            ips, ipv6, domains, urls, emails,
            registry_keys, win_paths, unix_paths,
            hashes (md5, sha1, sha256),
            bitcoin_addresses, ethereum_addresses,
            powershell_commands,
            suspicious_endpoints, user_agents,
            domains_detailed
        """
        ips:       List[str] = []
        ipv6:      List[str] = []
        domains:   List[str] = []
        urls:      List[str] = []
        emails:    List[str] = []
        reg_keys:  List[str] = []
        win_paths: List[str] = []
        unix_paths: List[str] = []
        md5s:      List[str] = []
        sha1s:     List[str] = []
        sha256s:   List[str] = []
        btc_addrs: List[str] = []
        eth_addrs: List[str] = []
        ps_cmds:   List[str] = []
        endpoints: List[str] = []
        uas:       List[str] = []

        seen: Dict[str, Set[str]] = {
            k: set() for k in [
                "ips", "ipv6", "domains", "urls", "emails",
                "reg_keys", "win_paths", "unix_paths",
                "md5s", "sha1s", "sha256s",
                "btc", "eth", "ps", "endpoints", "uas",
            ]
        }

        # Hostnames extracted from URLs — do not re-add as standalone domains
        url_hostnames: Set[str] = set()

        for s in self.strings:
            if not s or not isinstance(s, str):
                continue

            # ── URLs ─────────────────────────────────────────────────────────
            for m in _RE_URL.finditer(s):
                raw = m.group(0).rstrip(".,;)")
                # Normalise defanged schemes
                norm = (
                    raw
                    .replace("hxxps", "https")
                    .replace("hxxp",  "http")
                    .replace("h**ps", "https")
                    .replace("h**p",  "http")
                    .replace("[://]", "://")
                )
                if norm not in seen["urls"]:
                    seen["urls"].add(norm)
                    urls.append(norm)
                # Track hostname so we don't add path components as domains
                host = _hostname_from_url(norm)
                if host:
                    url_hostnames.add(host)

            # ── IPv4 ─────────────────────────────────────────────────────────
            for m in _RE_IPV4.finditer(s):
                ip = m.group(1)
                if ip not in seen["ips"] and not _is_private_ipv4(ip):
                    seen["ips"].add(ip)
                    ips.append(ip)

            # ── IPv6 ─────────────────────────────────────────────────────────
            for m in _RE_IPV6.finditer(s):
                ip6 = m.group(1)
                if ip6 not in seen["ipv6"] and not _is_loopback_ipv6(ip6):
                    try:
                        ipaddress.IPv6Address(ip6)   # validate
                        seen["ipv6"].add(ip6)
                        ipv6.append(ip6)
                    except ValueError:
                        pass

            # ── Standalone domains ────────────────────────────────────────────
            for m in _RE_DOMAIN.finditer(s):
                dom = m.group(1).lower()
                if _is_likely_not_domain(dom):
                    continue
                if dom in url_hostnames:
                    continue          # already captured from the URL
                if dom not in seen["domains"]:
                    seen["domains"].add(dom)
                    domains.append(dom)

            # Defanged domains
            for m in _RE_DEFANGED.finditer(s):
                dom = _normalize_defanged(m.group(1)).lower()
                if not dom or "." not in dom:
                    continue
                if _is_likely_not_domain(dom):
                    continue
                if dom in url_hostnames:
                    continue
                if dom not in seen["domains"]:
                    seen["domains"].add(dom)
                    domains.append(dom)

            # ── Emails ────────────────────────────────────────────────────────
            for m in _RE_EMAIL.finditer(s):
                em = m.group(0).lower()
                if em not in seen["emails"]:
                    seen["emails"].add(em)
                    emails.append(em)

            # ── Registry keys ─────────────────────────────────────────────────
            for m in _RE_REGISTRY.finditer(s):
                rk = m.group(0)
                if rk not in seen["reg_keys"]:
                    seen["reg_keys"].add(rk)
                    reg_keys.append(rk)

            # ── File paths ────────────────────────────────────────────────────
            for m in _RE_WIN_PATH.finditer(s):
                wp = m.group(0)
                if wp not in seen["win_paths"]:
                    seen["win_paths"].add(wp)
                    win_paths.append(wp)

            for m in _RE_UNIX_PATH.finditer(s):
                up = m.group(0)
                if up not in seen["unix_paths"]:
                    seen["unix_paths"].add(up)
                    unix_paths.append(up)

            # ── Hashes ────────────────────────────────────────────────────────
            # Order: SHA-256 → SHA-1 → MD5 (longest first to avoid sub-matches)
            for m in _RE_SHA256.finditer(s):
                h = m.group(1).lower()
                if h not in seen["sha256s"]:
                    seen["sha256s"].add(h)
                    sha256s.append(h)

            for m in _RE_SHA1.finditer(s):
                h = m.group(1).lower()
                # Skip if already captured as part of a SHA-256
                if any(h in s256 for s256 in sha256s):
                    continue
                if h not in seen["sha1s"]:
                    seen["sha1s"].add(h)
                    sha1s.append(h)

            for m in _RE_MD5.finditer(s):
                h = m.group(1).lower()
                if any(h in longer for longer in sha256s + sha1s):
                    continue
                if h not in seen["md5s"]:
                    seen["md5s"].add(h)
                    md5s.append(h)

            # ── Crypto addresses ──────────────────────────────────────────────
            for m in _RE_BTC.finditer(s):
                addr = m.group(0)
                if addr not in seen["btc"]:
                    seen["btc"].add(addr)
                    btc_addrs.append(addr)

            for m in _RE_ETH.finditer(s):
                addr = m.group(0)
                if addr not in seen["eth"]:
                    seen["eth"].add(addr)
                    eth_addrs.append(addr)

            # ── PowerShell commands ────────────────────────────────────────────
            for m in _RE_POWERSHELL.finditer(s):
                cmd = m.group(0)[:500]
                if cmd not in seen["ps"]:
                    seen["ps"].add(cmd)
                    ps_cmds.append(cmd)

            # ── Suspicious endpoint paths ──────────────────────────────────────
            for m in _RE_SUSPICIOUS_PATH.finditer(s):
                path = next((g for g in m.groups() if g), None)
                if path:
                    pl = path.lower()
                    if any(kw in pl for kw in _C2_PATH_KEYWORDS):
                        if path not in seen["endpoints"]:
                            seen["endpoints"].add(path)
                            endpoints.append(path)

            # ── User-Agent strings ────────────────────────────────────────────
            for m in _RE_USER_AGENT.finditer(s):
                ua = m.group(0).strip()[:120]
                if len(ua) >= 12 and ua not in seen["uas"]:
                    seen["uas"].add(ua)
                    uas.append(ua)

        return {
            "ips":                    ips,
            "ipv6":                   ipv6,
            "domains":                domains,
            "urls":                   urls,
            "emails":                 emails,
            "registry_keys":          reg_keys,
            "win_paths":              win_paths[:30],
            "unix_paths":             unix_paths[:30],
            "hashes": {
                "md5":    md5s[:20],
                "sha1":   sha1s[:20],
                "sha256": sha256s[:20],
            },
            "bitcoin_addresses":      btc_addrs[:10],
            "ethereum_addresses":     eth_addrs[:10],
            "powershell_commands":    ps_cmds[:5],
            "suspicious_endpoints":   endpoints[:15],
            "user_agents":            uas[:5],
            "domains_detailed":       self._build_detailed(domains),
        }

    @staticmethod
    def _build_detailed(domains: List[str]) -> List[Dict[str, Any]]:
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
            })
        return result
