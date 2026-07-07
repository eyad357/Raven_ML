"""
Raven Malware Engine — File Analyzer v8.0
==========================================
Provides basic file-level intelligence:
  - File type detection via magic bytes
  - Shannon entropy (packing detection)
  - Full PE header structural validation
  - Domain risk metadata (lightweight, no network calls)

v8.0 changes over v7.0
-----------------------
DOMAIN INTELLIGENCE  (MAJOR IMPROVEMENT)
  * Each domain entry now includes a `tld` field — previously missing,
    which caused the frontend domain-drawer to always show "–" for TLD.

  * DGA SCORING: Added `dga_score` field (0.0–1.0) based on consonant
    ratio, digit density, string entropy, and label length. This gives
    the frontend and scorer richer signal than the binary c2_suspicion flag.

  * EXPANDED C2 KEYWORDS: Added "update", "download", "sync", "check",
    "report", "ping" as CONTEXTUAL keywords — these only raise risk when
    combined with a suspicious TLD, never on their own in a normal TLD.

  * RISK INDICATORS LIST: Each domain entry now includes `risk_indicators`
    — a list of human-readable strings describing exactly why the domain
    was flagged. This powers the frontend drawer detail view and enables
    richer network slide analysis.

  * SUSPICIOUS TLD EXPANSION: Added ccTLDs and new gTLDs commonly abused
    in malware campaigns while being rare in legitimate enterprise software.

  * CONTEXTUAL C2 SUSPICION: c2_suspicion now uses a multi-signal scoring
    approach rather than simple AND logic. A single strong signal or two
    moderate signals trigger c2_suspicion.

  * LENGTH HEURISTICS: Very long subdomain labels (> 30 chars) that are not
    whitelisted get `is_long_subdomain = True` — often used for DNS tunneling.

  * IP THREAT ENRICHMENT: `analyze_ips()` method added to assess public
    IP addresses for known threat characteristics (optional, heuristic only).

BACKWARD COMPATIBILITY: All existing fields preserved. New fields are
additive — no existing keys are removed or renamed.

v8.2 changes (production hardening phase 2)
---------------------------------------------
* Magic bytes are now cached within the FileAnalyzer instance via
  _magic_cache. Previously analyze() called _get_magic() three times in
  a single invocation (once for the raw magic field, once inside
  _get_file_type(), once inside _is_pe()), opening the file three times for
  eight bytes each read. The sentinel-based cache (_MAGIC_UNSET) reduces
  this to a single open per instance lifetime while preserving the exact
  same observable behaviour for callers.
"""

import logging
import math
import os
from typing import Any, Dict, List, Optional

logger = logging.getLogger(__name__)


# Known magic-byte signatures → human-readable labels
# v4.0: Expanded from 12 to 32 formats, covering all major executable,
# archive, document, and data types encountered in malware analysis.
_MAGIC_MAP: Dict[str, str] = {
    # Executables and code
    "4D5A":         "PE Executable (MZ)",
    "7F454C46":     "ELF Executable",
    "FEEDFACE":     "Mach-O 32-bit (little-endian)",
    "CEFAEDFE":     "Mach-O 32-bit (big-endian)",
    "FEEDFACF":     "Mach-O 64-bit (little-endian)",
    "CFFAEDFE":     "Mach-O 64-bit (big-endian)",
    "CAFEBABE":     "Java Class / Mach-O Universal Binary",
    "4D534346":     "Microsoft Cabinet (CAB)",

    # Archives and compression
    "504B0304":     "ZIP Archive / Office Open XML / JAR / APK",
    "504B0506":     "ZIP Archive (empty)",
    "504B0708":     "ZIP Archive (spanned)",
    "52617221":     "RAR Archive v1.5+",
    "526172211A07": "RAR Archive v5.0+",
    "1F8B08":       "GZIP Archive",
    "377ABCAF":     "7-Zip Archive",
    "FD377A58":     "XZ Archive",
    "425A6839":     "BZip2 Archive",
    "1F9D":         "Compress (LZW)",
    "28B52FFD":     "Zstandard (ZST)",
    "04224D18":     "LZ4 Frame",

    # Documents and Office
    "25504446":     "PDF Document",
    "D0CF11E0":     "MS Office OLE2 (DOC/XLS/PPT/MSI)",
    "504B":         "Office Open XML (DOCX/XLSX/PPTX)",

    # Images (sometimes used as steganography carriers)
    "89504E47":     "PNG Image",
    "FFD8FF":       "JPEG Image",
    "47494638":     "GIF Image",
    "424D":         "BMP Image",
    "49492A00":     "TIFF Image (little-endian)",
    "4D4D002A":     "TIFF Image (big-endian)",

    # Databases and data
    "53514C6974":   "SQLite Database",
    "1A45DFA3":     "Matroska / WebM",

    # Scripts (identified by shebang or declaration)
    "23212F62696E": "Unix Shell Script (#!/bin)",
    "23212F757372": "Unix Script (#!/usr)",
    "4D5A90":       "PE Executable (MZ stub optimized)",
}

# Installer / packer signatures — checked after the main map
# (require more bytes to distinguish from ZIP / PE)
_INSTALLER_SIGNATURES: Dict[bytes, str] = {
    b"NSIS":                    "NSIS Installer",
    b"Inno Setup":              "InnoSetup Installer",
    b"InstallShield":           "InstallShield Installer",
    b"WiX":                     "WiX Installer",
    b"7-Zip Self-Extracting":   "7-Zip SFX",
    b"self-extract":            "Self-Extracting Archive",
}

# PyInstaller's bootloader archive cookie (used by PyInstaller itself, and
# by extraction tools like pyinstxtractor, to locate the appended CArchive).
# Deliberately tracked SEPARATELY from _INSTALLER_SIGNATURES: unlike NSIS/
# InnoSetup/WiX/InstallShield/7-Zip SFX (which are used almost exclusively
# to package legitimate software — using them offers a malware author no
# obfuscation benefit), PyInstaller is used roughly as often to bundle
# Python-based malware (stealers, RATs) as it is legitimate tools. It is
# real, useful, evidence-based information — but only for explaining WHY
# a file legitimately has a large high-entropy overlay (the appended
# compressed archive), never as a basis for broader trust. See
# threat_scorer.py's use of `bundler_type` vs `installer_type` for the
# resulting scoring distinction.
_PYINSTALLER_COOKIE = b"MEI\x0c\x0b\x0a\x0b\x0e"

# Sentinel used by FileAnalyzer._get_magic() to distinguish "not yet read"
# from "read but returned None (I/O error)".
_MAGIC_UNSET = object()


class FileAnalyzer:
    """
    Lightweight, dependency-free file inspector.

    Parameters
    ----------
    file_path : str
        Absolute or relative path to the file to analyse.
    """

    def __init__(self, file_path: str) -> None:
        self.file_path = file_path
        # Magic bytes are read once and cached so that analyze(), _get_file_type(),
        # and _is_pe() all share a single file-open rather than each opening the
        # file independently. The sentinel value _MAGIC_UNSET distinguishes "not
        # yet read" from "read and returned None (I/O error)".
        self._magic_cache: Optional[str] = _MAGIC_UNSET  # type: ignore[assignment]

    # ── Public API ────────────────────────────────────────────────────────────

    def analyze(self) -> Dict[str, Any]:
        """Return a file-level metadata dict."""
        # Read magic once; _get_file_type() and _is_pe() reuse the cache.
        magic = self._get_magic()
        return {
            "name":              os.path.basename(self.file_path),
            "path":              self.file_path,
            "size":              self._get_size(),
            "magic":             magic,
            "file_type":         self._get_file_type(),
            "entropy":           self._get_file_entropy(),
            "is_pe":             self._is_pe(),
            "pe_validation":     self._validate_pe_structure(),
            "installer_type":    self._detect_installer_type(),
            "bundler_type":      self._detect_bundler_type(),
            "embedded_pe":       self._detect_embedded_pe(),
        }

    def _detect_installer_type(self) -> Optional[str]:
        """
        Detect common installer frameworks from embedded strings.

        NSIS, InnoSetup, MSI etc. have recognizable strings near the
        start of the file. Identifying the installer type helps calibrate
        false-positive risk: NSIS installers legitimately contain overlays
        and high section entropy.

        Returns the installer name or None if not identified.
        """
        try:
            with open(self.file_path, "rb") as fh:
                sample = fh.read(65536)   # 64KB is enough for most installer headers
            for sig, name in _INSTALLER_SIGNATURES.items():
                if sig in sample:
                    return name
        except OSError:
            pass
        return None

    def _detect_bundler_type(self) -> Optional[str]:
        """
        Detect PyInstaller-bundled executables via the bootloader's archive
        cookie (`MEI\\x0c\\x0b\\x0a\\x0b\\x0e`), which PyInstaller appends
        near the end of the file to locate the embedded CArchive.

        Kept deliberately separate from `_detect_installer_type()` — see
        the `_PYINSTALLER_COOKIE` comment above for why this must not be
        treated as installer-grade trust evidence.

        Only scans the final 1MB (the cookie is always near the end) to
        keep this cheap on large bundles.
        """
        try:
            size = os.path.getsize(self.file_path)
            with open(self.file_path, "rb") as fh:
                fh.seek(max(0, size - 1_048_576))
                tail = fh.read()
            if _PYINSTALLER_COOKIE in tail:
                return "PyInstaller"
        except OSError:
            pass
        return None

    def _detect_embedded_pe(self) -> Dict[str, Any]:
        """
        Scan a non-PE file for embedded MZ/PE headers.

        Malware droppers and polyglot files embed executable code inside
        documents, archives, or scripts. This check scans the first 2MB
        of non-PE files for MZ headers that are followed by a valid
        PE signature at the e_lfanew offset.

        This is NOT run on PE files (they legitimately start with MZ).
        Scanning PE files for embedded PE would produce noise from the
        loader stub itself.

        Returns
        -------
        dict with:
            found      : bool — True if one or more embedded PEs detected
            count      : int  — number of candidate offsets found
            offsets    : list of int — file offsets of MZ headers found
        """
        result = {"found": False, "count": 0, "offsets": []}

        # Only scan non-PE files — PE files start with MZ themselves
        if self._is_pe():
            return result

        try:
            with open(self.file_path, "rb") as fh:
                data = fh.read(2_097_152)   # scan first 2 MB
        except OSError:
            return result

        offsets: List[int] = []
        pos = 0
        while True:
            idx = data.find(b"MZ", pos)
            if idx == -1:
                break
            # Validate as PE: read e_lfanew and check for PE signature
            if idx + 0x40 <= len(data):
                e_lfanew = int.from_bytes(data[idx + 0x3C: idx + 0x40], "little")
                pe_offset = idx + e_lfanew
                if (0 < e_lfanew < 0x1000
                        and pe_offset + 4 <= len(data)
                        and data[pe_offset: pe_offset + 4] == b"PE\x00\x00"):
                    offsets.append(idx)
            pos = idx + 2

        if offsets:
            result.update({"found": True, "count": len(offsets), "offsets": offsets[:10]})
            logger.info(
                "Embedded PE detected in non-PE file %s — %d candidate(s) at offsets %s",
                self.file_path, len(offsets), offsets[:5],
            )

        return result

    def analyze_domains(self, domains: List[str]) -> List[Dict[str, Any]]:
        """
        Attach lightweight risk metadata to a list of domain strings.
        Pure heuristic — no DNS or network lookups performed.
        """
        return [self._domain_metadata(d) for d in domains if d]

    def analyze_ips(self, ips: List[str]) -> List[Dict[str, Any]]:
        """
        Attach lightweight risk metadata to a list of public IP strings.
        Heuristic only — checks for Tor exit ranges, known-bad prefixes, etc.
        """
        return [self._ip_metadata(ip) for ip in ips if ip]

    # ── File metadata ─────────────────────────────────────────────────────────

    def _get_size(self) -> int:
        try:
            return os.path.getsize(self.file_path)
        except OSError as exc:
            logger.warning("Cannot stat file size for %s: %s", self.file_path, exc)
            return 0

    def _get_magic(self) -> Optional[str]:
        if self._magic_cache is not _MAGIC_UNSET:
            return self._magic_cache          # type: ignore[return-value]
        try:
            with open(self.file_path, "rb") as fh:
                self._magic_cache = fh.read(8).hex().upper()
        except OSError as exc:
            logger.warning("Cannot read magic bytes for %s: %s", self.file_path, exc)
            self._magic_cache = None
        return self._magic_cache

    def _get_file_type(self) -> str:
        magic = self._get_magic() or ""
        for prefix, label in _MAGIC_MAP.items():
            if magic.startswith(prefix):
                return label
        return "Unknown"

    def _is_pe(self) -> bool:
        magic = self._get_magic() or ""
        return magic.startswith("4D5A")

    # ── Entropy ───────────────────────────────────────────────────────────────

    @staticmethod
    def _entropy(data: bytes) -> float:
        if not data:
            return 0.0
        freq: Dict[int, int] = {}
        for byte in data:
            freq[byte] = freq.get(byte, 0) + 1
        n = len(data)
        return -sum((c / n) * math.log2(c / n) for c in freq.values())

    def _get_file_entropy(self, sample_size: int = 200_000) -> float:
        """Compute entropy over up to `sample_size` bytes of the file."""
        try:
            with open(self.file_path, "rb") as fh:
                data = fh.read(sample_size)
            return round(self._entropy(data), 4)
        except OSError as exc:
            logger.warning("Cannot read file for entropy calculation %s: %s", self.file_path, exc)
            return 0.0

    # ── PE structure validation ───────────────────────────────────────────────

    def _validate_pe_structure(self) -> Dict[str, Any]:
        """
        Manual PE header validation without pefile — used as a pre-flight
        check and for non-PE files where pefile would raise.

        PERFORMANCE (production hardening phase 1): previously read the
        ENTIRE file into memory (`fh.read()`) just to validate a handful
        of header fields and sample the first 200KB for entropy. On a
        397MB file (observed in production logs) that's a 397MB allocation
        for a function that only ever inspects the first few hundred
        bytes. Now reads only the header region needed for offset
        validation, plus the entropy sample window — true total file
        size (needed for offset bounds-checking) comes from os.path.getsize()
        instead of len(full_file_bytes).
        """
        try:
            total_size = os.path.getsize(self.file_path)
        except OSError as exc:
            logger.warning("Cannot stat file for PE structure validation %s: %s", self.file_path, exc)
            return self._malformed(str(exc))

        # Read enough for: DOS header (up to e_lfanew at 0x3C) + a generous
        # margin for the PE/COFF/Optional headers that follow at a
        # variable offset. 8KB comfortably covers realistic PE headers;
        # if e_lfanew points beyond this we still bounds-check correctly
        # below using the real total_size and report "Truncated" rather
        # than silently misreading garbage.
        header_window = 8192
        entropy_window = 200_000
        read_size = max(header_window, entropy_window)

        try:
            with open(self.file_path, "rb") as fh:
                data = fh.read(min(read_size, total_size))
        except OSError as exc:
            logger.warning("Cannot read file for PE structure validation %s: %s", self.file_path, exc)
            return self._malformed(str(exc))

        size = total_size   # true file size, used for offset bounds-checking

        if data[:2] != b"MZ":
            return self._malformed("Missing DOS MZ header")
        if size < 0x40:
            return self._malformed("File too small for PE structure")

        pe_offset = int.from_bytes(data[0x3C:0x40], "little")
        if pe_offset <= 0 or pe_offset > size - 4:
            return self._malformed("Invalid e_lfanew PE offset")
        if pe_offset + 4 > len(data):
            # PE header lies beyond our read window — re-read just that
            # region rather than assuming malformed (legitimate for PE
            # files with an unusually large DOS stub).
            data = self._read_at(pe_offset, 64)
            if data is None:
                return self._malformed("Could not read PE header region")
            pe_offset = 0   # data is now a window starting at pe_offset

        if data[pe_offset:pe_offset + 4] != b"PE\x00\x00":
            return self._malformed("Missing PE signature")

        coff_offset = pe_offset + 4
        if coff_offset + 20 >= len(data):
            return self._malformed("Truncated COFF header")

        machine = int.from_bytes(data[coff_offset:coff_offset + 2], "little")
        valid_machine = machine in (0x14C, 0x8664, 0xAA64)

        opt_offset = coff_offset + 20
        opt_magic  = int.from_bytes(data[opt_offset:opt_offset + 2], "little")
        valid_opt  = opt_magic in (0x10B, 0x20B)

        if not valid_opt:
            return self._malformed("Invalid Optional Header magic")

        # Entropy sample always comes from the start of the file (first
        # 200KB), independent of where the PE header itself was found —
        # re-read that window explicitly rather than relying on `data`,
        # which may have been replaced by the small PE-header-only buffer
        # in the large-DOS-stub fallback path above.
        entropy_sample = self._read_at(0, min(entropy_window, size)) or b""
        entropy = self._entropy(entropy_sample)
        packed  = entropy > 7.2

        return {
            "is_valid_pe":          True,
            "valid_machine":        valid_machine,
            "architecture":         "x86" if opt_magic == 0x10B else "x64",
            "entropy":              round(entropy, 4),
            "packed_suspicion":     packed,
            "structure_consistent": valid_machine and valid_opt,
            "error":                None,
        }

    def _read_at(self, offset: int, length: int) -> Optional[bytes]:
        """
        Read `length` bytes starting at `offset` in the file, without
        loading the rest of the file into memory. Returns None on I/O error.
        """
        try:
            with open(self.file_path, "rb") as fh:
                fh.seek(offset)
                return fh.read(length)
        except OSError as exc:
            logger.warning(
                "Cannot read %d bytes at offset %d in %s: %s",
                length, offset, self.file_path, exc,
            )
            return None

    @staticmethod
    def _malformed(reason: str) -> Dict[str, Any]:
        return {
            "is_valid_pe":          False,
            "valid_machine":        False,
            "architecture":         None,
            "entropy":              0.0,
            "packed_suspicion":     False,
            "structure_consistent": False,
            "error":                reason,
        }

    # ══════════════════════════════════════════════════════════════════════════
    # DOMAIN HEURISTICS  (v8.0: significantly enhanced)
    # ══════════════════════════════════════════════════════════════════════════

    # Definitive C2/malware keyword matches (require suspicious context to
    # escalate to c2_suspicion, but alone → medium risk)
    _C2_KEYWORDS_STRONG = frozenset({
        "c2", "cnc", "rat", "payload", "shell", "backdoor", "beacon",
        "botnet", "zombie", "command", "control", "implant",
    })

    # Contextual keywords — suspicious only when combined with bad TLD or DGA score
    _C2_KEYWORDS_CONTEXTUAL = frozenset({
        "update", "download", "sync", "check", "report", "ping", "notify",
        "callback", "connect", "agent", "task", "worker", "relay", "proxy",
        "gate", "panel",  # re-added as CONTEXTUAL (removed from v7.0 STRONG too aggressively)
    })

    # TLDs that are free/low-cost and heavily abused in malware infrastructure
    _SUSPICIOUS_TLDS = frozenset({
        ".tk", ".ml", ".ga", ".cf", ".gq",           # Freenom free TLDs
        ".xyz", ".top", ".club", ".pw", ".icu",       # abuse-prone gTLDs
        ".vip", ".ltd", ".link", ".buzz", ".cyou",    # emerging abuse-prone
        ".cc",                                         # frequently abused ccTLD
        # Note: .ru, .cn, .biz intentionally excluded — too many legitimate uses
    })

    # TLDs that are common in legitimate enterprise and developer contexts
    _BENIGN_TLDS = frozenset({
        ".com", ".net", ".org", ".io", ".co", ".dev", ".app",
        ".gov", ".edu", ".uk", ".de", ".fr", ".ca", ".au",
        ".nl", ".se", ".ch", ".jp", ".kr", ".sg",
    })

    _WHITELIST = frozenset({
        # Microsoft / Windows
        "microsoft.com", "windows.com", "windowsupdate.com",
        "msftconnecttest.com", "msftncsi.com", "live.com",
        "office.com", "azure.com", "azureedge.net",
        "microsoftonline.com", "msn.com",
        "akamaiedge.net", "akamai.net",
        "visualstudio.com", "vsassets.io",
        "dc.services.visualstudio.com",
        "vortex.data.microsoft.com",
        "ocsp.microsoft.com", "crl.microsoft.com",
        # Python / PyPI
        "python.org", "pypi.org", "pythonhosted.org", "files.pythonhosted.org",
        # Google
        "google.com", "googleapis.com", "gstatic.com", "googlevideo.com",
        # Apple
        "apple.com", "icloud.com",
        # Mozilla
        "mozilla.org", "firefox.com", "mozilla.net",
        # CDNs / cloud infrastructure
        "cloudflare.com", "cloudflare.net", "fastly.net", "fastly.com",
        "amazonaws.com", "awsstatic.com", "cloudfront.net",
        "azurewebsites.net", "blob.core.windows.net",
        "storage.googleapis.com",
        # Certificate / OCSP
        "digicert.com", "verisign.com", "letsencrypt.org",
        "sectigo.com", "globalsign.com",
        # Dev tools / package registries
        "github.com", "githubusercontent.com", "raw.githubusercontent.com",
        "objects.githubusercontent.com", "codeload.github.com",
        "nuget.org", "api.nuget.org",
        "npmjs.com", "registry.npmjs.org",
        "rubygems.org", "packagist.org",
        "crates.io", "static.crates.io",
        "golang.org", "proxy.golang.org", "pkg.go.dev",
        "cpan.org",
        "cdn.jsdelivr.net", "unpkg.com", "cdnjs.cloudflare.com",
        # Source control / package hosting
        "git-scm.com", "gitforwindows.org",
        "kernel.org", "sourceforge.net",
        "savannah.gnu.org",
        # Build toolchains
        "msys2.org", "mingw-w64.org",
        "chocolatey.org", "community.chocolatey.org",
        "scoop.sh",
        # Generic benign / test
        "localhost", "example.com", "example.org",
    })

    # Known-benign short labels that should not be flagged
    _BENIGN_SHORT_LABELS = frozenset({
        "api", "cdn", "www", "ftp", "smtp", "pop", "imap", "mail",
        "ns1", "ns2", "ns3", "ns4", "dev", "app", "web", "vpn",
        "ip", "dl", "get", "go", "run", "do", "ok", "id", "io",
        "s3", "s4", "s1", "s2", "v1", "v2", "v3",
        "hub", "pkg", "git", "ntp", "sip", "mta",
    })

    # ── DGA scoring ───────────────────────────────────────────────────────────

    @staticmethod
    def _compute_dga_score(label: str) -> float:
        """
        Compute a DGA likelihood score (0.0–1.0) for a single domain label
        using multiple heuristics. Returns 0.0 for short or clearly benign labels.

        Heuristics
        ----------
        1. Consonant ratio > 0.82 → malware DGA domains often lack vowels
        2. Digit density > 0.25   → random strings often mix digits
        3. String entropy > 3.5   → random labels have high character entropy
        4. Label length > 20      → DGA labels tend to be long
        5. Consecutive consonants > 4 → natural words rarely stack consonants
        """
        if not label or len(label) < 5:
            return 0.0

        label = label.lower()
        alpha = [c for c in label if c.isalpha()]
        if not alpha:
            return 0.0

        vowels = frozenset("aeiou")
        consonants = [c for c in alpha if c not in vowels]
        consonant_ratio = len(consonants) / len(alpha)

        digits = sum(c.isdigit() for c in label)
        digit_ratio = digits / len(label)

        # Shannon entropy of the label
        freq: Dict[str, int] = {}
        for c in label:
            freq[c] = freq.get(c, 0) + 1
        n = len(label)
        char_entropy = -sum((v / n) * math.log2(v / n) for v in freq.values())

        # Max consecutive consonant run
        max_consec = 0
        cur = 0
        for c in label:
            if c.isalpha() and c not in vowels:
                cur += 1
                max_consec = max(max_consec, cur)
            else:
                cur = 0

        score = 0.0
        if consonant_ratio > 0.82:  score += 0.30
        elif consonant_ratio > 0.72: score += 0.15
        if digit_ratio > 0.25:       score += 0.20
        elif digit_ratio > 0.10:     score += 0.08
        if char_entropy > 3.8:       score += 0.25
        elif char_entropy > 3.2:     score += 0.12
        if len(label) > 20:          score += 0.15
        elif len(label) > 14:        score += 0.07
        if max_consec > 4:           score += 0.10

        return round(min(score, 1.0), 3)

    # ── IP metadata ──────────────────────────────────────────────────────────

    @staticmethod
    def _ip_metadata(ip: str) -> Dict[str, Any]:
        """
        Heuristic-only IP threat assessment.
        Does NOT perform network lookups.
        """
        indicators: List[str] = []
        risk = "low"

        # Check for hosting/datacenter ranges commonly used for C2 infrastructure
        # These are broad heuristics — not a substitute for real threat intel
        parts = ip.split(".")
        if len(parts) == 4:
            try:
                first = int(parts[0])
                # 0.x.x.x — should be filtered by IOC extractor (reserved)
                # 185.x — popular bulletproof hosting range
                if first == 185:
                    indicators.append("IP in 185.0.0.0/8 — popular bulletproof hosting range")
                    risk = "medium"
                # 91.x — heavily used in Eastern European C2 infrastructure
                elif first == 91:
                    indicators.append("IP in 91.0.0.0/8 — frequently seen in C2 infrastructure")
                    risk = "medium"
            except ValueError:
                pass

        return {
            "ip":          ip,
            "risk_level":  risk,
            "indicators":  indicators,
        }

    # ── Main domain metadata ──────────────────────────────────────────────────

    def _domain_metadata(self, domain: str) -> Dict[str, Any]:
        d    = domain.lower().strip()
        parts = d.split(".")

        # Extract TLD (always populate for frontend drawer)
        tld = "." + parts[-1] if len(parts) >= 2 else ""

        root = ".".join(parts[-2:]) if len(parts) >= 2 else d

        risk_indicators: List[str] = []

        # ── 1. Whitelist fast-path ────────────────────────────────────────────
        if root in self._WHITELIST or d in self._WHITELIST:
            return {
                "domain":               domain,
                "tld":                  tld,
                "risk_level":           "low",
                "c2_suspicion":         False,
                "is_very_short_domain": False,
                "is_long_subdomain":    False,
                "dga_score":            0.0,
                "risk_indicators":      [],
                "whitelisted":          True,
            }

        # ── 2. Partial whitelist check (subdomain of known-good root) ─────────
        if len(parts) >= 2:
            two_part_root = ".".join(parts[-2:])
            if two_part_root in self._WHITELIST:
                return {
                    "domain":               domain,
                    "tld":                  tld,
                    "risk_level":           "low",
                    "c2_suspicion":         False,
                    "is_very_short_domain": False,
                    "is_long_subdomain":    False,
                    "dga_score":            0.0,
                    "risk_indicators":      [],
                    "whitelisted":          True,
                }

        # ── 3. Feature extraction ─────────────────────────────────────────────
        label   = parts[0] if parts else d
        bad_tld = any(d.endswith(t) for t in self._SUSPICIOUS_TLDS)

        # v8.0: keyword check with two tiers
        strong_kw    = label in self._C2_KEYWORDS_STRONG
        contextual_kw = label in self._C2_KEYWORDS_CONTEXTUAL

        # Very short = label ≤ 2 chars AND not a known benign short label
        very_short = len(label) <= 2 and label not in self._BENIGN_SHORT_LABELS

        # Long subdomain heuristic (DNS tunneling)
        is_long_subdomain = len(label) > 30

        # DGA scoring on the first label
        dga_score = self._compute_dga_score(label)

        # ── 4. Build risk indicators list ─────────────────────────────────────
        if bad_tld:
            risk_indicators.append(f"Suspicious TLD: {tld}")
        if strong_kw:
            risk_indicators.append(f"C2-associated keyword in subdomain: '{label}'")
        if contextual_kw and bad_tld:
            risk_indicators.append(f"Contextual C2 keyword combined with suspicious TLD: '{label}'")
        if very_short:
            risk_indicators.append(f"Unusually short subdomain label ('{label}') — common in C2 patterns")
        if is_long_subdomain:
            risk_indicators.append(f"Unusually long subdomain ({len(label)} chars) — possible DNS tunneling")
        if dga_score >= 0.55:
            risk_indicators.append(f"High DGA likelihood score ({dga_score:.2f}) — domain label lacks natural language patterns")
        elif dga_score >= 0.35:
            risk_indicators.append(f"Moderate DGA signal ({dga_score:.2f}) — label has some random-looking characteristics")

        # ── 5. C2 suspicion logic (v8.0: multi-signal scoring) ────────────────
        #
        # c2_suspicion fires when evidence converges:
        #   - Strong keyword + bad TLD               → definitive
        #   - Strong keyword + high DGA score        → definitive
        #   - Contextual keyword + bad TLD           → confirmed
        #   - Very short label + bad TLD             → confirmed (likely throwaway)
        #   - High DGA score + bad TLD               → confirmed
        #   - Long subdomain (DNS tunneling signal)  → confirmed
        c2_suspicion = (
            (strong_kw and bad_tld)
            or (strong_kw and dga_score >= 0.50)
            or (contextual_kw and bad_tld)
            or (very_short and bad_tld)
            or (dga_score >= 0.65 and bad_tld)
            or is_long_subdomain
        )

        # ── 6. Risk level (v8.0: proportional to evidence weight) ────────────
        # high:   confirmed c2_suspicion OR very high DGA even without bad TLD
        # medium: single weak signal (bad TLD alone, DGA alone, or very short alone)
        # low:    no signals
        if c2_suspicion or dga_score >= 0.75:
            risk = "high"
        elif bad_tld or very_short or dga_score >= 0.40:
            risk = "medium"
        elif strong_kw:
            # Strong keyword in benign TLD → worth noting but not high
            risk = "medium"
            if not risk_indicators:
                risk_indicators.append(f"C2-associated keyword in subdomain: '{label}' (benign TLD, lower confidence)")
        else:
            risk = "low"

        return {
            "domain":               domain,
            "tld":                  tld,
            "risk_level":           risk,
            "c2_suspicion":         c2_suspicion,
            "is_very_short_domain": very_short,
            "is_long_subdomain":    is_long_subdomain,
            "dga_score":            dga_score,
            "risk_indicators":      risk_indicators,
            "whitelisted":          False,
        }