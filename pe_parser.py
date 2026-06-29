"""
Raven Malware Engine — PE Parser
==================================
Parses Windows Portable Executable (PE) files and extracts:
  - File metadata   (timestamp, machine type, subsystem, checksum, section count)
  - Entry point & image base
  - Section table   (name, sizes, entropy, packing flag)
  - Import table    (DLL:function pairs)
  - Suspicious indicators (dangerous API imports, tiered)

v2 changes
----------
* _DANGEROUS_APIS split into three tiers:
    CRITICAL   — direct process injection / shellcode execution primitives
                 (very strong indicator, very rare in legitimate software)
    DANGEROUS  — remote memory / thread operations used by some legit tools
                 but highly suspicious in unknown binaries
    ELEVATED   — APIs that appear in many benign programs but that malware
                 also uses; flagged only as context, not hard evidence

* ShellExecuteA/W, LoadLibraryA/W, GetProcAddress removed from the dangerous
  list — these are called by virtually every Windows application.

* _detect_suspicious_patterns() now returns a structured dict with tier
  breakdowns so threat_scorer can weight them accurately.

* _get_section_count() risk labels corrected:
    1 section  → VERY_LOW_SECTION_COUNT (possible packed stub, not certain)
    2-3 sections → POSSIBLY_DOTNET_OR_PACKED (common for .NET / NSIS)
    4-9 sections → NORMAL
    10+ sections → HIGH_SECTION_COUNT (unusual, worth noting)

* _is_dotnet() helper added — .NET-only binaries have exactly one import
  (mscoree.dll:_CorExeMain) and must not be penalised for low import count.
"""

import logging
import math
import os
from collections import Counter
from typing import Any, Dict, List, Optional

import pefile

logger = logging.getLogger(__name__)


# ── Tiered API classification ─────────────────────────────────────────────────
#
# CRITICAL: APIs that have virtually no legitimate use outside of malware.
#   Every hit here is strong evidence.
_CRITICAL_APIS: List[str] = [
    "NtCreateThreadEx",         # direct NT thread creation — evasion primitive
    "NtUnmapViewOfSection",     # process hollowing primitive
    "ZwCreateThreadEx",
    "ZwUnmapViewOfSection",
    "RtlCreateUserThread",      # another remote thread primitive
]

# DANGEROUS: Strong indicator when combined with other signals.
#   Occasionally used by legitimate security/debugging tools.
_DANGEROUS_APIS: List[str] = [
    "CreateRemoteThread",       # remote thread injection
    "CreateRemoteThreadEx",
    "WriteProcessMemory",       # write to another process
    "ReadProcessMemory",        # read from another process
    "VirtualAllocEx",           # allocate in another process
    "VirtualProtectEx",
    "SetThreadContext",         # hijack thread execution
    "GetThreadContext",
    "WinExec",                  # legacy execute — nearly always malware
    "URLDownloadToFileA",       # download + write to file
    "URLDownloadToFileW",
    "NtQueueApcThread",         # APC injection
    "QueueUserAPC",
    "AdjustTokenPrivileges",    # privilege escalation
    "DuplicateToken",
    "ImpersonateLoggedOnUser",
]

# ELEVATED: Common in legitimate software but also used by malware.
#   Count these only as weak corroborating evidence, never as stand-alone signal.
_ELEVATED_APIS: List[str] = [
    "SetWindowsHookExA",        # keyboard hooks (used by accessibility tools too)
    "SetWindowsHookExW",
    "OpenProcess",              # process handle acquisition
    "SuspendThread",
    "ResumeThread",
    "DebugActiveProcess",
    "IsDebuggerPresent",        # anti-debug (used by some DRM/packers legitimately)
    "CheckRemoteDebuggerPresent",
]

# These APIs are NOT flagged at all — they are ubiquitous in benign software:
#   ShellExecuteA/W  — every installer, every GUI app opening a URL
#   LoadLibraryA/W   — every app loading any optional DLL
#   GetProcAddress   — every app doing dynamic dispatch
#   VirtualAlloc     — JIT runtimes, script engines, memory pools
#   CreateThread     — any multi-threaded application


class PEParser:
    """
    Parses a PE (.exe / .dll) file and returns a structured analysis dict.

    Usage
    -----
        parser = PEParser(file_path)
        data   = parser.parse()          # or parser.analyze()
    """

    def __init__(self, file_path: str) -> None:
        self.file_path: str  = file_path
        self._pe: Optional[pefile.PE] = None
        logger.debug("PEParser initialised for: %s", file_path)

    # ── Public API ────────────────────────────────────────────────────────────

    def parse(self) -> Dict[str, Any]:
        """Alias for analyze() — kept for pipeline compatibility."""
        return self.analyze()

    def analyze(self) -> Dict[str, Any]:
        """
        Run the full PE analysis and return a structured dict.

        Raises
        ------
        FileNotFoundError   — file does not exist
        ValueError          — file is not a valid PE
        """
        logger.info("PE analysis started — %s", self.file_path)
        self._validate_file()
        self._load_pe()

        suspicious = self._detect_suspicious_patterns()

        return {
            "pe_metadata": {
                "compilation_timestamp": self._get_timestamp(),
                "machine_type":          self._get_machine_type(),
                "subsystem":             self._get_subsystem(),
                "checksum":              self._get_checksum(),
                "section_count":         self._get_section_count(),
                "is_dotnet":             self._is_dotnet(),
            },
            "entry_point":  self._get_entry_point(),
            "image_base":   self._get_image_base(),
            "sections":     self._get_sections(),
            "imports":      self._get_imports(),

            # v2: structured tiers instead of a flat suspicious list
            "suspicious_indicators": suspicious.get("all", []),
            "suspicious_indicators_tiered": suspicious,

            # Convenience booleans consumed by threat_scorer
            "has_critical_apis":  len(suspicious.get("critical",  [])) > 0,
            "has_dangerous_apis": len(suspicious.get("dangerous", [])) > 0,
            "is_dotnet":          self._is_dotnet(),
        }

    # ── Validation & loading ──────────────────────────────────────────────────

    def _validate_file(self) -> None:
        if not os.path.exists(self.file_path):
            raise FileNotFoundError(f"File not found: {self.file_path}")
        ext = os.path.splitext(self.file_path)[1].lower()
        if ext not in (".exe", ".dll", ".sys", ".drv", ".ocx"):
            raise ValueError(f"Unsupported file extension for PE parsing: {ext}")

    def _load_pe(self) -> None:
        try:
            self._pe = pefile.PE(self.file_path)
        except pefile.PEFormatError as exc:
            raise ValueError(f"Invalid PE file: {exc}") from exc

    # ── Number formatter ──────────────────────────────────────────────────────

    @staticmethod
    def _fmt(value: int) -> Dict[str, Any]:
        return {"decimal": value, "hex": hex(value)}

    # ── Entropy ──────────────────────────────────────────────────────────────

    @staticmethod
    def _entropy(data: bytes) -> float:
        if not data:
            return 0.0
        counter = Counter(data)
        n = len(data)
        return -sum((c / n) * math.log2(c / n) for c in counter.values())

    # ── .NET detection ────────────────────────────────────────────────────────

    def _is_dotnet(self) -> bool:
        """
        Returns True if this is a managed (.NET) executable.
        .NET binaries are identified by having the CLR runtime header data
        directory (index 14) set, or by importing only mscoree.dll.
        """
        if self._pe is None:
            return False
        # Check CLR header (data directory index 14)
        try:
            clr_dir = self._pe.OPTIONAL_HEADER.DATA_DIRECTORY[14]
            if clr_dir.VirtualAddress != 0 and clr_dir.Size != 0:
                return True
        except (AttributeError, IndexError):
            pass
        # Fallback: single import from mscoree
        if hasattr(self._pe, "DIRECTORY_ENTRY_IMPORT"):
            dlls = [e.dll.decode(errors="ignore").lower()
                    for e in self._pe.DIRECTORY_ENTRY_IMPORT
                    if e.dll]
            if dlls == ["mscoree.dll"] or dlls == ["mscoree"]:
                return True
        return False

    # ── Import count (standalone, not nested) ─────────────────────────────────

    def _import_count(self) -> int:
        """Return total number of imported functions."""
        if not hasattr(self._pe, "DIRECTORY_ENTRY_IMPORT"):
            return 0
        count = 0
        for entry in self._pe.DIRECTORY_ENTRY_IMPORT:
            count += sum(1 for imp in entry.imports if imp.name)
        return count

    # ── Metadata extractors ───────────────────────────────────────────────────

    def _get_timestamp(self) -> Optional[Dict[str, Any]]:
        try:
            ts = self._pe.FILE_HEADER.TimeDateStamp
            # 0 and 0xFFFFFFFF are clearly bogus; reproducible builds use 1
            suspicious = ts in (0, 0xFFFFFFFF)
            return {
                "value":   ts,
                "anomaly": suspicious,
                "note":    "Suspicious timestamp — possible packing/tampering" if suspicious else "Valid timestamp",
            }
        except Exception:
            return None

    def _get_machine_type(self) -> Optional[Dict[str, str]]:
        try:
            machine = self._pe.FILE_HEADER.Machine
            arch_map = {0x14C: "x86 (32-bit)", 0x8664: "x64 (64-bit)", 0xAA64: "ARM64"}
            return {
                "value":        hex(machine),
                "architecture": arch_map.get(machine, f"Unknown (0x{machine:04X})"),
            }
        except Exception:
            return None

    def _get_subsystem(self) -> Optional[Dict[str, Any]]:
        try:
            sub = self._pe.OPTIONAL_HEADER.Subsystem
            sub_map = {1: "Native", 2: "Windows GUI", 3: "Windows Console", 9: "EFI Application"}
            return {"value": sub, "type": sub_map.get(sub, f"Other ({sub})")}
        except Exception:
            return None

    def _get_checksum(self) -> Optional[Dict[str, Any]]:
        try:
            checksum = self._pe.OPTIONAL_HEADER.CheckSum
            # Drivers and signed executables always have a valid checksum.
            # Unsigned/packed binaries often have checksum = 0.
            missing  = checksum == 0
            return {
                "value":         checksum,
                "is_suspicious": missing,
                "note":          "Missing/invalid checksum" if missing else "Valid checksum",
            }
        except Exception:
            return None

    def _get_section_count(self) -> Optional[Dict[str, Any]]:
        try:
            count = len(self._pe.sections)
            if count <= 1:
                risk  = "VERY_LOW_SECTION_COUNT"     # packed stub or shellcode loader
                note  = "Only 1 section — possible packed stub"
            elif count <= 3:
                risk  = "POSSIBLY_DOTNET_OR_PACKED"  # normal for .NET / NSIS / 7-zip SFX
                note  = f"{count} sections — normal for .NET/NSIS installers"
            elif count <= 9:
                risk  = "NORMAL"
                note  = f"{count} sections — typical native PE"
            else:
                risk  = "HIGH_SECTION_COUNT"         # unusual; worth noting but not alarming
                note  = f"{count} sections — higher than typical"
            return {"value": count, "risk": risk, "note": note}
        except Exception:
            return None

    def _get_entry_point(self) -> Optional[Dict[str, Any]]:
        try:
            return self._fmt(self._pe.OPTIONAL_HEADER.AddressOfEntryPoint)
        except Exception:
            return None

    def _get_image_base(self) -> Optional[Dict[str, Any]]:
        try:
            return self._fmt(self._pe.OPTIONAL_HEADER.ImageBase)
        except Exception:
            return None

    # ── Section analysis ──────────────────────────────────────────────────────

    def _get_sections(self) -> List[Dict[str, Any]]:
        sections = []
        for section in self._pe.sections:
            try:
                raw_data = section.get_data()
                entropy  = self._entropy(raw_data)
                chars    = section.Characteristics
                sections.append({
                    "name":              section.Name.decode(errors="ignore").strip("\x00"),
                    "virtual_size":      self._fmt(section.Misc_VirtualSize),
                    "raw_size":          self._fmt(section.SizeOfRawData),
                    "entropy":           round(entropy, 2),
                    "characteristics":   chars,
                    "is_executable":     bool(chars & 0x20000000),
                    "is_writable":       bool(chars & 0x80000000),
                    "is_packed_section": entropy > 7.0,
                })
            except Exception as exc:
                logger.debug("Section parse error: %s", exc)
        return sections

    # ── Import table ──────────────────────────────────────────────────────────

    def _get_imports(self) -> List[str]:
        if not hasattr(self._pe, "DIRECTORY_ENTRY_IMPORT"):
            return []
        imports = []
        for entry in self._pe.DIRECTORY_ENTRY_IMPORT:
            dll = entry.dll.decode(errors="ignore") if entry.dll else "unknown"
            for imp in entry.imports:
                if imp.name:
                    fn = imp.name.decode(errors="ignore")
                    imports.append(f"{dll}:{fn}")
        return imports

    # ── Threat indicators ─────────────────────────────────────────────────────

    def _detect_suspicious_patterns(self) -> Dict[str, List[str]]:
        """
        Returns a dict with tier-separated API hits:
            critical  — highest confidence malware primitives
            dangerous — strong indicators
            elevated  — weak/corroborating evidence
            all       — flat list of all hits (for backward-compat)
        """
        imports = self._get_imports()
        imp_lower = [i.lower() for i in imports]

        critical  = [api for api in _CRITICAL_APIS  if any(api.lower() in i for i in imp_lower)]
        dangerous = [api for api in _DANGEROUS_APIS if any(api.lower() in i for i in imp_lower)]
        elevated  = [api for api in _ELEVATED_APIS  if any(api.lower() in i for i in imp_lower)]

        return {
            "critical":  critical,
            "dangerous": dangerous,
            "elevated":  elevated,
            "all":       critical + dangerous + elevated,
        }