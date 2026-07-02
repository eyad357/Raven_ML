"""
Raven Malware Engine — PE Parser v4.0
======================================
Parses Windows Portable Executable (PE) files and extracts:
  - File metadata   (timestamp, machine type, subsystem, checksum)
  - Import table    (DLL:function pairs, imphash)
  - Export table    (function names, ordinals, forwarded exports)
  - Section table   (name, sizes, entropy, flags, WX detection)
  - Entry point & image base
  - Overlay         (data after the last mapped section — packer/carrier indicator)
  - TLS callbacks   (used for early-execution and anti-debug by malware)
  - Rich Header     (compiler fingerprint, linker version)
  - Version Info    (ProductName, FileDescription, CompanyName, …)
  - Debug directory (PDB path, timestamps — useful for attribution)
  - Import hash     (imphash for family fingerprinting)
  - Suspicious indicators (dangerous API imports, tiered)

v4.0 changes over v3.1
-----------------------
OVERLAY DETECTION (NEW)
  * Reports whether the file contains data beyond the last mapped section
    (the "overlay").  Legitimate files rarely have overlays; common
    self-extracting installers (NSIS, 7-Zip SFX) have structured overlays.
    Packers and droppers often append encrypted/compressed payloads here.
    Fields: overlay_present, overlay_size, overlay_entropy.

TLS CALLBACKS (NEW)
  * Thread Local Storage callbacks execute before the PE entry point —
    a common technique used by malware for early anti-debugging and
    initialization.  Fields: tls_present, tls_callback_count, tls_callbacks.

EXPORT TABLE (NEW)
  * Extracted for DLL analysis and for detecting export-forwarding tricks.
    Fields: exports[] with name, ordinal, forwarded_name, address.

RICH HEADER (NEW)
  * The Rich header encodes compiler toolchain versions (VS version, linker,
    number of compiled objects per tool).  Useful for attribution and for
    detecting tools like shellcode compilers or loaders.
    Fields: rich_header_hash, rich_header_entries.

VERSION INFORMATION (NEW)
  * StringFileInfo fields (ProductName, FileDescription, CompanyName,
    LegalCopyright, OriginalFilename, FileVersion, ProductVersion).
    These are used by TrustManager for publisher validation and are important
    for detecting version-info spoofing (malware sets Microsoft publisher info).
    Fields: version_info dict.

DEBUG DIRECTORY (NEW)
  * PDB path embedded in the debug directory leaks the developer's
    file system path — useful for attribution.  PDB names that look
    like random strings or contain "loader", "stub", "inject", etc.
    are suspicious.  Fields: pdb_path, debug_guid, debug_age.

IMPORT HASH (NEW)
  * MD5 hash of the normalized, sorted import list — standard fingerprinting
    technique for malware family grouping (used by VirusTotal, MalwareBazaar).
    Field: imphash.

SECTION ANALYSIS IMPROVEMENTS (ENHANCED)
  * WX (write+execute) sections detected: this combination is a strong
    packer/injector indicator.  Normal compilers never mark sections WX.
  * Unusual section names flagged against known-packer name lists.
  * Virtual-vs-raw-size ratio computed: large virtual size with small
    raw size indicates unpacked data is allocated at runtime (packer behavior).

BACKWARD COMPATIBILITY
  * All v3.1 return-dict keys are preserved verbatim.
  * New fields are additive; no existing key is renamed or removed.
  * PEParser.parse() / PEParser.analyze() API unchanged.
"""

from __future__ import annotations

import hashlib
import logging
import math
import os
import datetime
from collections import Counter
from typing import Any, Dict, List, Optional, Tuple

import pefile

logger = logging.getLogger(__name__)

# ── Tiered API classification ─────────────────────────────────────────────────

_CRITICAL_APIS: List[str] = [
    "NtCreateThreadEx", "NtUnmapViewOfSection",
    "ZwCreateThreadEx", "ZwUnmapViewOfSection",
    "RtlCreateUserThread", "NtWriteVirtualMemory",
    "ZwWriteVirtualMemory", "NtQueueApcThread",
    "SetWindowsHookExA", "SetWindowsHookExW",
    "MiniDumpWriteDump",
]

_DANGEROUS_APIS: List[str] = [
    "CreateRemoteThread", "CreateRemoteThreadEx",
    "WriteProcessMemory", "ReadProcessMemory",
    "VirtualAllocEx", "VirtualProtectEx",
    "SetThreadContext", "GetThreadContext",
    "WinExec",
    "URLDownloadToFileA", "URLDownloadToFileW",
    "QueueUserAPC",
    "AdjustTokenPrivileges", "DuplicateToken",
    "ImpersonateLoggedOnUser",
    "OpenProcess",
]

_ELEVATED_APIS: List[str] = [
    "SuspendThread", "ResumeThread",
    "DebugActiveProcess", "IsDebuggerPresent",
    "CheckRemoteDebuggerPresent",
    "VirtualAlloc", "VirtualProtect",
    "LoadLibraryA", "LoadLibraryW",
    "GetProcAddress",
    "ShellExecuteA", "ShellExecuteW", "ShellExecuteExA", "ShellExecuteExW",
    "RegSetValueExA", "RegSetValueExW",
    "CreateServiceA", "CreateServiceW",
]

# Section names used by well-known packers / protectors
_PACKER_SECTION_NAMES = frozenset({
    "upx0", "upx1", "upx2",
    ".vmp0", ".vmp1", ".vmp2",
    ".themida", ".winlicense",
    "aspack", ".aspack", "adata",
    ".mpress1", ".mpress2",
    ".petite",
    "pec2", "pecompact",
    ".nsp0", ".nsp1",       # NsPack
    "molebox",
    "fsg!",                  # FSG
})

# Characteristic flag bits (from WINNT.H)
_IMAGE_SCN_MEM_EXECUTE = 0x20000000
_IMAGE_SCN_MEM_READ    = 0x40000000
_IMAGE_SCN_MEM_WRITE   = 0x80000000

# Suspicious PDB path keywords
_SUSPICIOUS_PDB_KEYWORDS = frozenset({
    "loader", "stub", "inject", "payload", "shellcode", "dropper",
    "backdoor", "rat", "bot", "malware", "exploit", "hack",
    "stager", "agent", "implant", "crypter", "packer",
})


class PEParser:
    """
    Parses a PE (.exe / .dll / .sys / …) file and returns a structured dict.

    Detection is signature-based (MZ header), not extension-based.
    An extensionless file or a file with an unusual extension is parsed
    as long as it begins with the MZ signature.
    """

    def __init__(self, file_path: str) -> None:
        self.file_path: str = file_path
        self._pe: Optional[pefile.PE] = None
        logger.debug("PEParser initialised for: %s", file_path)

    # ── Public API ────────────────────────────────────────────────────────────

    def parse(self) -> Dict[str, Any]:
        """Alias for analyze() — preserved for pipeline compatibility."""
        return self.analyze()

    def analyze(self) -> Dict[str, Any]:
        """
        Run the full PE analysis and return a structured dict.

        Raises
        ------
        FileNotFoundError   — file does not exist
        ValueError          — file does not contain a valid PE structure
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
            "exports":      self._get_exports(),             # v4.0 NEW
            "imphash":      self._get_imphash(),             # v4.0 NEW
            "overlay":      self._get_overlay(),             # v4.0 NEW
            "tls":          self._get_tls(),                 # v4.0 NEW
            "rich_header":  self._get_rich_header(),         # v4.0 NEW
            "version_info": self._get_version_info(),        # v4.0 NEW
            "debug_info":   self._get_debug_info(),          # v4.0 NEW
            "suspicious_indicators":        suspicious.get("all", []),
            "suspicious_indicators_tiered": suspicious,
            "has_critical_apis":  len(suspicious.get("critical",  [])) > 0,
            "has_dangerous_apis": len(suspicious.get("dangerous", [])) > 0,
            "is_dotnet":          self._is_dotnet(),
        }

    # ── Validation & loading ──────────────────────────────────────────────────

    def _validate_file(self) -> None:
        if not os.path.exists(self.file_path):
            raise FileNotFoundError(f"File not found: {self.file_path}")

        try:
            with open(self.file_path, "rb") as fh:
                magic = fh.read(2)
        except OSError as exc:
            raise ValueError(f"Cannot read file: {exc}") from exc

        if magic != b"MZ":
            ext = os.path.splitext(self.file_path)[1].lower()
            if ext in (".exe", ".dll", ".sys", ".drv", ".ocx", ".scr"):
                raise ValueError(
                    f"File has PE extension '{ext}' but is missing MZ header — "
                    "file may be corrupted or truncated."
                )
            raise ValueError(
                f"File does not begin with MZ signature (got {magic!r}) — "
                "not a PE file."
            )

        ext = os.path.splitext(self.file_path)[1].lower()
        if ext and ext not in (".exe", ".dll", ".sys", ".drv", ".ocx", ".scr", ""):
            logger.info(
                "Parsing PE with non-standard extension '%s' — "
                "MZ header confirmed, proceeding.",
                ext,
            )

    def _load_pe(self) -> None:
        try:
            self._pe = pefile.PE(self.file_path)
        except pefile.PEFormatError as exc:
            raise ValueError(f"Invalid PE format: {exc}") from exc
        except Exception as exc:
            raise ValueError(f"PE load failed: {exc}") from exc

    # ── Helpers ───────────────────────────────────────────────────────────────

    @staticmethod
    def _fmt(value: int) -> Dict[str, Any]:
        return {"decimal": value, "hex": hex(value)}

    @staticmethod
    def _entropy(data: bytes) -> float:
        if not data:
            return 0.0
        counter = Counter(data)
        n = len(data)
        return -sum((c / n) * math.log2(c / n) for c in counter.values())

    def _is_dotnet(self) -> bool:
        try:
            if hasattr(self._pe, "OPTIONAL_HEADER") and hasattr(
                self._pe.OPTIONAL_HEADER, "DATA_DIRECTORY"
            ):
                clr = self._pe.OPTIONAL_HEADER.DATA_DIRECTORY[14]
                if clr.VirtualAddress != 0 and clr.Size != 0:
                    return True
        except (IndexError, AttributeError):
            pass
        try:
            for entry in self._pe.DIRECTORY_ENTRY_IMPORT:
                if entry.dll.decode(errors="replace").lower() == "mscoree.dll":
                    names = [
                        i.name.decode(errors="replace")
                        for i in entry.imports
                        if i.name
                    ]
                    if len(names) == 1 and names[0] == "_CorExeMain":
                        return True
        except AttributeError:
            pass
        return False

    # ── Field extractors — basic ──────────────────────────────────────────────

    def _get_timestamp(self) -> Optional[str]:
        try:
            ts = self._pe.FILE_HEADER.TimeDateStamp
            return datetime.datetime.fromtimestamp(
                ts, tz=datetime.timezone.utc
            ).strftime("%Y-%m-%d %H:%M:%S UTC")
        except Exception as exc:
            logger.debug("Timestamp extraction failed: %s", exc)
            return None

    def _get_machine_type(self) -> str:
        machines = {0x14C: "x86 (i386)", 0x8664: "x64 (AMD64)", 0xAA64: "ARM64"}
        try:
            return machines.get(
                self._pe.FILE_HEADER.Machine,
                f"Unknown (0x{self._pe.FILE_HEADER.Machine:04X})",
            )
        except Exception as exc:
            logger.debug("Machine type extraction failed: %s", exc)
            return "Unknown"

    def _get_subsystem(self) -> str:
        subsystems = {
            1: "Native", 2: "Windows GUI", 3: "Windows CUI",
            5: "OS/2 CUI", 7: "POSIX CUI", 9: "Windows CE",
            10: "EFI Application", 14: "Xbox", 16: "Boot Application",
        }
        try:
            return subsystems.get(
                self._pe.OPTIONAL_HEADER.Subsystem,
                f"Unknown ({self._pe.OPTIONAL_HEADER.Subsystem})",
            )
        except Exception as exc:
            logger.debug("Subsystem extraction failed: %s", exc)
            return "Unknown"

    def _get_checksum(self) -> Dict[str, Any]:
        try:
            stored   = self._pe.OPTIONAL_HEADER.CheckSum
            computed = self._pe.generate_checksum()
            return {
                "stored":   self._fmt(stored),
                "computed": self._fmt(computed),
                "valid":    stored == computed,
            }
        except Exception as exc:
            logger.debug("Checksum extraction failed: %s", exc)
            return {"stored": None, "computed": None, "valid": None}

    def _get_section_count(self) -> Dict[str, Any]:
        try:
            count = self._pe.FILE_HEADER.NumberOfSections
        except Exception as exc:
            logger.debug("Section count extraction failed: %s", exc)
            return {"count": 0, "risk_label": "UNKNOWN"}
        if count == 1:
            label = "VERY_LOW_SECTION_COUNT"
        elif count <= 3:
            label = "POSSIBLY_DOTNET_OR_PACKED"
        elif count <= 9:
            label = "NORMAL"
        else:
            label = "HIGH_SECTION_COUNT"
        return {"count": count, "risk_label": label}

    def _get_entry_point(self) -> Optional[Dict[str, Any]]:
        try:
            return self._fmt(self._pe.OPTIONAL_HEADER.AddressOfEntryPoint)
        except Exception as exc:
            logger.debug("Entry point extraction failed: %s", exc)
            return None

    def _get_image_base(self) -> Optional[Dict[str, Any]]:
        try:
            return self._fmt(self._pe.OPTIONAL_HEADER.ImageBase)
        except Exception as exc:
            logger.debug("Image base extraction failed: %s", exc)
            return None

    # ── Section analysis (v4.0: enhanced) ─────────────────────────────────────

    def _get_sections(self) -> List[Dict[str, Any]]:
        sections = []
        try:
            for sec in self._pe.sections:
                raw_data   = sec.get_data()
                entropy    = self._entropy(raw_data)
                name       = sec.Name.decode(errors="replace").rstrip("\x00")
                chars      = sec.Characteristics
                executable = bool(chars & _IMAGE_SCN_MEM_EXECUTE)
                writable   = bool(chars & _IMAGE_SCN_MEM_WRITE)
                readable   = bool(chars & _IMAGE_SCN_MEM_READ)

                # WX = write+execute: normal compilers never produce this;
                # packers and injectors do (shellcode unpacking stubs, etc.)
                is_wx = executable and writable

                # Packer section name check
                is_packer_name = name.lower() in _PACKER_SECTION_NAMES

                # Virtual size much larger than raw: unpacked data allocated at runtime
                raw_size  = sec.SizeOfRawData
                virt_size = sec.Misc_VirtualSize
                virt_raw_ratio = (virt_size / raw_size) if raw_size > 0 else None
                large_virt = virt_raw_ratio is not None and virt_raw_ratio > 10

                sections.append({
                    "name":               name,
                    "virtual_address":    self._fmt(sec.VirtualAddress),
                    "virtual_size":       virt_size,
                    "raw_size":           raw_size,
                    "entropy":            round(entropy, 4),
                    "packed_suspicion":   entropy > 7.2,
                    "characteristics":    self._fmt(chars),
                    # v4.0 new fields
                    "executable":         executable,
                    "writable":           writable,
                    "readable":           readable,
                    "is_wx":              is_wx,
                    "is_packer_name":     is_packer_name,
                    "virt_raw_ratio":     round(virt_raw_ratio, 2) if virt_raw_ratio is not None else None,
                    "large_virtual":      large_virt,
                })
        except Exception as exc:
            logger.debug("Section extraction partial failure: %s", exc)
        return sections

    # ── Import table ──────────────────────────────────────────────────────────

    def _get_imports(self) -> List[str]:
        imports: List[str] = []
        try:
            for entry in self._pe.DIRECTORY_ENTRY_IMPORT:
                dll = entry.dll.decode(errors="replace")
                for imp in entry.imports:
                    name = imp.name.decode(errors="replace") if imp.name else f"ord_{imp.ordinal}"
                    imports.append(f"{dll}:{name}")
        except AttributeError:
            pass
        except Exception as exc:
            logger.debug("Import extraction partial failure: %s", exc)
        return imports

    # ── Export table (v4.0 NEW) ────────────────────────────────────────────────

    def _get_exports(self) -> Dict[str, Any]:
        """
        Extract the export table.  Particularly important for DLL analysis.

        Forwarded exports (where the export body is a string like "NTDLL.RtlFoo")
        are flagged separately — malware sometimes uses export forwarding to
        redirect callers to malicious code.
        """
        result: Dict[str, Any] = {
            "count":     0,
            "dll_name":  None,
            "exports":   [],
            "forwarded": [],
        }
        try:
            if not hasattr(self._pe, "DIRECTORY_ENTRY_EXPORT"):
                return result

            exp_dir = self._pe.DIRECTORY_ENTRY_EXPORT
            dll_name = exp_dir.name.decode(errors="replace") if exp_dir.name else None
            result["dll_name"] = dll_name

            exports: List[Dict[str, Any]] = []
            forwarded: List[str] = []

            for sym in exp_dir.symbols:
                name = sym.name.decode(errors="replace") if sym.name else f"ord_{sym.ordinal}"
                fwd  = sym.forwarder_offset  # non-None if forwarded export

                entry: Dict[str, Any] = {
                    "name":    name,
                    "ordinal": sym.ordinal,
                    "address": hex(sym.address) if sym.address else None,
                }

                if fwd is not None:
                    # Forwarded export: read the forwarding string
                    try:
                        fwd_str = self._pe.get_string_at_rva(sym.address)
                        fwd_name = fwd_str.decode(errors="replace") if fwd_str else "?"
                    except Exception:
                        fwd_name = "?"
                    entry["forwarded_to"] = fwd_name
                    forwarded.append(f"{name} → {fwd_name}")
                else:
                    entry["forwarded_to"] = None

                exports.append(entry)

            result["count"]     = len(exports)
            result["exports"]   = exports[:100]   # cap for JSON safety
            result["forwarded"] = forwarded[:20]

        except AttributeError:
            pass
        except Exception as exc:
            logger.debug("Export extraction failed: %s", exc)

        return result

    # ── Import hash (v4.0 NEW) ────────────────────────────────────────────────

    def _get_imphash(self) -> Optional[str]:
        """
        Compute the import hash (imphash) — MD5 of normalized DLL:function pairs.

        The normalization follows Mandiant's original specification:
        - DLL extension stripped (kernel32.dll → kernel32)
        - All names lowercased
        - Sorted by order of appearance (not alphabetically)

        imphash is a standard fingerprint for malware family grouping.
        """
        try:
            return self._pe.get_imphash() or None
        except Exception as exc:
            logger.debug("imphash extraction failed: %s", exc)
            return None

    # ── Overlay detection (v4.0 NEW) ─────────────────────────────────────────

    def _get_overlay(self) -> Dict[str, Any]:
        """
        Detect and characterize data appended after the last section mapping.

        Overlay presence is a significant indicator:
        - Legitimate installers (NSIS, 7-Zip SFX, InstallShield) have structured
          overlays with recognizable magic bytes.
        - Malware packers / droppers often append encrypted/compressed payloads.
        - High-entropy overlays are especially suspicious (encrypted payload).

        Fields
        ------
        present        : bool — true if overlay data exists
        size           : int  — overlay size in bytes (0 if absent)
        entropy        : float — Shannon entropy of the overlay (0.0–8.0)
        high_entropy   : bool — True when entropy > 7.2 (likely encrypted)
        offset         : int  — file offset where overlay begins
        """
        result: Dict[str, Any] = {
            "present":      False,
            "size":         0,
            "entropy":      0.0,
            "high_entropy": False,
            "offset":       None,
        }
        try:
            overlay_data = self._pe.get_overlay()
            if overlay_data:
                entropy = self._entropy(overlay_data)
                offset  = self._pe.get_overlay_data_start_offset()
                result.update({
                    "present":      True,
                    "size":         len(overlay_data),
                    "entropy":      round(entropy, 4),
                    "high_entropy": entropy > 7.2,
                    "offset":       offset,
                })
                logger.debug(
                    "Overlay detected: %d bytes at offset %s (entropy=%.2f)",
                    len(overlay_data), offset, entropy,
                )
        except Exception as exc:
            logger.debug("Overlay detection failed: %s", exc)
        return result

    # ── TLS callbacks (v4.0 NEW) ──────────────────────────────────────────────

    def _get_tls(self) -> Dict[str, Any]:
        """
        Extract Thread Local Storage (TLS) callback information.

        TLS callbacks execute before the program's entry point.  This is a
        well-known technique used by malware for:
          - Anti-debugging (checking for debuggers before main() runs)
          - Early payload decryption
          - Anti-VM checks

        Legitimate software uses TLS for initializing thread-local variables,
        but TLS *callbacks* (vs TLS data) are rare in legitimate code.

        Fields
        ------
        present         : bool
        callback_count  : int
        callbacks       : list of virtual address hex strings
        """
        result: Dict[str, Any] = {
            "present":        False,
            "callback_count": 0,
            "callbacks":      [],
        }
        try:
            if not hasattr(self._pe, "DIRECTORY_ENTRY_TLS"):
                return result

            tls = self._pe.DIRECTORY_ENTRY_TLS
            if tls is None:
                return result

            tls_struct = tls.struct
            callbacks: List[str] = []

            # TLS callback array is a null-terminated array of VAs
            cb_va = tls_struct.AddressOfCallBacks
            if cb_va and cb_va != 0:
                # Read the callback array
                try:
                    image_base = self._pe.OPTIONAL_HEADER.ImageBase
                    # Determine pointer size
                    is_64bit = self._pe.OPTIONAL_HEADER.Magic == 0x20B
                    ptr_size = 8 if is_64bit else 4
                    offset = self._pe.get_offset_from_rva(cb_va - image_base)
                    while True:
                        raw = self._pe.__data__[offset:offset + ptr_size]
                        if len(raw) < ptr_size:
                            break
                        if is_64bit:
                            import struct
                            va = struct.unpack("<Q", raw)[0]
                        else:
                            import struct
                            va = struct.unpack("<I", raw)[0]
                        if va == 0:
                            break
                        callbacks.append(hex(va))
                        offset += ptr_size
                except Exception as exc:
                    logger.debug("TLS callback VA read failed: %s", exc)

            if callbacks or cb_va:
                result.update({
                    "present":        True,
                    "callback_count": len(callbacks),
                    "callbacks":      callbacks,
                })
                logger.debug("TLS callbacks detected: %d", len(callbacks))

        except Exception as exc:
            logger.debug("TLS extraction failed: %s", exc)
        return result

    # ── Rich Header (v4.0 NEW) ────────────────────────────────────────────────

    def _get_rich_header(self) -> Dict[str, Any]:
        """
        Extract the Rich header (compiler fingerprint).

        The Rich header is a Microsoft-specific extension that records the
        toolchain used to build the PE:
          - Visual Studio version and build number
          - Linker version
          - Number of compiled objects per build tool

        This is valuable for:
          - Attribution (linking samples to a developer/campaign)
          - Detecting known shellcode builders (Cobalt Strike, Metasploit)
          - Detecting Rich-header forgery / nulling (evasion indicator)

        Fields
        ------
        present       : bool
        checksum_valid: bool or None (None if header absent)
        md5           : MD5 of the Rich header (for clustering)
        entries       : list of {toolid, count, prodid, description}
        """
        result: Dict[str, Any] = {
            "present":        False,
            "checksum_valid": None,
            "md5":            None,
            "entries":        [],
        }
        try:
            if not hasattr(self._pe, "RICH_HEADER") or self._pe.RICH_HEADER is None:
                return result

            rh = self._pe.RICH_HEADER
            result["present"]        = True
            result["checksum_valid"] = getattr(rh, "checksum_ok", None)
            result["md5"]            = self._pe.get_rich_header_hash() or None

            values = getattr(rh, "values", None) or []
            entries: List[Dict[str, Any]] = []
            # pefile returns (prodid, count) tuples or (toolid, build, count)
            for v in values:
                if isinstance(v, (list, tuple)):
                    if len(v) == 2:
                        entries.append({"prodid": v[0], "count": v[1]})
                    elif len(v) == 3:
                        entries.append({"toolid": v[0], "build": v[1], "count": v[2]})
            result["entries"] = entries

        except Exception as exc:
            logger.debug("Rich header extraction failed: %s", exc)
        return result

    # ── Version information (v4.0 NEW) ────────────────────────────────────────

    def _get_version_info(self) -> Dict[str, Any]:
        """
        Extract StringFileInfo version resource fields.

        These fields are used by TrustManager for publisher validation and
        for detecting version-info spoofing (malware that claims to be
        a Microsoft or Google binary).

        Standard fields extracted:
          FileDescription, ProductName, CompanyName, LegalCopyright,
          OriginalFilename, FileVersion, ProductVersion, InternalName
        """
        result: Dict[str, Any] = {}
        try:
            if not hasattr(self._pe, "FileInfo"):
                return result

            for file_info_list in self._pe.FileInfo:
                for info in file_info_list:
                    if info.Key != b"StringFileInfo":
                        continue
                    for str_table in info.StringTable:
                        for key, val in str_table.entries.items():
                            k = key.decode(errors="replace").strip() if isinstance(key, bytes) else str(key)
                            v = val.decode(errors="replace").strip() if isinstance(val, bytes) else str(val)
                            if k and v:
                                result[k] = v
        except AttributeError:
            pass
        except Exception as exc:
            logger.debug("Version info extraction failed: %s", exc)
        return result

    # ── Debug directory (v4.0 NEW) ────────────────────────────────────────────

    def _get_debug_info(self) -> Dict[str, Any]:
        """
        Extract the debug directory, including PDB path.

        PDB paths leak the developer's local build environment:
          - Path format: C:\\Users\\<username>\\source\\repos\\<project>\\...
          - Suspicious keywords in paths: "loader", "inject", "shellcode", etc.
          - Paths that look like random temp directories are suspicious.

        Fields
        ------
        pdb_path        : str | None
        pdb_filename    : str | None  (basename only)
        debug_guid      : str | None  (GUID from CV_INFO_PDB70)
        debug_age       : int | None
        suspicious_pdb  : bool — True if pdb path contains suspicious keywords
        """
        result: Dict[str, Any] = {
            "pdb_path":      None,
            "pdb_filename":  None,
            "debug_guid":    None,
            "debug_age":     None,
            "suspicious_pdb": False,
        }
        try:
            if not hasattr(self._pe, "DIRECTORY_ENTRY_DEBUG"):
                return result

            for dbg in self._pe.DIRECTORY_ENTRY_DEBUG:
                if not hasattr(dbg, "entry") or dbg.entry is None:
                    continue
                entry = dbg.entry
                # CV_INFO_PDB70 (type 2 = IMAGE_DEBUG_TYPE_CODEVIEW)
                pdb_path = getattr(entry, "PdbFileName", None)
                if pdb_path:
                    if isinstance(pdb_path, bytes):
                        pdb_path = pdb_path.rstrip(b"\x00").decode(errors="replace")
                    result["pdb_path"]     = pdb_path
                    result["pdb_filename"] = os.path.basename(pdb_path)

                    # Check for suspicious keywords
                    lower_path = pdb_path.lower()
                    result["suspicious_pdb"] = any(
                        kw in lower_path for kw in _SUSPICIOUS_PDB_KEYWORDS
                    )

                    guid = getattr(entry, "CvSignature", None)
                    if guid:
                        try:
                            result["debug_guid"] = str(guid)
                        except Exception:
                            pass

                    age = getattr(entry, "Age", None)
                    if age is not None:
                        result["debug_age"] = age

                    break  # take the first PDB entry

        except Exception as exc:
            logger.debug("Debug directory extraction failed: %s", exc)
        return result

    # ── Suspicious API detection ──────────────────────────────────────────────

    def _detect_suspicious_patterns(self) -> Dict[str, Any]:
        all_api_names: List[str] = []
        try:
            for entry in self._pe.DIRECTORY_ENTRY_IMPORT:
                for imp in entry.imports:
                    if imp.name:
                        all_api_names.append(imp.name.decode(errors="replace"))
        except AttributeError:
            pass

        api_set  = set(all_api_names)
        critical  = [a for a in _CRITICAL_APIS  if a in api_set]
        dangerous = [a for a in _DANGEROUS_APIS if a in api_set]
        elevated  = [a for a in _ELEVATED_APIS  if a in api_set]
        all_found = critical + dangerous + elevated

        return {
            "all":      all_found,
            "critical": critical,
            "dangerous": dangerous,
            "elevated": elevated,
        }
