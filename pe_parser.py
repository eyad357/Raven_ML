"""
Raven Malware Engine — PE Parser v3.1
======================================
Parses Windows Portable Executable (PE) files and extracts:
  - File metadata   (timestamp, machine type, subsystem, checksum, section count)
  - Entry point & image base
  - Section table   (name, sizes, entropy, packing flag)
  - Import table    (DLL:function pairs)
  - Suspicious indicators (dangerous API imports, tiered)

v3.1 changes (production hardening phase 2)
--------------------------------------------
* `datetime` import moved to module top level. Previously it was nested
  inside _get_timestamp() — a deferred import that re-executes the module
  lookup on every call and hides the dependency from static analysis tools.
* All silent `except Exception` handlers now log at DEBUG level so field
  extraction failures are visible under verbose logging without being
  noisy in normal operation.

v3.0 changes over v2.0
-----------------------
* Signature-based detection: _validate_file() now reads the first two bytes
  to detect MZ header rather than relying solely on file extension.  Renamed
  PE files (e.g. malware.bin, no extension) are parsed correctly.
* Extension whitelist retained as a SECONDARY check with a clear log message
  rather than a hard raise.  If the file has an MZ header the parser proceeds
  regardless of extension.
* All public names and return-dict keys are identical to v2.0.
"""

from __future__ import annotations

import logging
import math
import os
import datetime
from collections import Counter
from typing import Any, Dict, List, Optional

import pefile

logger = logging.getLogger(__name__)

# ── Tiered API classification ─────────────────────────────────────────────────

_CRITICAL_APIS: List[str] = [
    "NtCreateThreadEx", "NtUnmapViewOfSection",
    "ZwCreateThreadEx", "ZwUnmapViewOfSection",
    "RtlCreateUserThread",
]

_DANGEROUS_APIS: List[str] = [
    "CreateRemoteThread", "CreateRemoteThreadEx",
    "WriteProcessMemory", "ReadProcessMemory",
    "VirtualAllocEx", "VirtualProtectEx",
    "SetThreadContext", "GetThreadContext",
    "WinExec",
    "URLDownloadToFileA", "URLDownloadToFileW",
    "NtQueueApcThread", "QueueUserAPC",
    "AdjustTokenPrivileges", "DuplicateToken",
    "ImpersonateLoggedOnUser",
]

_ELEVATED_APIS: List[str] = [
    "SetWindowsHookExA", "SetWindowsHookExW",
    "OpenProcess", "SuspendThread", "ResumeThread",
    "DebugActiveProcess", "IsDebuggerPresent",
    "CheckRemoteDebuggerPresent",
]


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

        # Primary check: MZ magic bytes (signature-based, not extension-based)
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
        # Fallback: only mscoree.dll imported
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

    # ── Field extractors ─────────────────────────────────────────────────────

    def _get_timestamp(self) -> Optional[str]:
        try:
            ts = self._pe.FILE_HEADER.TimeDateStamp
            return datetime.datetime.utcfromtimestamp(ts).strftime(
                "%Y-%m-%d %H:%M:%S UTC"
            )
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

    def _get_sections(self) -> List[Dict[str, Any]]:
        sections = []
        try:
            for sec in self._pe.sections:
                raw_data = sec.get_data()
                entropy  = self._entropy(raw_data)
                name     = sec.Name.decode(errors="replace").rstrip("\x00")
                sections.append({
                    "name":             name,
                    "virtual_address":  self._fmt(sec.VirtualAddress),
                    "virtual_size":     sec.Misc_VirtualSize,
                    "raw_size":         sec.SizeOfRawData,
                    "entropy":          round(entropy, 4),
                    "packed_suspicion": entropy > 7.2,
                    "characteristics":  self._fmt(sec.Characteristics),
                })
        except Exception as exc:
            logger.debug("Section extraction partial failure: %s", exc)
        return sections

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

    def _detect_suspicious_patterns(self) -> Dict[str, Any]:
        all_api_names: List[str] = []
        try:
            for entry in self._pe.DIRECTORY_ENTRY_IMPORT:
                for imp in entry.imports:
                    if imp.name:
                        all_api_names.append(imp.name.decode(errors="replace"))
        except AttributeError:
            pass

        api_set = set(all_api_names)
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
