"""
validation/dataset.py — Phase 3 Accuracy & Validation dataset
================================================================

IMPORTANT — what this dataset is and is not
---------------------------------------------
This engine's decision surface is `threat_scorer.ThreatScorer.score()` /
`trust_manager.TrustManager.apply()`, both of which consume **structured
analysis dicts** (`file_info`, `pe_analysis`, `iocs`) rather than raw bytes
— `pipeline.py` is the layer that turns real files into those dicts via
`FileAnalyzer`, `PEParser`, `HashCalculator`, `IOCExtractor`, `YaraScanner`.

This container has no general internet access (egress is restricted to
package registries and github — see network configuration) and cannot
download real installers or real malware samples. Fabricating byte-for-byte
imitation PE binaries would not exercise any additional code path beyond
what these dicts already exercise (the parsers just populate the same
fields), and building functional malicious payloads is out of scope
regardless of access.

So: every case below is a **structured analysis-input fixture** built from
the real, documented field shapes each parser produces (cross-checked
against `pipeline.py`, `file_analyzer.py`, `pe_parser.py`, `ioc_extractor.py`,
`trust_manager.py`), labeled by a human analyst (me) based on the
characteristics of real-world software/malware in that category. This is
the same technique already used by the project's own pre-existing test
suite (`tests/test_pipeline.py`, `tests/test_trust_manager_vt.py`, etc.) and
by the Phase 3 regression tests already accepted into the codebase
(`tests/test_accuracy_phase3.py`). It exercises exactly the same scoring
and trust-decision code that a real file would reach after parsing.

This is NOT a substitute for testing against a real labeled corpus of
clean/malicious binaries (VirusTotal, MalwareBazaar, a clean-software
snapshot, etc.) — see PHASE3_BENCHMARK_REPORT.md, "Remaining limitations",
for what a full production validation pipeline would still need.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional


@dataclass(frozen=True)
class ValidationCase:
    case_id:      str
    category:     str            # e.g. "installer", "rat", "ransomware"
    label:        str            # "clean" or "malicious"
    description:  str
    file_info:    Dict[str, Any]
    pe_analysis:  Dict[str, Any]
    iocs:         Dict[str, Any]
    imports_count: int = 0


def _hashes(tag: str) -> Dict[str, str]:
    # Deterministic, obviously-synthetic hash values (not real file hashes).
    h = (tag * 8)[:64]
    return {"sha256": h, "md5": (tag * 4)[:32]}


def _fi(name, path, size, is_pe, entropy, tag, extra=None):
    d = {
        "name": name, "path": path, "size": size, "is_pe": is_pe,
        "entropy": entropy, "hashes": _hashes(tag),
    }
    if extra:
        d.update(extra)
    return d


def _pe(sections=None, signature=None, overlay=None, pe_metadata=None,
        structure_consistent=True, tiered=None):
    return {
        "structure_consistent": structure_consistent,
        "sections": sections or [],
        "signature": signature or {},
        "pe_metadata": pe_metadata or {},
        "overlay": overlay or {"present": False, "size": 0, "entropy": 0.0},
        "suspicious_indicators_tiered": tiered or {},
    }


def _iocs(apis=None, domains=None, ips=None, yara=None, obfuscated=False,
          ps_commands=None):
    return {
        "apis": apis or [],
        "domains_detailed": domains or [],
        "ips": ips or [],
        "yara_matches": yara or [],
        "string_analysis": {"likely_obfuscated": obfuscated},
        "powershell_commands": ps_commands or [],
    }


def _signed(publisher):
    return {"is_signed": True, "signature_valid": True, "publisher": publisher}


def _domain(name, whitelisted=False, dga_score=None):
    d = {"domain": name, "whitelisted": whitelisted}
    if dga_score is not None:
        d["dga_score"] = dga_score
    return d


# ══════════════════════════════════════════════════════════════════════════
# PART 1 — CLEAN SOFTWARE
# ══════════════════════════════════════════════════════════════════════════

CLEAN_CASES: List[ValidationCase] = [

    ValidationCase(
        "clean_01_ms_signed_util", "signed_microsoft_tool", "clean",
        "Small Microsoft-signed utility (Sysinternals-style), low entropy, "
        "few benign imports.",
        _fi("procmon.exe", r"C:\Tools\procmon.exe", 2_400_000, True, 5.1, "1a"),
        _pe(sections=[{"name": ".text", "entropy": 5.0,
                        "characteristics": ["EXEC", "READ"]}],
            signature=_signed("microsoft corporation")),
        _iocs(apis=["RegOpenKeyExW", "CreateToolhelp32Snapshot"]),
        imports_count=60,
    ),

    ValidationCase(
        "clean_02_vscode_nsis_installer", "unsigned_nsis_installer", "clean",
        "VS Code-style NSIS installer: unsigned, large, high entropy "
        "(compressed payload), ordinary install-time APIs, no network capture.",
        _fi("VSCodeUserSetup-x64-1.94.0.exe",
            r"C:\Users\bob\Downloads\VSCodeUserSetup-x64-1.94.0.exe",
            96_000_000, True, 7.65, "1b",
            extra={"installer_type": "NSIS"}),
        _pe(sections=[{"name": ".text", "entropy": 6.2,
                        "characteristics": ["EXEC", "READ"]},
                       {"name": ".rsrc", "entropy": 7.9,
                        "characteristics": ["READ"]}],
            overlay={"present": True, "size": 88_000_000, "entropy": 7.95}),
        _iocs(apis=["RegSetValueExW", "CreateFileW", "CreateProcessW",
                     "ShellExecuteW"]),
        imports_count=140,
    ),

    ValidationCase(
        "clean_03_chrome_signed_installer", "signed_installer", "clean",
        "Chrome-style installer: Google-signed, moderate entropy, "
        "installer-domain network traffic.",
        _fi("ChromeSetup.exe", r"C:\Users\bob\Downloads\ChromeSetup.exe",
            1_500_000, True, 6.4, "1c"),
        _pe(sections=[{"name": ".text", "entropy": 6.0,
                        "characteristics": ["EXEC", "READ"]}],
            signature=_signed("google llc")),
        _iocs(apis=["InternetOpenW", "InternetConnectW", "CreateFileW"],
              domains=[_domain("dl.google.com", whitelisted=True),
                       _domain("update.googleapis.com", whitelisted=True)]),
        imports_count=80,
    ),

    ValidationCase(
        "clean_04_firefox_signed_installer", "signed_installer", "clean",
        "Firefox-style installer: Mozilla-signed, moderate size/entropy.",
        _fi("Firefox Setup 131.0.exe",
            r"C:\Users\bob\Downloads\Firefox Setup 131.0.exe",
            1_100_000, True, 6.1, "1d"),
        _pe(signature=_signed("mozilla corporation")),
        _iocs(apis=["InternetOpenW", "CreateFileW"]),
        imports_count=70,
    ),

    ValidationCase(
        "clean_05_7zip_upx_portable", "upx_packed_legit_tool", "clean",
        "7-Zip-style portable tool, UPX-packed (legitimately, to reduce "
        "size), unsigned, packer section names, filename-pattern trusted.",
        _fi("7z2201-x64.exe", r"C:\Users\bob\Downloads\7z2201-x64.exe",
            1_700_000, True, 7.85, "1e"),
        _pe(sections=[{"name": "UPX0", "entropy": 0.1,
                        "characteristics": ["EXEC", "WRITE", "READ"]},
                       {"name": "UPX1", "entropy": 7.95,
                        "characteristics": ["EXEC", "READ"]}]),
        _iocs(apis=["CreateFileW", "DeleteFileW"]),
        imports_count=25,
    ),

    ValidationCase(
        "clean_06_git_innosetup_installer", "unsigned_installer", "clean",
        "Git for Windows-style Inno Setup installer, unsigned, large, "
        "high entropy, a handful of ordinary install APIs.",
        _fi("Git-2.46.0-64-bit.exe",
            r"C:\Users\bob\Downloads\Git-2.46.0-64-bit.exe",
            58_000_000, True, 7.55, "1f",
            extra={"installer_type": "InnoSetup"}),
        _pe(sections=[{"name": ".text", "entropy": 6.3,
                        "characteristics": ["EXEC", "READ"]}],
            overlay={"present": True, "size": 52_000_000, "entropy": 7.9}),
        _iocs(apis=["RegSetValueExW", "CreateProcessW", "CreateFileW"]),
        imports_count=110,
    ),

    ValidationCase(
        "clean_07_nodejs_msi_signed", "signed_msi", "clean",
        "Node.js-style MSI installer, signed, moderate entropy.",
        _fi("node-v20.17.0-x64.msi",
            r"C:\Users\bob\Downloads\node-v20.17.0-x64.msi",
            32_000_000, False, 4.2, "1g",
            extra={"installer_type": "MSI"}),
        _pe(),
        _iocs(apis=[]),
        imports_count=0,
    ),

    ValidationCase(
        "clean_08_python_nsis_unsigned", "filename_trusted_installer", "clean",
        "Python.org-style installer, unsigned, filename-pattern trusted, "
        "NSIS-fingerprinted.",
        _fi("python-3.12.6-amd64.exe",
            r"C:\Users\bob\Downloads\python-3.12.6-amd64.exe",
            27_000_000, True, 7.4, "1h",
            extra={"installer_type": "NSIS"}),
        _pe(overlay={"present": True, "size": 24_000_000, "entropy": 7.85}),
        _iocs(apis=["RegSetValueExW", "CreateFileW"]),
        imports_count=90,
    ),

    ValidationCase(
        "clean_09_java_signed_installer", "signed_installer", "clean",
        "Oracle JDK-style signed installer.",
        _fi("jdk-23_windows-x64_bin.exe",
            r"C:\Users\bob\Downloads\jdk-23_windows-x64_bin.exe",
            180_000_000, True, 7.1, "1i"),
        _pe(signature=_signed("oracle america, inc.")),
        _iocs(apis=["CreateFileW", "RegSetValueExW"]),
        imports_count=95,
    ),

    ValidationCase(
        "clean_10_notepadpp_unsigned_portable", "unsigned_portable_tool",
        "clean",
        "Notepad++-style small unsigned portable tool — deliberately the "
        "hardest clean case: no signature, no installer framework, no "
        "filename-pattern match. Used to probe residual FP risk.",
        _fi("notepad++.exe", r"C:\Tools\notepad++.exe", 4_200_000, True,
            6.3, "1j"),
        _pe(sections=[{"name": ".text", "entropy": 6.0,
                        "characteristics": ["EXEC", "READ"]}]),
        _iocs(apis=["CreateFileW", "RegOpenKeyExW"]),
        imports_count=140,
    ),

    ValidationCase(
        "clean_11_vlc_innosetup_installer", "unsigned_installer", "clean",
        "VLC-style Inno Setup installer, unsigned.",
        _fi("vlc-3.0.21-win64.exe",
            r"C:\Users\bob\Downloads\vlc-3.0.21-win64.exe",
            44_000_000, True, 7.6, "1k",
            extra={"installer_type": "InnoSetup"}),
        _pe(overlay={"present": True, "size": 40_000_000, "entropy": 7.9}),
        _iocs(apis=["CreateFileW", "RegSetValueExW", "CreateProcessW"]),
        imports_count=100,
    ),

    ValidationCase(
        "clean_12_adobe_reader_msi_signed", "signed_msi", "clean",
        "Adobe Reader-style signed MSI-based installer.",
        _fi("AcroRdrDC2400120432_en_US.exe",
            r"C:\Users\bob\Downloads\AcroRdrDC2400120432_en_US.exe",
            170_000_000, True, 7.0, "1l",
            extra={"installer_type": "MSI"}),
        _pe(signature=_signed("adobe inc")),
        _iocs(apis=["CreateFileW", "RegSetValueExW"]),
        imports_count=120,
    ),

    ValidationCase(
        "clean_13_sqlite_signed_dll", "signed_library", "clean",
        "SQLite-style signed DLL, very low entropy, minimal imports.",
        _fi("sqlite3.dll", r"C:\Program Files\App\sqlite3.dll",
            1_200_000, True, 4.8, "1m"),
        _pe(signature=_signed("microsoft corporation")),
        _iocs(apis=["CreateFileW"]),
        imports_count=20,
    ),

    ValidationCase(
        "clean_14_wireshark_npcap_installer", "unsigned_installer", "clean",
        "Wireshark-style installer bundling Npcap, unsigned, elevated "
        "networking APIs are expected for this category.",
        _fi("Wireshark-4.4.0-x64.exe",
            r"C:\Users\bob\Downloads\Wireshark-4.4.0-x64.exe",
            72_000_000, True, 7.5, "1n",
            extra={"installer_type": "NSIS"}),
        _pe(overlay={"present": True, "size": 65_000_000, "entropy": 7.88}),
        _iocs(apis=["CreateFileW", "RegSetValueExW", "CreateServiceW",
                     "InternetOpenW"]),
        imports_count=130,
    ),

    ValidationCase(
        "clean_15_sysinternals_small_signed", "signed_microsoft_tool",
        "clean",
        "Sysinternals-style small signed tool with elevated debug APIs "
        "(legitimate for a diagnostics tool).",
        _fi("procexp64.exe", r"C:\Tools\procexp64.exe", 3_100_000, True,
            5.6, "1o"),
        _pe(signature=_signed("microsoft corporation")),
        _iocs(apis=["OpenProcess", "CreateToolhelp32Snapshot",
                     "IsDebuggerPresent"]),
        imports_count=55,
    ),

    ValidationCase(
        "clean_16_windows_system_path_signed", "system_process", "clean",
        "Signed binary in a genuine Windows system path.",
        _fi("svchost.exe", r"C:\Windows\System32\svchost.exe",
            55_000, True, 5.0, "1p"),
        _pe(signature=_signed("microsoft windows")),
        _iocs(apis=["RegOpenKeyExW"]),
        imports_count=15,
    ),

    ValidationCase(
        "clean_17_enterprise_signed_deployment", "signed_enterprise", "clean",
        "Custom enterprise-signed deployment package with elevated "
        "privilege APIs (legitimate for an MSI-wrapping deployment agent).",
        _fi("CorpDeployAgent.exe",
            r"C:\ProgramData\CorpIT\CorpDeployAgent.exe",
            5_400_000, True, 6.0, "1q"),
        _pe(signature=_signed("digicert inc")),
        _iocs(apis=["AdjustTokenPrivileges", "OpenProcessToken",
                     "CreateServiceW"]),
        imports_count=75,
    ),

    ValidationCase(
        "clean_18_cmake_filename_trusted_unsigned", "filename_trusted",
        "clean",
        "CMake-style unsigned installer relying on filename-pattern trust "
        "plus low dangerous-API/network profile.",
        _fi("cmake-3.30.5-windows-x86_64.msi",
            r"C:\Users\bob\Downloads\cmake-3.30.5-windows-x86_64.msi",
            48_000_000, False, 4.0, "1r"),
        _pe(),
        _iocs(apis=[]),
        imports_count=0,
    ),

    ValidationCase(
        "clean_19_generic_sfx_no_framework_flag", "compressed_installer_edge",
        "clean",
        "Generic self-extracting installer where installer_type detection "
        "did NOT recognise the specific SFX stub (no installer_type set), "
        "but behaviour is otherwise entirely benign (no dangerous APIs, no "
        "network, no YARA). Probes whether the engine over-relies on the "
        "installer_type fingerprint for files that simply have no "
        "dangerous evidence.",
        _fi("update_bundle.exe",
            r"C:\Users\bob\Downloads\update_bundle.exe",
            35_000_000, True, 7.7, "1s"),
        _pe(overlay={"present": True, "size": 30_000_000, "entropy": 7.9}),
        _iocs(apis=["CreateFileW"]),
        imports_count=40,
    ),

    ValidationCase(
        "clean_20_mingw_upx_filename_trusted", "upx_packed_legit_tool",
        "clean",
        "MinGW-style unsigned, UPX-packed, filename-pattern-trusted "
        "developer tool.",
        _fi("mingw-get-setup.exe",
            r"C:\Users\bob\Downloads\mingw-get-setup.exe",
            900_000, True, 7.8, "1t"),
        _pe(sections=[{"name": "UPX0", "entropy": 0.2,
                        "characteristics": ["EXEC", "WRITE", "READ"]},
                       {"name": "UPX1", "entropy": 7.9,
                        "characteristics": ["EXEC", "READ"]}]),
        _iocs(apis=["CreateFileW"]),
        imports_count=18,
    ),

    ValidationCase(
        "clean_21_electron_app_unsigned", "electron_app", "clean",
        "Electron-shell-style application binary (Discord/Slack-style): "
        "unsigned, large (bundles Chromium+Node runtime), moderate entropy, "
        "large legitimate Win32 import table (standard Chromium-embedder "
        "imports), no installer framework (this is the app binary itself, "
        "not its installer).",
        _fi("ChatAppDesktop.exe",
            r"C:\Users\bob\AppData\Local\ChatApp\ChatAppDesktop.exe",
            180_000_000, True, 6.6, "1u"),
        _pe(sections=[{"name": ".text", "entropy": 6.3,
                        "characteristics": ["EXEC", "READ"]},
                       {"name": ".rsrc", "entropy": 7.2,
                        "characteristics": ["READ"]}]),
        _iocs(apis=["CreateFileW", "RegOpenKeyExW", "InternetOpenW",
                     "InternetConnectW"],
              domains=[_domain("updates.chatapp-cdn.example", whitelisted=False)]),
        imports_count=220,
    ),

    ValidationCase(
        "clean_22_go_binary_static_cli", "go_binary", "clean",
        "Statically-linked Go CLI tool: unsigned, no installer framework, "
        "very small real Win32 import surface (Go implements its own "
        "runtime/scheduler and rarely calls more than a handful of Win32 "
        "APIs directly) despite a reasonably large file size — probes "
        "whether static linking alone triggers low-import-count suspicion.",
        _fi("kubectl.exe", r"C:\Users\bob\tools\kubectl.exe",
            55_000_000, True, 6.8, "1v"),
        _pe(sections=[{"name": ".text", "entropy": 6.5,
                        "characteristics": ["EXEC", "READ"]}]),
        _iocs(apis=["CreateFileW", "GetSystemTimeAsFileTime"]),
        imports_count=12,
    ),

    ValidationCase(
        "clean_23_rust_binary_static_cli", "rust_binary", "clean",
        "Statically-linked Rust CLI tool: unsigned, no installer framework, "
        "small import surface, moderate entropy from the statically linked "
        "standard library.",
        _fi("ripgrep.exe", r"C:\Users\bob\tools\ripgrep.exe",
            3_200_000, True, 6.4, "1w"),
        _pe(sections=[{"name": ".text", "entropy": 6.2,
                        "characteristics": ["EXEC", "READ"]}]),
        _iocs(apis=["CreateFileW", "ReadFile"]),
        imports_count=15,
    ),

    ValidationCase(
        "clean_24_pyinstaller_bundle", "pyinstaller_exe", "clean",
        "PyInstaller-bundled single-file Python application: unsigned, no "
        "recognised installer-framework fingerprint (PyInstaller is a "
        "bundler, not an installer, so it isn't in the installer-signature "
        "list), HIGH entropy from the embedded compressed CArchive "
        "(zipped Python bytecode + bundled DLLs), a large overlay (the "
        "CArchive is appended after the PE) — this is a well-known "
        "real-world source of AV false positives and a deliberately hard "
        "case for this engine to get right.",
        _fi("data_export_tool.exe",
            r"C:\Users\bob\Downloads\data_export_tool.exe",
            42_000_000, True, 7.75, "1x",
            extra={"bundler_type": "PyInstaller"}),
        _pe(sections=[{"name": ".text", "entropy": 6.0,
                        "characteristics": ["EXEC", "READ"]},
                       {"name": ".rdata", "entropy": 5.5,
                        "characteristics": ["READ"]}],
            overlay={"present": True, "size": 38_000_000, "entropy": 7.85}),
        _iocs(apis=["CreateFileW", "RegOpenKeyExW"]),
        imports_count=45,
    ),

    ValidationCase(
        "clean_25_wix_msi_bootstrapper", "wix_installer", "clean",
        "WiX Burn-style MSI bootstrapper .exe: unsigned, moderate size, "
        "installer-framework fingerprint correctly recognised (\"WiX "
        "Installer\", matching file_analyzer.py's real signature string).",
        _fi("ProductSetup.exe", r"C:\Users\bob\Downloads\ProductSetup.exe",
            8_500_000, True, 6.9, "1y",
            extra={"installer_type": "WiX Installer"}),
        _pe(overlay={"present": True, "size": 6_000_000, "entropy": 7.6}),
        _iocs(apis=["RegSetValueExW", "CreateProcessW", "CreateFileW"]),
        imports_count=85,
    ),

    ValidationCase(
        "clean_26_7zip_sfx_installer", "sevenzip_sfx", "clean",
        "7-Zip self-extracting archive used as a legitimate software "
        "installer: unsigned, installer-framework fingerprint correctly "
        "recognised (\"7-Zip SFX\", matching file_analyzer.py's real "
        "signature string) — contrasts with clean_19's deliberately "
        "unrecognised-SFX edge case.",
        _fi("portable_tool_bundle.exe",
            r"C:\Users\bob\Downloads\portable_tool_bundle.exe",
            22_000_000, True, 7.6, "1z",
            extra={"installer_type": "7-Zip SFX"}),
        _pe(overlay={"present": True, "size": 19_000_000, "entropy": 7.9}),
        _iocs(apis=["CreateFileW", "CreateProcessW"]),
        imports_count=30,
    ),
]


# ══════════════════════════════════════════════════════════════════════════
# PART 2 — MALWARE FAMILIES (behavioural profiles, not functional payloads)
# ══════════════════════════════════════════════════════════════════════════

MALWARE_CASES: List[ValidationCase] = [

    ValidationCase(
        "mal_01_rat_injection_c2", "rat", "malicious",
        "RAT: process-injection APIs + active C2 contact to a non-"
        "whitelisted, DGA-scored domain.",
        _fi("svchost_update.exe", r"C:\Users\bob\AppData\Local\Temp\a1\svchost_update.exe",
            210_000, True, 7.3, "2a"),
        _pe(sections=[{"name": ".text", "entropy": 7.4,
                        "characteristics": ["EXEC", "WRITE", "READ"]}]),
        _iocs(apis=["VirtualAllocEx", "WriteProcessMemory",
                     "CreateRemoteThread", "OpenProcess", "SetThreadContext"],
              domains=[_domain("xj4k9z-panel.duckdns.org", dga_score=0.8),
                        _domain("xj4k9z-panel.duckdns.org", dga_score=0.8),
                        _domain("xj4k9z-panel.duckdns.org", dga_score=0.8)]),
        imports_count=35,
    ),

    ValidationCase(
        "mal_02_stealer_browser_data_exfil", "stealer", "malicious",
        "Credential/browser-data stealer: registry + file harvesting APIs, "
        "outbound exfil to a suspicious non-installer domain, obfuscated "
        "strings.",
        _fi("update_helper.exe",
            r"C:\Users\bob\AppData\Roaming\update_helper.exe",
            340_000, True, 7.6, "2b"),
        _pe(sections=[{"name": ".data", "entropy": 7.7,
                        "characteristics": ["WRITE", "READ"]}]),
        _iocs(apis=["RegOpenKeyExW", "RegEnumKeyExW", "CreateFileW",
                     "InternetOpenW", "InternetConnectW", "HttpSendRequestA"],
              domains=[_domain("stealer-c2-9182.top", dga_score=0.65)],
              obfuscated=True),
        imports_count=30,
    ),

    ValidationCase(
        "mal_03_downloader_low_imports", "downloader", "malicious",
        "Downloader: very low import count, single outbound connection to "
        "an unrecognised domain that then would fetch a second-stage "
        "payload (not observed statically).",
        _fi("invoice_2024.exe",
            r"C:\Users\bob\Downloads\invoice_2024.exe", 45_000, True, 6.9,
            "2c"),
        _pe(),
        _iocs(apis=["InternetOpenW", "InternetConnectW", "CreateFileW"],
              domains=[_domain("cdn-assets-delivery7.net", dga_score=0.45)]),
        imports_count=4,
    ),

    ValidationCase(
        "mal_04_loader_packed_injection", "loader", "malicious",
        "Loader: heavily packed (very high entropy across most sections) "
        "combined with process-injection APIs — packing is corroborating,"
        " not the sole basis for conviction.",
        _fi("game_crack_patch.exe",
            r"C:\Users\bob\Downloads\game_crack_patch.exe", 610_000, True,
            7.85, "2d"),
        _pe(sections=[{"name": ".text", "entropy": 7.6,
                        "characteristics": ["EXEC", "WRITE", "READ"]},
                       {"name": ".data", "entropy": 7.9,
                        "characteristics": ["WRITE", "READ"]}]),
        _iocs(apis=["VirtualAllocEx", "WriteProcessMemory", "OpenProcess",
                     "NtUnmapViewOfSection"]),
        imports_count=8,
    ),

    ValidationCase(
        "mal_05_backdoor_persistence_beacon", "backdoor", "malicious",
        "Backdoor: registry persistence (Run key style) + service "
        "creation + a large number of low-diversity connections to a "
        "small set of non-whitelisted hosts.",
        _fi("wintask_helper.exe",
            r"C:\ProgramData\wintask_helper.exe", 280_000, True, 7.1, "2e"),
        _pe(),
        _iocs(apis=["RegSetValueExW", "CreateServiceW", "OpenServiceW",
                     "InternetOpenW", "InternetConnectW"],
              domains=[_domain("beacon-relay-04.badhost-infra.net",
                                 dga_score=0.6)] * 12),
        imports_count=25,
    ),

    ValidationCase(
        "mal_06_dropper_embedded_pe_polyglot", "dropper", "malicious",
        "Dropper: non-PE container (disguised as a document) carrying a "
        "structurally valid embedded MZ/PE payload — the polyglot "
        "technique the embedded-PE signal (Phase 3) specifically targets.",
        _fi("Q3_Financial_Report.doc",
            r"C:\Users\bob\Downloads\Q3_Financial_Report.doc",
            310_000, False, 6.8, "2f",
            extra={"embedded_pe": {"found": True}}),
        _pe(),
        _iocs(apis=[], obfuscated=True),
        imports_count=0,
    ),

    ValidationCase(
        "mal_07_packed_malware_upx_multi_signal", "packed_malware",
        "malicious",
        "UPX-packed malware where the packer itself is NOT the basis for "
        "conviction — the case is built on packing + dangerous APIs + "
        "moderate network activity converging (MULTI_SIGNAL_CONVERGENCE).",
        _fi("setup_helper2.exe",
            r"C:\Users\bob\AppData\Local\Temp\setup_helper2.exe",
            190_000, True, 7.9, "2g"),
        _pe(sections=[{"name": "UPX0", "entropy": 0.3,
                        "characteristics": ["EXEC", "WRITE", "READ"]},
                       {"name": "UPX1", "entropy": 7.95,
                        "characteristics": ["EXEC", "READ"]}]),
        _iocs(apis=["RegSetValueExW", "CreateServiceW", "InternetOpenW",
                     "InternetConnectW"],
              domains=[_domain("panel-updates-live.icu", dga_score=0.5),
                        _domain("panel-updates-live.icu", dga_score=0.5)],
              obfuscated=True),
        imports_count=12,
    ),

    ValidationCase(
        "mal_08_fileless_powershell_loader", "fileless_loader", "malicious",
        "Fileless / PowerShell loader: non-PE script artifact with "
        "encoded-command and download-cradle indicators picked up by "
        "string/IOC analysis (obfuscated strings + suspicious domain).",
        _fi("update.ps1", r"C:\Users\bob\AppData\Local\Temp\update.ps1",
            2_800, False, 5.9, "2h"),
        _pe(),
        _iocs(apis=[],
              domains=[_domain("raw-payload-host.duckdns.org",
                                 dga_score=0.7)],
              obfuscated=True),
        imports_count=0,
    ),

    ValidationCase(
        "mal_09_powershell_downloader_cradle", "powershell_loader",
        "malicious",
        "PowerShell download-cradle style dropper script: non-PE, "
        "obfuscated, outbound to a freshly-registered-looking domain.",
        _fi("install.ps1", r"C:\Users\bob\Downloads\install.ps1",
            1_900, False, 5.7, "2i"),
        _pe(),
        _iocs(apis=[],
              domains=[_domain("get-update-cdn19.xyz", dga_score=0.55)],
              obfuscated=True),
        imports_count=0,
    ),

    ValidationCase(
        "mal_10_banker_injection_dga", "banker", "malicious",
        "Banker trojan: browser/process injection APIs plus multiple "
        "DGA-scored C2 domains (webinject/MITB-style infrastructure).",
        _fi("adobeflash_update.exe",
            r"C:\Users\bob\AppData\Roaming\adobeflash_update.exe",
            260_000, True, 7.4, "2j"),
        _pe(),
        _iocs(apis=["VirtualAllocEx", "WriteProcessMemory",
                     "CreateRemoteThread", "SetWindowsHookExA"],
              domains=[_domain("bk9xzq.top", dga_score=0.75),
                        _domain("mt7vqe.top", dga_score=0.75),
                        _domain("pz2klw.top", dga_score=0.75)]),
        imports_count=20,
    ),

    ValidationCase(
        "mal_11_ransomware_mass_file_ops", "ransomware", "malicious",
        "Ransomware: high-volume file create/delete/move operations "
        "consistent with mass encryption + a ransom-note drop, plus a "
        "single YARA hit on a known ransomware string family.",
        _fi("decrypt_files.exe",
            r"C:\Users\bob\Downloads\decrypt_files.exe", 520_000, True,
            7.5, "2k"),
        _pe(),
        _iocs(apis=["CreateFileW", "DeleteFileW", "MoveFileExW",
                     "CreateFileW", "DeleteFileW", "MoveFileExW",
                     "RegSetValueExW"],
              yara=[{"rule_name": "RANSOM_GenericNoteDropper"}]),
        imports_count=18,
    ),

    ValidationCase(
        "mal_12_commodity_multi_signal", "commodity_malware", "malicious",
        "Commodity malware: moderate signals across several independent "
        "categories (dangerous APIs, elevated network, obfuscated "
        "strings, one YARA hit) — no single overwhelming signal, tests "
        "whether corroboration across categories still converges.",
        _fi("free_vpn_setup.exe",
            r"C:\Users\bob\Downloads\free_vpn_setup.exe", 780_000, True,
            7.2, "2l"),
        _pe(sections=[{"name": ".text", "entropy": 7.3,
                        "characteristics": ["EXEC", "WRITE", "READ"]}]),
        _iocs(apis=["RegSetValueExW", "CreateServiceW", "InternetOpenW",
                     "InternetConnectW", "OpenProcess"],
              domains=[_domain("free-vpn-cfg.info", dga_score=0.4)],
              yara=[{"rule_name": "MALW_GenericCommodityDropper"}],
              obfuscated=True),
        imports_count=22,
    ),

    ValidationCase(
        "mal_13_apt_multi_stage_convergence", "apt_style", "malicious",
        "Multi-stage compromise: injection + dangerous registry/service "
        "APIs + confirmed high-likelihood C2 contact — should trigger "
        "the INJECTION_CHAIN / high-confidence C2 hard rules.",
        _fi("winlogon_helper.exe",
            r"C:\Windows\Temp\winlogon_helper.exe", 300_000, True, 7.5,
            "2m"),
        _pe(),
        _iocs(apis=["VirtualAllocEx", "WriteProcessMemory",
                     "CreateRemoteThread", "NtUnmapViewOfSection",
                     "RegSetValueExW", "CreateServiceW"],
              domains=[_domain("c2-relay-primary.badinfra.ru",
                                 dga_score=0.85)] * 6),
        imports_count=15,
    ),

    ValidationCase(
        "mal_14_dropper_upx_embedded_pe", "dropper", "malicious",
        "Dropper carrier: a UPX-packed non-PE archive-like wrapper "
        "embedding a structurally valid PE payload plus low import "
        "count — combines the embedded-PE signal with a second, "
        "independent packing indicator.",
        _fi("photo_viewer_setup.scr",
            r"C:\Users\bob\Downloads\photo_viewer_setup.scr",
            410_000, False, 7.6, "2n",
            extra={"embedded_pe": {"found": True}}),
        _pe(),
        _iocs(apis=["CreateFileW"], obfuscated=True),
        imports_count=2,
    ),

    ValidationCase(
        "mal_15_lolbin_encoded_powershell_dropper", "lolbin_powershell",
        "malicious",
        "LOLBin/PowerShell-abuse dropper: a small VBScript/batch launcher "
        "invoking powershell.exe with a Base64-encoded command "
        "(classic '-enc' obfuscated download-and-execute pattern, MITRE "
        "ATT&CK T1059.001), no PE imports (non-PE launcher script).",
        _fi("invoice_launcher.vbs",
            r"C:\Users\bob\Downloads\invoice_launcher.vbs",
            3_400, False, 5.2, "2o"),
        _pe(),
        _iocs(
            apis=[],
            ps_commands=[
                "powershell.exe -nop -w hidden -enc "
                "SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQAIABOAGUAdAAuAFcAZQBiAEMA"
            ],
        ),
        imports_count=0,
    ),

    ValidationCase(
        "mal_16_reflective_dll_loader", "reflective_loader", "malicious",
        "Reflective DLL loader: manual-mapping API combination "
        "(VirtualAllocEx + WriteProcessMemory + NtUnmapViewOfSection + "
        "CreateRemoteThread — the classic reflective-injection chain), no "
        "network activity captured statically, small import table "
        "(consistent with manual import resolution to evade static "
        "import-table detection).",
        _fi("gfx_helper.dll", r"C:\Users\bob\AppData\Local\Temp\gfx_helper.dll",
            95_000, True, 7.2, "2p"),
        _pe(sections=[{"name": ".text", "entropy": 7.0,
                        "characteristics": ["EXEC", "WRITE", "READ"]}]),
        _iocs(apis=["VirtualAllocEx", "WriteProcessMemory",
                     "NtUnmapViewOfSection", "CreateRemoteThread",
                     "GetThreadContext", "SetThreadContext"]),
        imports_count=6,
    ),

    ValidationCase(
        "mal_17_shellcode_stager", "shellcode_loader", "malicious",
        "Shellcode stager: allocates executable memory and transfers "
        "control into it (VirtualAlloc-family + VirtualProtect + "
        "CreateThread pattern), tiny file, minimal imports, embedded "
        "high-entropy blob (the shellcode payload itself).",
        _fi("update_check.exe",
            r"C:\Users\bob\AppData\Local\Temp\update_check.exe",
            28_000, True, 7.5, "2q"),
        _pe(sections=[{"name": ".data", "entropy": 7.8,
                        "characteristics": ["WRITE", "READ"]}]),
        _iocs(apis=["VirtualAllocEx", "VirtualProtect", "WriteProcessMemory",
                     "GetThreadContext"]),
        imports_count=4,
    ),
]


# ══════════════════════════════════════════════════════════════════════════
# PART 3 — NAMED-VENDOR CLEAN INSTALLERS
# (large-scale accuracy validation, requested categories not yet covered:
#  Edge, Zoom, Office, Visual Studio, NVIDIA, Intel, Adobe, Docker Desktop,
#  VirtualBox)
# ══════════════════════════════════════════════════════════════════════════

NAMED_VENDOR_CASES: List[ValidationCase] = [

    ValidationCase(
        "vendor_01_edge_signed_installer", "signed_installer", "clean",
        "Microsoft Edge-style signed bootstrapper installer.",
        _fi("MicrosoftEdgeSetup.exe",
            r"C:\Users\bob\Downloads\MicrosoftEdgeSetup.exe",
            2_100_000, True, 6.2, "3a"),
        _pe(signature=_signed("microsoft corporation")),
        _iocs(apis=["InternetOpenW", "InternetConnectW", "CreateFileW"],
              domains=[_domain("msedge.api.cdp.microsoft.com", whitelisted=True)]),
        imports_count=75,
    ),

    ValidationCase(
        "vendor_02_zoom_unsigned_installer", "unsigned_installer", "clean",
        "Zoom-style unsigned bootstrapper installer (Zoom's real-world "
        "installer is frequently unsigned/updated ahead of signature "
        "refresh, and downloads the full client at install time).",
        _fi("ZoomInstallerFull.exe",
            r"C:\Users\bob\Downloads\ZoomInstallerFull.exe",
            28_000_000, True, 6.8, "3b"),
        _pe(overlay={"present": True, "size": 5_000_000, "entropy": 7.3}),
        _iocs(apis=["InternetOpenW", "InternetConnectW", "CreateFileW",
                     "RegSetValueExW"],
              domains=[_domain("zoom.us", whitelisted=True)]),
        imports_count=95,
    ),

    ValidationCase(
        "vendor_03_office_click_to_run_bootstrapper", "signed_bootstrapper",
        "clean",
        "Microsoft 365/Office Click-to-Run bootstrapper: signed, "
        "moderate size, downloads the full suite at install time "
        "(legitimate elevated network + file-write activity).",
        _fi("OfficeSetup.exe", r"C:\Users\bob\Downloads\OfficeSetup.exe",
            9_000_000, True, 6.4, "3c"),
        _pe(signature=_signed("microsoft corporation")),
        _iocs(apis=["InternetOpenW", "InternetConnectW", "CreateFileW",
                     "RegSetValueExW", "CreateProcessW"],
              domains=[_domain("officecdn.microsoft.com", whitelisted=True)]),
        imports_count=110,
    ),

    ValidationCase(
        "vendor_04_visual_studio_bootstrapper", "signed_bootstrapper",
        "clean",
        "Visual Studio Installer bootstrapper: signed, elevated "
        "privilege + service-management APIs (legitimate for a "
        "component/workload installer).",
        _fi("vs_community.exe", r"C:\Users\bob\Downloads\vs_community.exe",
            4_200_000, True, 6.1, "3d"),
        _pe(signature=_signed("microsoft corporation")),
        _iocs(apis=["CreateServiceW", "OpenServiceW", "AdjustTokenPrivileges",
                     "InternetOpenW", "CreateFileW"],
              domains=[_domain("aka.ms", whitelisted=True)]),
        imports_count=100,
    ),

    ValidationCase(
        "vendor_05_nvidia_driver_installer", "unsigned_installer", "clean",
        "NVIDIA GeForce driver installer: unsigned bootstrapper stub "
        "(the driver files themselves are separately signed/catalog-"
        "verified; the top-level setup.exe often is not), very large, "
        "high entropy from bundled compressed driver packages, service "
        "installation APIs (legitimate for a device driver).",
        _fi("NVIDIA_setup.exe", r"C:\Users\bob\Downloads\NVIDIA_setup.exe",
            650_000_000, True, 7.4, "3e"),
        _pe(overlay={"present": True, "size": 600_000_000, "entropy": 7.6}),
        _iocs(apis=["CreateServiceW", "OpenServiceW", "CreateFileW",
                     "RegSetValueExW"]),
        imports_count=140,
    ),

    ValidationCase(
        "vendor_06_intel_driver_installer", "signed_installer", "clean",
        "Intel driver/utility installer: signed, service-management "
        "APIs, moderate entropy.",
        _fi("Intel_DSA_Installer.exe",
            r"C:\Users\bob\Downloads\Intel_DSA_Installer.exe",
            12_000_000, True, 6.3, "3f"),
        _pe(signature=_signed("intel corporation")),
        _iocs(apis=["CreateServiceW", "CreateFileW", "RegSetValueExW"]),
        imports_count=90,
    ),

    ValidationCase(
        "vendor_07_adobe_creative_cloud_installer", "unsigned_installer",
        "clean",
        "Adobe Creative Cloud bootstrapper: unsigned first-stage "
        "downloader-installer (downloads the full CC suite at install "
        "time — legitimately looks similar in shape to a downloader, "
        "the hardest kind of clean case for this category), elevated "
        "network activity, moderate entropy.",
        _fi("Creative_Cloud_Set-Up.exe",
            r"C:\Users\bob\Downloads\Creative_Cloud_Set-Up.exe",
            2_000_000, True, 6.5, "3g"),
        _pe(),
        _iocs(apis=["InternetOpenW", "InternetConnectW", "CreateFileW",
                     "RegSetValueExW"],
              domains=[_domain("ccmdl.adobe.com", whitelisted=True)]),
        imports_count=60,
    ),

    ValidationCase(
        "vendor_08_docker_desktop_installer", "unsigned_installer", "clean",
        "Docker Desktop installer: unsigned, very large (bundles a Linux "
        "VM image), high entropy, service + privilege APIs (legitimate "
        "for a hypervisor-based tool).",
        _fi("Docker Desktop Installer.exe",
            r"C:\Users\bob\Downloads\Docker Desktop Installer.exe",
            550_000_000, True, 7.5, "3h"),
        _pe(overlay={"present": True, "size": 500_000_000, "entropy": 7.7}),
        _iocs(apis=["CreateServiceW", "OpenServiceW", "AdjustTokenPrivileges",
                     "CreateFileW"]),
        imports_count=150,
    ),

    ValidationCase(
        "vendor_09_virtualbox_installer", "unsigned_installer", "clean",
        "VirtualBox installer: unsigned, driver/service installation "
        "APIs, moderate-high entropy from bundled components.",
        _fi("VirtualBox-7.0.20-Win.exe",
            r"C:\Users\bob\Downloads\VirtualBox-7.0.20-Win.exe",
            110_000_000, True, 7.3, "3i"),
        _pe(overlay={"present": True, "size": 95_000_000, "entropy": 7.6}),
        _iocs(apis=["CreateServiceW", "OpenServiceW", "CreateFileW",
                     "RegSetValueExW"]),
        imports_count=120,
    ),
]


# ══════════════════════════════════════════════════════════════════════════
# PART 4 — NAMED MALWARE FAMILIES
# Modeled from each family's well-documented, publicly-reported static/
# behavioral characteristics (vendor threat-intel writeups, MITRE ATT&CK) —
# NOT from executed samples or reproduced code. No functional payload,
# exploit, or evasion logic is included; only the well-known high-level
# API/network/persistence *shape* each family is publicly known for.
# ══════════════════════════════════════════════════════════════════════════

NAMED_MALWARE_FAMILY_CASES: List[ValidationCase] = [

    ValidationCase(
        "family_01_redline_stealer", "stealer", "malicious",
        "RedLine Stealer: .NET credential/browser-data stealer. "
        "Publicly documented TTPs: DPAPI browser-credential decryption "
        "(CryptUnprotectData), HTTP exfil to a stealer panel, unsigned, "
        "moderate size.",
        _fi("Recovery_Tool.exe", r"C:\Users\bob\Downloads\Recovery_Tool.exe",
            420_000, True, 7.1, "4a"),
        _pe(),
        _iocs(apis=["CryptUnprotectData", "RegOpenKeyExW", "CreateFileW",
                     "InternetOpenW", "InternetConnectW", "HttpSendRequestA"],
              domains=[_domain("185-x-panel-relay.top", dga_score=0.55)],
              obfuscated=True),
        imports_count=30,
    ),

    ValidationCase(
        "family_02_lumma_stealer", "stealer", "malicious",
        "Lumma Stealer (LummaC2): credential/crypto-wallet stealer. "
        "Publicly documented TTPs: DPAPI browser-credential decryption, "
        "HTTP POST exfil, often distributed as a cracked-software lure "
        "(high entropy, unsigned).",
        _fi("KMSPico_Activator.exe",
            r"C:\Users\bob\Downloads\KMSPico_Activator.exe",
            380_000, True, 7.6, "4b"),
        _pe(),
        _iocs(apis=["CryptUnprotectData", "InternetOpenW", "InternetConnectW",
                     "HttpSendRequestA", "RegOpenKeyExW"],
              domains=[_domain("lumma-c2-relay9.icu", dga_score=0.6)],
              obfuscated=True),
        imports_count=22,
    ),

    ValidationCase(
        "family_03_asyncrat", "rat", "malicious",
        "AsyncRAT: .NET remote-access trojan. Publicly documented TTPs: "
        "registry Run-key persistence, process-injection capability, "
        "encrypted C2 channel (appears as repeated connections to a "
        "single non-whitelisted host), keylogging-adjacent registry/API "
        "usage.",
        _fi("Client.exe", r"C:\Users\bob\AppData\Roaming\Client.exe",
            260_000, True, 7.0, "4c"),
        _pe(),
        _iocs(apis=["RegSetValueExW", "VirtualAllocEx", "WriteProcessMemory",
                     "CreateRemoteThread"],
              domains=[_domain("asyncrat-c2-node3.duckdns.org",
                                 dga_score=0.7)] * 8),
        imports_count=28,
    ),

    ValidationCase(
        "family_04_agenttesla", "stealer", "malicious",
        "AgentTesla: .NET keylogger/credential-stealer. Publicly "
        "documented TTPs: DPAPI browser-credential decryption, SMTP/FTP-"
        "style exfil (modeled here as outbound elevated network to a "
        "non-whitelisted host plus DPAPI use), often injected into a "
        "legitimate .NET host process.",
        _fi("Quotation_Request.exe",
            r"C:\Users\bob\Downloads\Quotation_Request.exe",
            330_000, True, 6.9, "4d"),
        _pe(),
        _iocs(apis=["CryptUnprotectData", "RegOpenKeyExW",
                     "VirtualAllocEx", "WriteProcessMemory",
                     "InternetOpenW", "InternetConnectW"],
              domains=[_domain("mail.agenttesla-exfil-relay.info",
                                 dga_score=0.5)],
              obfuscated=True),
        imports_count=25,
    ),

    ValidationCase(
        "family_05_remcos_rat", "rat", "malicious",
        "Remcos RAT: commercial-turned-malicious RAT. Publicly "
        "documented TTPs: registry Run-key persistence, keylogging, "
        "screen-capture-adjacent API usage, custom TCP C2 beaconing.",
        _fi("invoice_scan.exe", r"C:\Users\bob\Downloads\invoice_scan.exe",
            700_000, True, 6.8, "4e"),
        _pe(),
        _iocs(apis=["RegSetValueExW", "SetWindowsHookExA",
                     "InternetOpenW", "InternetConnectW"],
              domains=[_domain("remcos-panel-relay2.duckdns.org",
                                 dga_score=0.65)] * 6),
        imports_count=20,
    ),

    ValidationCase(
        "family_06_azorult", "stealer", "malicious",
        "Azorult: credential/crypto-wallet stealer. Publicly documented "
        "TTPs: DPAPI browser-credential decryption, HTTP POST exfil to "
        "a PHP-panel-style endpoint, unsigned, moderate entropy.",
        _fi("setup_free.exe", r"C:\Users\bob\Downloads\setup_free.exe",
            290_000, True, 7.0, "4f"),
        _pe(),
        _iocs(apis=["CryptUnprotectData", "InternetOpenW",
                     "InternetConnectW", "HttpSendRequestA"],
              domains=[_domain("azorult-drop-panel4.top", dga_score=0.5)],
              obfuscated=True),
        imports_count=18,
    ),

    ValidationCase(
        "family_07_lokibot", "stealer", "malicious",
        "LokiBot: credential/FTP/email stealer. Publicly documented "
        "TTPs: DPAPI browser-credential decryption, HTTP POST exfil, "
        "commonly distributed via malspam attachments (modeled here as "
        "a standalone unsigned executable).",
        _fi("PO_58231.exe", r"C:\Users\bob\Downloads\PO_58231.exe",
            310_000, True, 7.2, "4g"),
        _pe(),
        _iocs(apis=["CryptUnprotectData", "InternetOpenW",
                     "InternetConnectW", "HttpSendRequestA",
                     "RegOpenKeyExW"],
              domains=[_domain("lokipanel-relay7.info", dga_score=0.55)],
              obfuscated=True),
        imports_count=24,
    ),

    ValidationCase(
        "family_08_qakbot", "banker", "malicious",
        "Qakbot (QBot): banking trojan / initial-access loader. Publicly "
        "documented TTPs: process injection into legitimate processes, "
        "lateral-movement capability (network share enumeration/"
        "connection APIs), registry persistence, C2 beaconing to "
        "multiple hosts.",
        _fi("calc_update.dll", r"C:\Users\bob\AppData\Local\calc_update.dll",
            480_000, True, 7.2, "4h"),
        _pe(),
        _iocs(apis=["VirtualAllocEx", "WriteProcessMemory",
                     "NtUnmapViewOfSection", "CreateRemoteThread",
                     "WNetAddConnection2W", "NetShareAdd",
                     "RegSetValueExW"],
              domains=[_domain("qbot-c2-relay-a.badinfra.net",
                                 dga_score=0.6),
                        _domain("qbot-c2-relay-b.badinfra.net",
                                 dga_score=0.6)]),
        imports_count=32,
    ),

    ValidationCase(
        "family_09_emotet_loader", "downloader", "malicious",
        "Emotet: modular malware loader (historically macro-delivered; "
        "this models the loader-stage binary itself). Publicly "
        "documented TTPs: process injection, registry persistence, "
        "downloads additional modules from a rotating C2 infrastructure.",
        _fi("wds_service.exe", r"C:\ProgramData\wds_service.exe",
            240_000, True, 7.0, "4i"),
        _pe(),
        _iocs(apis=["VirtualAllocEx", "WriteProcessMemory", "OpenProcess",
                     "RegSetValueExW", "InternetOpenW", "InternetConnectW"],
              domains=[_domain("emotet-epoch-relay5.top", dga_score=0.65),
                        _domain("emotet-epoch-relay5.top", dga_score=0.65),
                        _domain("emotet-epoch-relay5.top", dga_score=0.65)]),
        imports_count=27,
    ),

    ValidationCase(
        "family_10_njrat", "rat", "malicious",
        "NjRAT (Bladabindi): remote-access trojan. Publicly documented "
        "TTPs: registry Run-key persistence, process injection into "
        "legitimate host processes, dynamic-DNS C2 (modeled here as a "
        "DGA-scored dynamic-DNS-style domain).",
        _fi("server.exe", r"C:\Users\bob\AppData\Roaming\server.exe",
            210_000, True, 6.9, "4j"),
        _pe(),
        _iocs(apis=["RegSetValueExW", "VirtualAllocEx", "WriteProcessMemory",
                     "OpenProcess"],
              domains=[_domain("njrat-victim1.no-ip.biz", dga_score=0.6)] * 5),
        imports_count=19,
    ),

    ValidationCase(
        "family_11_darkgate_loader", "loader", "malicious",
        "DarkGate: loader/RAT hybrid known for AutoIt-scripted delivery "
        "and UAC-bypass techniques. Publicly documented TTPs: process "
        "injection, registry persistence, C2 communication, high "
        "entropy from packed/obfuscated components.",
        _fi("AutoItSetup_Update.exe",
            r"C:\Users\bob\AppData\Local\Temp\AutoItSetup_Update.exe",
            560_000, True, 7.4, "4k"),
        _pe(sections=[{"name": ".text", "entropy": 7.3,
                        "characteristics": ["EXEC", "WRITE", "READ"]}]),
        _iocs(apis=["VirtualAllocEx", "WriteProcessMemory",
                     "AdjustTokenPrivileges", "RegSetValueExW",
                     "InternetOpenW", "InternetConnectW"],
              domains=[_domain("darkgate-c2-relay3.icu", dga_score=0.6)],
              obfuscated=True),
        imports_count=21,
    ),

    ValidationCase(
        "family_12_signed_supply_chain_compromise", "supply_chain_compromise",
        "malicious",
        "Supply-chain-compromise / stolen-certificate scenario: a "
        "genuinely signed-by-a-trusted-publisher binary that ALSO carries "
        "a confirmed YARA match and a process-injection chain. Models the "
        "well-documented real-world attack pattern (stolen/leaked code-"
        "signing certificates, compromised build pipelines) where a valid "
        "signature must never be allowed to launder independently-"
        "confirmed evidence of compromise.",
        _fi("update_helper.exe", r"C:\Program Files\Vendor\update_helper.exe",
            1_200_000, True, 6.8, "4l"),
        _pe(signature=_signed("microsoft corporation")),
        _iocs(apis=["VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread"],
              yara=[{"rule_name": "APT_GenericImplant"}]),
        imports_count=40,
    ),
]


ALL_CASES: List[ValidationCase] = (
    CLEAN_CASES + MALWARE_CASES + NAMED_VENDOR_CASES + NAMED_MALWARE_FAMILY_CASES
)


# ── Dataset realism fix ──────────────────────────────────────────────────
# In the REAL pipeline (pipeline.py), `imports_count` and `iocs["apis"]`
# are DERIVED FROM THE SAME LIST (`apis = pe_data.get("imports", [])`;
# `import_count = len(apis)`). A case whose `imports_count` is larger than
# `len(iocs["apis"])` cannot occur in production and would spuriously
# trigger the LOW_IMPORT_COUNT heuristic for reasons that have nothing to
# do with the engine's real behaviour. Pad every case's api list with
# generic SAFE-tier filler imports (kernel32/user32/msvcrt housekeeping
# calls with no risk-tier classification) up to its declared
# `imports_count`, exactly as a real PE's full import table would look:
# mostly safe imports, plus the few notable ones already listed above.
_SAFE_FILLER_APIS: List[str] = [
    "GetModuleHandleW", "ExitProcess",
    "GetLastError", "SetLastError", "CloseHandle", "GetCurrentProcess",
    "GetCurrentThreadId", "Sleep", "GetSystemTimeAsFileTime",
    "QueryPerformanceCounter", "HeapAlloc", "HeapFree", "GetVersionExW",
    "lstrlenA", "lstrcpyA", "wsprintfA", "MultiByteToWideChar",
    "WideCharToMultiByte", "GetCommandLineW", "GetEnvironmentVariableW",
    "GetModuleFileNameW", "FindResourceW", "LoadResource", "LockResource",
    "SizeofResource", "GetStartupInfoW", "InitializeCriticalSection",
    "EnterCriticalSection", "LeaveCriticalSection", "TlsAlloc", "TlsGetValue",
    "GetStdHandle", "WriteFile", "ReadFile", "GetTickCount", "CreateThread",
]


def _pad_apis_to_imports_count(case: ValidationCase) -> None:
    apis = list(case.iocs.get("apis") or [])
    target = case.imports_count
    if target and len(apis) < target:
        i = 0
        while len(apis) < target:
            apis.append(_SAFE_FILLER_APIS[i % len(_SAFE_FILLER_APIS)])
            i += 1
        case.iocs["apis"] = apis
    elif target and len(apis) > target:
        # Shouldn't happen given how cases are authored, but keep the
        # invariant honest either way.
        object.__setattr__(case, "imports_count", len(apis))


for _c in ALL_CASES:
    _pad_apis_to_imports_count(_c)


def by_category() -> Dict[str, List[ValidationCase]]:
    out: Dict[str, List[ValidationCase]] = {}
    for c in ALL_CASES:
        out.setdefault(c.category, []).append(c)
    return out
