# RAVEN — Engineering Changelog: Phase 2 Detection Engine Improvement

**Date:** 2026-07-02
**Phase:** 2 — Detection Engine Improvement
**Audience:** Senior engineers, detection engineers, security architects.

---

## Scope

Phase 2 is exclusively concerned with improving the quality, accuracy, and
breadth of the malware analysis engine.  No API contracts were changed.  No
frontend code was touched.  Every change is justified by a concrete detection
or maintainability benefit over the Phase 1 baseline.

---

## Design Principle

Before touching any module, each was reviewed with the question:

> "If I were building a commercial malware analysis engine today, would I
> implement this logic the same way?"

Modules that answered **yes** were left unchanged.  Modules that answered **no**
were redesigned.

The following modules were reviewed and found production-quality as-is:
- `yara_scanner.py` — singleton cache, yara-python 4.x API, full error isolation
- `ioc_extractor.py` — v10.0 already comprehensive across 15+ IOC types
- `threat_scorer.py` — v9.0 Bayesian scoring with calibrated confidence ceilings
- `trust_manager.py` — v7.1 tiered trust with VT circuit breaker
- `data_cleaning.py` — fixed in Phase 1; passthrough contract correct

---

## 1. pe_parser.py — v4.0

### Additions

**Overlay detection** (`_get_overlay()`)

Data appended beyond the last mapped PE section is the "overlay."  Legitimate
self-extracting archives have structured overlays with recognizable signatures.
Malware packers and droppers frequently append encrypted/compressed payloads
here.  High-entropy overlays (entropy > 7.2) are strongly suspicious.

New field: `overlay` dict with `present`, `size`, `entropy`, `high_entropy`,
`offset`.

**TLS callbacks** (`_get_tls()`)

Thread Local Storage callbacks execute *before* the PE entry point.  This is
a well-known technique used by malware for early anti-debugging, early payload
decryption, and VM detection bypass.  Legitimate code uses TLS for data
initialization but TLS *callbacks* are rare outside of protectors and malware.

New field: `tls` dict with `present`, `callback_count`, `callbacks`.
Also wired to MITRE ATT&CK T1055.005 in the MITRE mapping engine.

**Export table** (`_get_exports()`)

Essential for DLL analysis.  Forwarded exports (where the export function body
is a string redirecting to another DLL) are extracted separately — malware
occasionally uses export forwarding for API redirection.

New field: `exports` dict with `count`, `dll_name`, `exports[]`, `forwarded[]`.

**Rich Header** (`_get_rich_header()`)

The Rich header encodes the compiler toolchain (VS version, linker, per-tool
object counts).  Used for:
- Attribution: linking samples to a developer or campaign
- Detecting known shellcode builders (Cobalt Strike, Metasploit loaders have
  characteristic Rich header profiles)
- Detecting Rich header nulling/forgery (common evasion technique)

New field: `rich_header` dict with `present`, `checksum_valid`, `md5`,
`entries[]`.

**Version Information** (`_get_version_info()`)

StringFileInfo fields (FileDescription, ProductName, CompanyName, etc.)
are now extracted directly by the PE parser and exposed in the report.
These are used by TrustManager for publisher validation and by analysts
for detecting version-info spoofing (a common malware masquerading technique).

New field: `version_info` dict.

**Debug directory / PDB path** (`_get_debug_info()`)

The PDB path embedded in the debug directory leaks the developer's local build
environment path.  Useful for attribution.  PDB filenames containing keywords
like "loader", "inject", "shellcode" are flagged.

New field: `debug_info` dict with `pdb_path`, `pdb_filename`, `debug_guid`,
`debug_age`, `suspicious_pdb`.

**Import hash** (`_get_imphash()`)

Standard MD5-based fingerprint of normalized import list (DLL extension
stripped, lowercased, sorted by appearance order).  Used by VirusTotal,
MalwareBazaar, and most threat intelligence platforms for family clustering.

New field: `imphash` (str | None).

### Enhanced section analysis

- `is_wx`: Marks sections that are both writable and executable.  Normal
  compilers never produce WX sections; packers and injectors do.
- `is_packer_name`: Detects known packer section names (UPX0/1/2, .vmp0,
  .themida, .mpress1, aspack, etc.).
- `virt_raw_ratio`: Ratio of VirtualSize to SizeOfRawData.  Ratio > 10 means
  most data is allocated at runtime (unpacked from elsewhere) — classic packer
  behavior.
- `large_virtual`: True when `virt_raw_ratio > 10`.
- `executable`, `writable`, `readable`: Individual characteristic flags for
  cleaner downstream logic.

### Deprecation fix

`datetime.utcfromtimestamp()` replaced with `datetime.fromtimestamp(ts,
tz=datetime.timezone.utc)` to eliminate `DeprecationWarning` on Python 3.12+.

---

## 2. file_analyzer.py — v4.0

### Extended magic byte coverage

The `_MAGIC_MAP` was expanded from 12 to 32 entries covering:
- Additional archive formats (ZST, LZ4, XZ, BZ2)
- RAR v5.0 (different signature from v1.5)
- PNG, JPEG, TIFF, BMP, GIF (steganography carriers)
- SQLite database
- Java Class / Mach-O Universal Binary
- Microsoft Cabinet (CAB)
- MSI / OLE2 (already present)
- ZIP empty and spanned variants

Engineering justification: The 12-format map missed common malware delivery
containers (CAB, RAR v5, Zstandard-compressed payloads).  Expanding coverage
means the `file_type` field is useful rather than frequently returning "Unknown."

### Installer type detection (`_detect_installer_type()`)

Scans the first 64KB for NSIS, InnoSetup, InstallShield, WiX, and 7-Zip SFX
signatures.  This is important for calibrating false-positive risk: NSIS
installers legitimately have overlays and high section entropy.  Knowing the
installer type lets the analyst (and future scoring logic) adjust confidence.

New field: `installer_type` (str | None).

### Embedded PE detection (`_detect_embedded_pe()`)

Scans the first 2MB of non-PE files for MZ + PE signature sequences.  This
detects:
- Droppers embedded in documents (PDF, DOCX, RTF malware)
- Polyglot files (valid in two formats simultaneously)
- Malware appended to legitimate script files

Only runs on non-PE files (PE files begin with MZ themselves).  Returns
`found`, `count`, and up to 10 `offsets`.

New field: `embedded_pe` dict.

---

## 3. string_extractor.py — v4.0

### Base64 candidate detection (`extract_base64_candidates()`)

Identifies high-confidence Base64-encoded strings from the extracted string
list and attempts decoding.  Classifies decoded content as:

- `pe_header` — decoded bytes start with MZ (embedded executable)
- `ps_script` — decoded text matches PowerShell patterns
- `url` — decoded text contains http:// or https://
- `text` — printable UTF-8 text
- `binary` — raw binary (shellcode, compressed payload)

This is one of the highest-value analysis steps for detecting staged malware:
PowerShell loaders, Cobalt Strike stagers, and many script-based droppers
encode their payloads in Base64 within the binary strings.

The implementation uses strict filters to avoid false positives:
- Minimum length 40 characters (configurable)
- Must match strict Base64 alphabet (no embedded spaces/punctuation)
- At least 40% alphabetic characters (eliminates pure hex strings)
- Successful decode must be ≥ 8 bytes

Integration: results are surfaced in `string_analysis.base64_candidates` and
`string_analysis.has_embedded_pe` in the pipeline output.

---

## 4. output_formatter.py — v4.0 (appended module)

### MITRE ATT&CK mapping (`extract_mitre_techniques()`)

Maps YARA matches, behavioral flags, and PE-level indicators to MITRE ATT&CK
technique IDs.

**Algorithm:**

1. For each YARA match, build a searchable string: `rule_name + tags + description`.
2. Match against a 57-entry keyword-to-technique map covering all major
   malware tactic categories.
3. Also map known behavioral flags (from ThreatScorer/TrustManager output)
   to ATT&CK techniques.
4. Map PE-level indicators (TLS callbacks, WX sections, high-entropy overlay,
   suspicious PDB path) to techniques.
5. Deduplicate by technique ID.
6. Return structured output with tactic summary.

**Coverage includes:**
- Process injection (T1055, T1055.003, T1055.004, T1055.005, T1055.012)
- Defense evasion (T1027, T1027.002, T1036, T1070.006, T1497, T1622)
- Persistence (T1047, T1053, T1543.003, T1547, T1547.001)
- Credential access (T1003, T1003.001, T1056.001)
- Collection (T1005, T1056.004, T1113, T1115)
- C2 (T1071, T1071.004, T1568.002)
- Execution (T1059, T1059.001, T1203)
- Exfiltration/Impact (T1041, T1485, T1486)

**Engineering justification:** MITRE ATT&CK mapping is a requirement for any
enterprise-grade analysis platform.  SOC analysts and DFIR teams use ATT&CK
IDs to cross-reference findings with their detection frameworks, threat models,
and IR playbooks.  The keyword-based approach is accurate for the current YARA
ruleset (which lacks explicit ATT&CK metadata) and degrades gracefully to
an empty result when no keywords match (no false positives).

---

## 5. pipeline.py — v4.0

### Threat scorer caching

`build_default_scorer()` was previously called on every pipeline invocation.
This constructs a new `ThreatScorer` instance, which loads weight databases
and constructs the classification engine.  Under load (multiple concurrent
analyses) this was repeated work.

Changed to: `_THREAT_SCORER = build_default_scorer()` at module import time.
All pipeline instances share the pre-built scorer.  Thread-safe because
`ThreatScorer.score()` is stateless per-call.

### MITRE mapping integration

After trust adjustment, `extract_mitre_techniques()` is called with the final
YARA matches, trust-adjusted flags, and PE analysis.  Results are stored in
`result["mitre_attack"]`.

### Base64 candidate surfacing

`string_analysis` now includes `base64_candidates` and `has_embedded_pe` from
the new `StringExtractor.extract_base64_candidates()` method.

### Typing

Added `from typing import Dict, List` for annotation completeness.

---

## Test Suite

**Before Phase 2:** 149 tests, 0 warnings.
**After Phase 2:** 196 tests, 0 warnings.

New test file: `tests/test_phase2_detection.py` (47 tests)

Coverage:
- PE parser: overlay dict structure, TLS absent in minimal PE, export table
  structure, Rich Header dict, version info absent in minimal PE, debug info
  structure, imphash field, WX section detection, packer section name
  detection, v3.1 backward compatibility (all 12 test functions)
- File analyzer: installer_type present, embedded_pe present, embedded PE
  detection in carrier file, PE files not self-reporting, ZIP/ELF magic
  extended coverage, v3.1 keys unchanged
- String extractor: Base64 list return, short string exclusion, MZ header
  detection, URL content detection, PowerShell detection, cap enforcement,
  non-Base64 exclusion, required keys
- MITRE ATT&CK: empty inputs, YARA inject → T1055, TLS → T1055.005, WX →
  T1027.002, high-entropy overlay → T1027, deduplication, tactic summary,
  technique field structure
- Pipeline integration: mitre_attack key present, required structure,
  technique count type, techniques list type

---

## Runtime Validation

Executed 2026-07-02 against live engine:

```
YARA cache: 425 rules loaded, 0 failed

/health   → 200 OK  {"status": "ok"}
/status   → 200 OK  yara.loaded_rules = 425
/analyze  → 200 OK  score=83, verdict=Dangerous, class=MALICIOUS
             mitre_attack: 1 technique, tactic: Execution
             string_analysis keys: base64_candidates, has_embedded_pe,
                                   likely_obfuscated, obfuscated_ratio,
                                   total, truncated

Test suite → 196 passed in 9.75s, 0 warnings
```

---

## What Was Not Changed (and Why)

| Module           | Decision       | Reason |
|---|---|---|
| yara_scanner.py  | No change      | Singleton cache, full yara-python 4.x compliance, correct error paths |
| ioc_extractor.py | No change      | v10.0 comprehensive across 15+ IOC types, good regex precision |
| threat_scorer.py | No change      | v9.0 Bayesian with calibrated confidence; no genuine improvement available without training data |
| trust_manager.py | No change      | v7.1 tiered trust with VT circuit breaker; complete |
| output_formatter.py | Additive only | MITRE mapping appended as standalone function; existing `format()` output unchanged |
| api_server.py    | No change      | Production-quality; no gaps found |
| hash_calculator.py | No change    | Streaming SHA256/MD5/SHA1; correct |
| logger.py        | No change      | Structured logging; correct |
| config.py        | No change      | Environment-variable driven frozen config; correct |
| wsgi.py          | No change      | Waitress deployment; correct |
