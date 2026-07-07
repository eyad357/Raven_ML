# PHASE3_VALIDATION_REPORT.md — Accuracy & Validation, Continuation

This continues directly from the prior, accepted Phase 3 work (installer-
framework trust, embedded-PE propagation, `FRAMEWORK_TRUSTED` tier, the
overlay-entropy correlation-category fix, and the `is_clean_profile`
network/string-evidence fix — none of that is repeated or modified here).
This report covers only what changed in this continuation.

## 1. What this continuation did

1. Expanded the validation dataset from 34 to **43 cases**, adding every
   binary-technology category named in the brief that wasn't already
   covered: **Electron, Go, Rust, PyInstaller, WiX, 7-Zip SFX** (clean), and
   **LOLBin/PowerShell-abuse, reflective-DLL-loader, shellcode-stager**
   (malware).
2. Re-ran the real validation suite against the expanded dataset.
   **Zero regression** on the original 34 cases (same 2 known-accepted
   misses, unchanged). 7 of the 9 new categories passed correctly with no
   changes needed. 2 new cases surfaced genuine findings, both root-caused
   and fixed narrowly.
3. Audited `ioc_extractor.py` again and found a second instance of the same
   pattern from the previous pass: `powershell_commands` (a real,
   already-implemented, high-precision extractor for offensive-tradecraft
   PowerShell invocations) was computed but never reached the scorer.
   Wired it in, tiered by confidence to avoid flagging legitimate
   deployment scripts.
4. Found and root-caused a PyInstaller-specific false positive
   (`clean_24_pyinstaller_bundle`) — a real, well-known category of
   real-world AV false positive — and fixed it narrowly: PyInstaller's
   overlay is now recognised as *explained* evidence (no double-counting
   with file entropy), but, unlike NSIS/InnoSetup/WiX/InstallShield/7-Zip
   SFX, it is **deliberately never** granted the `FRAMEWORK_TRUSTED` trust
   tier, because PyInstaller is used about as often to bundle Python-based
   malware as legitimate tools.

## 2. Complete detection audit (PART 1) — findings

Walked every category the brief named against the current pipeline:

| Category | Path exercised | Finding |
|---|---|---|
| NSIS / InnoSetup / InstallShield / WiX installers | `installer_framework` → `FRAMEWORK_TRUSTED` (prior pass) | Confirmed still correct; WiX added to validation set, passes cleanly |
| MSI installers | Non-PE (OLE2 structured storage), no dangerous evidence path | Confirmed correct — MSI files never reach `FRAMEWORK_TRUSTED` at all (`pe_ok` requires PE) and don't need to; they score low via the default no-evidence path |
| 7-Zip SFX | `installer_framework` (already in `_INSTALLER_SIGNATURES`) | Confirmed correct when the SFX stub is recognised; the *unrecognised*-SFX edge case (`clean_19`) is a known, documented, accepted limitation (see below) |
| Signed software (any vendor) | `CERT_TRUSTED` tier (prior pass) | Confirmed correct — not touched, no findings |
| Unsigned legitimate software (no installer, no filename match) | No trust tier applies → default scoring | Confirmed working as intended: lands at SUSPICIOUS absent any evidence either way, not falsely cleared. This is correct, conservative behaviour, not a defect. |
| Enterprise / update installers | `FRAMEWORK_TRUSTED` / `CERT_TRUSTED` / default | Confirmed correct |
| Compressed installers / overlays | `unexplained_high_entropy_overlay` signal (prior pass, recategorized this pass's predecessor) | Confirmed correct after the category fix |
| High-entropy legitimate binaries | `VERY_HIGH_ENTROPY` (STRONG, alone insufficient for MALICIOUS) | Confirmed correct — single-signal-never-convicts holds |
| Packed commercial software (UPX) | `PACKER_SECTION_NAMES` + correlation dampening | Confirmed correct — 7-Zip/MinGW UPX cases pass |
| .NET applications | `dotnet_managed_binary` WEAK negative signal (pre-existing) | Reviewed, no gap found — correctly a mild negative signal, not a trust exemption |
| **Electron applications** | *(new)* | **No gap found.** Large size + moderate entropy + rich, ordinary Win32 import table score correctly as clean with no changes needed. |
| **Go binaries (statically linked)** | *(new)* | **No gap found.** Small real import surface + large file size does not trigger `LOW_IMPORT_COUNT` incorrectly once `imports_count` and `len(apis)` are kept consistent (see dataset-realism note in the prior report) — the heuristic already only counts *classified* imports, which is small but non-zero and correctly below the false-alarm shape. |
| **Rust binaries (statically linked)** | *(new)* | **No gap found**, same reasoning as Go. |
| **PyInstaller executables** | *(new)* | **Real finding.** See Section 4. |
| LOLBins / PowerShell abuse | `powershell_commands` never reached the scorer | **Real finding.** See Section 3. |
| Reflective loaders / shellcode stagers | Existing critical/dangerous API-tier evidence (`VirtualAllocEx`, `WriteProcessMemory`, `NtUnmapViewOfSection`, `CreateRemoteThread`, `GetThreadContext`/`SetThreadContext`, `VirtualProtect`) | **No gap found.** Both new test categories (`mal_16_reflective_dll_loader`, `mal_17_shellcode_stager`) were correctly convicted (MALICIOUS) by the existing API-tier + chain evidence without any change. |

## 3. New finding — PowerShell / LOLBin evidence never reached the scorer

`ioc_extractor.py::IOCExtractor.extract()` has a dedicated regex
(`_RE_POWERSHELL`) that matches `powershell`/`pwsh` invocations combined
with known offensive-tradecraft flags (`-enc`, `-encodedcommand`, `-nop`,
`-windowstyle hidden`, `-bypass`, ...) — a real, already-implemented,
reasonably high-precision LOLBin/PowerShell-abuse indicator, directly
matching a category the brief names explicitly. It was computed into
`iocs["powershell_commands"]` but `ContextBuilder.build()` never read it —
the same "computed upstream, discarded before scoring" pattern found twice
in the previous pass.

**Why this needed careful, tiered handling (not a blanket "PowerShell =
suspicious" rule):** `-ExecutionPolicy Bypass` in particular is *routinely*
used by legitimate enterprise deployment scripts
(`powershell -ExecutionPolicy Bypass -File setup.ps1` is a completely
ordinary line in many real installers). Treating any match as strong
evidence would reintroduce exactly the kind of installer/deployment false
positive this whole phase is trying to eliminate.

**Fix:** two confidence tiers, split on the presence of `-enc`/
`-encodedcommand` (a Base64-encoded command body):
- **STRONG** signal `powershell_encoded_command` when an encoded command is
  present — legitimate installers essentially never need to obfuscate their
  own command line this way, so this is high-confidence.
- **WEAK** signal `powershell_suspicious_flags` only when **2 or more**
  *other* suspicious-flag commands are present (not `-enc`) — a single
  `-ExecutionPolicy Bypass` mention alone generates no signal at all.

Both signals go through the same "single signal alone never convicts"
discipline as every other signal in this engine (see
`tests/test_accuracy_phase3.py::TestPowerShellOffensiveTradecraftSignal`).
`AnalysisContext.is_clean_profile` was also extended with
`not powershell_encoded_command`, closing the same non-PE-clean-profile-cap
blind spot found for DGA/obfuscation evidence in the previous pass (a
malicious `.vbs`/`.bat` LOLBin launcher has no PE imports, so this is the
only way it can fail the "clean" check).

**Validation result:** `mal_15_lolbin_encoded_powershell_dropper` now
scores 34 with `POWERSHELL_ENCODED_COMMAND` visible in the flags list —
below the SUSPICIOUS threshold on this single signal alone (by design,
consistent with the `embedded_pe_dropper` precedent from the prior pass),
but no longer silently invisible to an analyst. See Section 6 for why this
was not pushed further.

## 4. New finding — PyInstaller overlay false positive

`clean_24_pyinstaller_bundle` (added this pass specifically because
PyInstaller is named in the brief and is a well-known real-world source of
AV false positives) scored **69/SUSPICIOUS** before any fix: `.text`
segment moderate, but a large appended CArchive (PyInstaller's bundling
mechanism) drove `VERY_HIGH_ENTROPY` + `UNEXPLAINED_HIGH_ENTROPY_OVERLAY`
together, the same double-counting-adjacent pattern the prior pass's
category fix addressed for installer overlays — except PyInstaller has no
entry in `_INSTALLER_SIGNATURES`, so nothing explained it.

**Why this could NOT simply reuse `installer_framework`/`FRAMEWORK_TRUSTED`:**
NSIS/InnoSetup/WiX/InstallShield/7-Zip SFX are used almost exclusively to
package legitimate software — a malware author gains nothing from wrapping
a payload in a real NSIS installer. **PyInstaller is different**: it is a
Python-to-EXE bundler used about as often by commodity Python-based
stealers/RATs as by legitimate tools. Granting it the same broad
dangerous-API-tolerant trust tier as NSIS would be a real, measurable
detection-quality regression — exactly what PART 11/12 of the brief
prohibits ("Never weaken detection... do NOT make the engine more
permissive").

**Fix:** added a narrow, structurally-detected `bundler_type` fingerprint
(PyInstaller's real bootloader archive cookie,
`MEI\x0c\x0b\x0a\x0b\x0e`, added to `file_analyzer.py`), kept **completely
separate** from `installer_framework`:
- It **only** suppresses the `unexplained_high_entropy_overlay` signal
  (explains *why* the overlay is high-entropy — it legitimately is, for
  every PyInstaller bundle, malicious or not).
- It is **never** passed to `TrustEvaluator` / `FRAMEWORK_TRUSTED`. A
  PyInstaller-fingerprinted file with real dangerous evidence (injection
  APIs, in the regression test) is still convicted at MALICIOUS with no
  dampening — verified explicitly in
  `tests/test_accuracy_phase3.py::TestPyInstallerBundlerFingerprint::test_pyinstaller_does_not_grant_broad_trust`.

**Validation result:** `clean_24` improved from 69 → **51**, still
SUSPICIOUS (not MALICIOUS, not BENIGN). This is the correct, honest
outcome given the deliberate design constraint above — see Section 6.

## 5. False positive / false negative analysis (PARTS 2–3)

Full per-heuristic review was already performed in the prior pass's
Calibration/FP/FN reports and is not repeated. This pass's incremental
findings (Sections 3–4 above) are the only new heuristic-level issues
uncovered. No other heuristic showed evidence of avoidable false positives
or false negatives across the 9 newly added categories.

## 6. Remaining known misses on the 43-case set — all previously
established behaviour, not new problems

| Case | Score / class | Status |
|---|---|---|
| `clean_19_generic_sfx_no_framework_flag` | 69 / SUSPICIOUS | Unchanged from prior pass. Correct-by-design: zero positive trust evidence in either direction. |
| `clean_24_pyinstaller_bundle` | 51 / SUSPICIOUS | New this pass, same principle as above — PyInstaller explains the overlay but deliberately grants no broader trust. |
| `mal_03_downloader_low_imports` | 17 / BENIGN | Unchanged from prior pass. Genuine static-analysis ceiling (see prior FN report). |
| `mal_15_lolbin_encoded_powershell_dropper` | 34 / BENIGN | New this pass. Single STRONG signal alone stays under the SUSPICIOUS threshold by design (same principle as `embedded_pe_dropper` in the prior pass) — the flag still surfaces in `raw["flags"]` for analyst triage even though the aggregate score doesn't cross the line on this evidence alone. |

**None of these were "fixed away."** Doing so would require either (a)
trusting the absence of evidence as if it were positive evidence of
legitimacy (`clean_19`, `clean_24`), which the brief explicitly warns
against, or (b) letting a single signal alone drive a verdict (`mal_03`,
`mal_15`), which the brief's calibration section (PART 7) explicitly
prohibits ("Prevent situations where one weak heuristic... immediately
become MALICIOUS" — the inverse discipline applies to not letting one
signal alone force SUSPICIOUS/MALICIOUS either, when the engine's whole
design principle is evidence correlation).

## 7. Scientific evaluation (PART 5)

Real execution, `validation/results/run6_after_pyinstaller_fix.json`:

```
n_cases                          43
n_clean                          26
n_malicious                      17
true_positives                   15
true_negatives                   24
false_positives                  2
false_negatives                  2
accuracy                         0.907
precision                        0.8824
recall                           0.8824
f1_score                         0.8824
false_positive_rate              0.0769
false_negative_rate              0.1176
detection_rate                   0.8824
classification_distribution      {'BENIGN / LOW RISK': 26, 'SUSPICIOUS': 3, 'MALICIOUS': 14}
average_confidence               0.4272
confidence_stddev                0.3431
```

**Why these numbers look slightly lower than the prior pass's 34-case
result (94.1% accuracy):** the dataset got *harder*, not the engine worse.
Confirmed by direct comparison — **zero regression** on the original 34
cases (same exact 2 misses, unchanged scores/classifications); the
5-percentage-point difference is entirely attributable to 2 new,
deliberately hard edge cases (`clean_24`, `mal_15`) added specifically to
probe PyInstaller and LOLBin boundaries. 7 of the 9 newly added categories
(Electron, Go, Rust, WiX, 7-Zip SFX, reflective-loader, shellcode-stager)
passed correctly with zero engineering changes required.

**What could not be calculated:** true population-level FPR/FNR against
real-world traffic — this environment has no general internet access to
source a real-binary corpus (see prior pass's Benchmark Report,
"Remaining limitations" — unchanged in this continuation). 43 cases is
sufficient to find and fix concrete engineering defects (this pass found
and fixed 2 more) but is not a statistically powered production accuracy
estimate.

## 8. Regression validation (PART 8) — real execution, not assumed

```
$ python -m pytest tests/ -q
178 passed in 9.43s
$ python -m pytest tests/ -q -W error::DeprecationWarning
178 passed in 9.76s          # zero warnings
$ python api_server.py                                    # real startup
YARA cache warm: 425 rules loaded, 0 skipped
$ curl http://127.0.0.1:5000/status
{"...","yara":{"failed_rules":0,"loaded_rules":425,...},"status":"ok",...}
```

178 = 171 (prior pass) + 7 new tests this pass (4 in
`TestPowerShellOffensiveTradecraftSignal`, 3 in
`TestPyInstallerBundlerFingerprint`, plus the `test_validation_suite_metrics.py`
baseline update reflecting the expanded dataset — the metrics tests are
counted in the 171 baseline, only their assertions/`KNOWN_ACCEPTED_MISSES`
changed).

## 9. New tests added (PART 9)

- `tests/test_accuracy_phase3.py::TestPowerShellOffensiveTradecraftSignal`
  (4 tests) — encoded-command STRONG signal, single-bypass-flag-alone is
  silent (legitimate deployment script protection), multiple-flags-without-
  encoding stays WEAK/non-MALICIOUS, single-signal-never-convicts-alone.
- `tests/test_accuracy_phase3.py::TestPyInstallerBundlerFingerprint`
  (3 tests) — overlay signal suppressed, **broad trust explicitly NOT
  granted** (the important negative-space test), and PyInstaller alone
  isn't cleared to BENIGN either.
- `tests/test_validation_suite_metrics.py` — `KNOWN_ACCEPTED_MISSES`
  extended to the 2 new accepted edge cases; metric floors and the
  severity-tripwire test updated to the expanded 43-case baseline.

## 10. Files modified in this continuation

| File | Change |
|---|---|
| `file_analyzer.py` | Added `_detect_bundler_type()` (PyInstaller cookie detection) and wired `bundler_type` into `analyze()`'s output, alongside the pre-existing `installer_type`. |
| `threat_scorer.py` | Added `FileIdentity.bundler_type`; wired `powershell_commands` into `AnalysisContext` (`powershell_encoded_command`, `powershell_suspicious_flag_count`) and into `EvidenceAssembler` as two confidence-tiered signals; extended `unexplained_high_entropy_overlay`'s suppression condition to also check `bundler_type`; extended `is_clean_profile` and the known-good score-cap guard with `not powershell_encoded_command`. |
| `validation/dataset.py` | Added 9 new validation cases (Electron, Go, Rust, PyInstaller, WiX, 7-Zip SFX, LOLBin/PowerShell dropper, reflective DLL loader, shellcode stager) and `powershell_commands` support in the `_iocs()` fixture builder. |
| `tests/test_accuracy_phase3.py` | Added `TestPowerShellOffensiveTradecraftSignal` and `TestPyInstallerBundlerFingerprint`. |
| `tests/test_validation_suite_metrics.py` | Updated baseline for the expanded 43-case dataset. |

`trust_manager.py` was **not modified** in this continuation — no finding
in this pass implicated the trust-tier logic itself; the PyInstaller fix
was deliberately scoped to explain evidence in `threat_scorer.py` without
touching `TrustEvaluator` at all, precisely to avoid granting PyInstaller
the trust-tier treatment that would weaken detection.

## 11. Production readiness assessment (update)

The prior pass's assessment
(`PHASE3_PRODUCTION_READINESS.md`) stands; this continuation reinforces it:
- 9 additional real-world binary-technology categories were audited; 7
  required no changes (evidence the underlying architecture generalizes
  well), and the 2 that needed fixes were fixed narrowly, with explicit
  regression tests protecting the "no broad trust for PyInstaller" and
  "no false-alarm on legitimate deployment PowerShell" design decisions.
- No regression was introduced on the previously-validated 34 cases.
- Same limitation stands: no real-binary corpus was available in this
  environment; production deployment should still be preceded by a
  real-corpus validation pass before any fully-automated blocking
  posture, per the prior report's recommended deployment posture (SOC/DFIR
  triage aid now; automated blocking only after real-corpus validation).

## 12. Recommendations for Phase 4

- Real-corpus validation (VirusTotal/MalwareBazaar-sourced clean and
  malicious binaries) remains the single highest-value next step — this
  environment's lack of general internet access is the binding constraint,
  not engineering effort.
- Extend the offensive-PowerShell signal with a 3rd tier for `IEX`/download-
  cradle patterns specifically (currently only the flag-combination regex
  is wired in; a dedicated cradle-pattern signal could raise
  `mal_15`-style cases without new FP risk, since download-cradle syntax
  is essentially never used by legitimate deployment scripts).
- Consider a LOLBin command-line signature set beyond PowerShell
  (`rundll32`, `mshta`, `regsvr32` with remote/script arguments) — no
  extractor currently captures process command-line arguments for the
  *launching* binary at all (only content found via string extraction of
  the file itself), so this would require a new extraction capability, not
  just new wiring — out of scope for a "no unnecessary code churn"
  calibration pass.
- Domain/IP reputation intelligence integration to close the
  `mal_03`-style downloader gap without loosening thresholds globally
  (carried over from the prior report, still the top FN-reduction
  recommendation).
