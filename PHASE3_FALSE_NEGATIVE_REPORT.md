# Phase 3 — False Negative Report

Generated from real execution of `python -m validation.run_validation`.
Every number below is copied verbatim from actual runs, not invented.

## Summary

| Run | FN count | FN rate |
|---|---|---|
| Baseline (before this continuation's calibration fix) | 3 / 14 malware cases | 21.4% |
| After calibration fix (`is_clean_profile` network/string awareness) | 1 / 14 malware cases | 7.1% |

Two of the three original false negatives were resolved by a single,
well-scoped fix (below). The third is a genuine, documented limitation of
static analysis, not something further heuristic tuning can safely close
without overfitting to one synthetic case.

## Resolved: `mal_08_fileless_powershell_loader`, `mal_09_powershell_downloader_cradle`

| Field | Value |
|---|---|
| File category | Fileless / PowerShell loader, PowerShell download-cradle |
| Missing evidence (before fix) | Both cases had `DGA_DETECTED` (STRONG signal, dga_probability 100% and firing correctly) and `OBFUSCATED_STRINGS` present in the raw signal set, yet the **final** score was silently forced down to 25/BENIGN |
| Weak heuristic identified | `AnalysisContext.is_clean_profile` (used by the non-PE clean-profile score cap, `_NON_PE_CLEAN_PROFILE_CAP = 25`) only checked `dangerous_api_count`, `has_c2_contact` (confirmed C2 >60% likelihood), `yara_match_count`, and PE section anomalies. It had **no awareness of DGA-domain evidence or string-obfuscation evidence at all**. |
| Missing YARA coverage | Not applicable to this finding — no YARA rule gap involved |
| Pipeline limitation | Non-PE artifacts (scripts) have no PE imports, so `dangerous_api_count` is structurally always 0 for them. This means the *only* way a non-PE clean-profile cap can correctly stay closed to a malicious script is if it also checks network/string evidence — which it didn't. |
| Confidence problem | None directly, but the capped score of 25 with `DGA_DETECTED` flagged is itself a confusing/contradictory artifact for a SOC analyst (a "confirmed DGA pattern" flag sitting on a BENIGN/LOW-RISK verdict) |
| **Root cause** | Threshold gap: the cap's `is_clean_profile` property used `has_c2_contact` (>60% *confirmed* C2), never checking the lower, still-meaningful `dga_probability > 65%` threshold that independently fires `DGA_DETECTED`, nor `string_likely_obfusc`. |

### Fix applied
`AnalysisContext.is_clean_profile` now also requires
`network.c2_likelihood <= 30.0`, `network.dga_probability <= 65.0`, and
`not string_likely_obfusc` — i.e. it uses the *same thresholds* that
already gate the `dga_detected` / `c2_active` / `c2_possible` /
`obfuscated_strings` evidence signals elsewhere in the file, so "clean
profile" and "no evidence fired" are now the same statement. This is not a
new threshold invented for this fix; it reuses numbers the engine already
treats as meaningful elsewhere (`_network_signals`, `_string_signals`).

### Result
Both cases now score above the non-PE clean-profile cap and are correctly
flagged (no longer silently zeroed by the cap). See
`tests/test_accuracy_phase3.py::TestCleanProfileCapIncludesNetworkAndStringEvidence`
for the pinned regression.

## Remaining, documented limitation: `mal_03_downloader_low_imports`

| Field | Value |
|---|---|
| File category | Minimal-footprint downloader stub |
| Evidence collected | 1 dangerous-tier API (`CreateFileW`), low import count (4), elevated file entropy (6.9), 1 network connection to an unrecognised domain with a *moderate* (50%) DGA score, C2 likelihood 20% |
| Missing evidence | Nothing was mis-wired here — every signal that fired, fired correctly and at the intended strength. The case simply doesn't clear the STRONG-signal thresholds (`dga_probability > 65`, `c2_likelihood > 30`) that would be needed to convict a file whose *only* real activity is "opened one network connection to a domain with an ambiguous DGA score." |
| Weak heuristic | None identified as *wrong* — this is a case where static analysis genuinely has too little to go on. A downloader that hasn't downloaded/executed its second stage yet, and reaches out to a domain that scores as merely "somewhat DGA-like" rather than confidently so, is close to the theoretical floor of what file-level static heuristics can resolve. |
| Missing YARA coverage | A downloader-family YARA rule matching the stub's code pattern (rather than its behaviour) could raise this, but that depends on having a real, labeled downloader-stub corpus to derive signature bytes from — out of scope for this pass (no such corpus is available, see Benchmark Report limitations). |
| Confidence problem | The engine correctly reports **10% confidence** ("low certainty — manual review recommended") for this case — i.e. the engine is not confidently wrong, it is honestly uncertain. This is arguably the correct behaviour for a case this thin: a low-confidence BENIGN with an explicit "review recommended" note is safer for a SOC workflow than either a falsely confident BENIGN or an unjustified MALICIOUS. |
| Trust interactions | None relevant — file is untrusted, no cap applied |
| Pipeline limitations | Static analysis alone cannot observe what a downloader downloads. Real-world detection of this category typically depends on: (a) domain/IP reputation intelligence beyond DGA scoring, (b) sandboxed dynamic execution to observe the second-stage payload, or (c) YARA signatures derived from a real corpus of that downloader family's code. None of these were built in this pass — see "Recommended future work" below. |

### Why this was not "fixed" by lowering a threshold
Lowering the DGA/C2 thresholds to catch this one case would very likely
increase false positives elsewhere (any legitimate app that makes a single
outbound connection to a domain with a moderately unusual name — a CDN
subdomain, a beta-test endpoint, etc. — would risk the same score). The
brief is explicit: *"Do NOT tune heuristics simply to pass one file... If
reducing false positives increases false negatives, redesign it"* — and
the inverse holds too. This is logged as a known, explained limitation
rather than silently patched.

## Recommended future work (not done in this pass)
- Domain/IP reputation intelligence integration (real threat-intel feed,
  not just structural DGA scoring) to close the `mal_03`-style gap without
  loosening the DGA/C2 thresholds globally.
- A real labeled corpus of downloader-family samples to derive YARA
  signatures targeting code patterns rather than behaviour alone.
- Optional dynamic/sandboxed analysis tier for files that land in
  SUSPICIOUS with low confidence, to resolve genuinely ambiguous cases like
  this one without weakening static thresholds.
